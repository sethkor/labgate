"""labgate.targets.home_assistant: Home Assistant (type home-assistant): REST, and one WebSocket request (labgate-api hass ws).

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import base64, json, os, re, socket, sys, time
from urllib.parse import urlparse

from labgate import gateway, http, policy, targets
from labgate.targets import Target

# The caller role's WebSocket calls that read; every other one posts, from any machine. Kept short on purpose: a
# new read is added here with a test, not guessed.
READ_WS_TYPES = {"get_states", "get_config", "get_services", "get_panels", "render_template", "search/related",
                 "auth/current_user", "recorder/list_statistic_ids", "recorder/get_statistics_metadata",
                 "recorder/statistics_during_period", "history/history_during_period", "logbook/get_events",
                 "repairs/list_issues", "config_entries/get", "config/entity_registry/get", "manifest/list",
                 # reads too (each was seen posted as a write before it was added)
                 "trace/list", "lovelace/config", "lovelace/dashboards/list", "recorder/info",
                 "config_entries/flow/progress",
                 # answered from what Home Assistant holds in memory (checked in its source, 2026.12). Not
                 # validate_config: it can install the packages of an integration the message names
                 "extract_from_target", "get_triggers_for_target", "config/entity_registry/list_for_display",
                 "homeassistant/expose_entity/list",
                 "backup/info"}   # the list of backups; the other backup/* types write

# Services that only return data (registered SupportsResponse.ONLY in Home Assistant's source, 2026.12), so a POST to one
# is a read. A service call can do anything, so each is named in full, never matched by pattern. Not
# POST /config/core/check_config: it can install the packages an integration in configuration.yaml needs.
READ_SERVICES = ("weather/get_forecasts", "calendar/get_events", "todo/get_items")

RENDER_WAIT = 30   # s, how long hass_ws waits for render_template's text once Home Assistant has accepted the template

def hass_url(env, t):
    """t's URL (t a config.Target of this type): targets.<name>.url (never secrets.env's), https only (device_url's
    check)."""
    return targets.device_url(t.name)

def hass_ws(base_url, token, msg):
    """Minimal WebSocket client (stdlib only) for one HA request/response. render_template is a subscription: its result
    is empty and the text comes in an event after it, so for that type the first event's text is the answer."""
    u = urlparse(base_url)
    sock = socket.create_connection((u.hostname, u.port or 443), timeout=30)
    sock = http.VERIFIED.wrap_socket(sock, server_hostname=u.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET /api/websocket HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("websocket closed during the handshake")
        buf += chunk
    head, buf = buf.split(b"\r\n\r\n", 1)
    if b" 101 " not in head.split(b"\r\n")[0]:
        sys.exit(f"{gateway.PROG}: websocket upgrade failed: {head[:200]!r}")

    deadline = None   # render_template's, once its wait has begun

    def arm():
        """Before each read: only what's left until the deadline. Past it none, even of what has already come: frames
        that never stop would keep the call going for ever."""
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            sock.settimeout(left)

    def recv_exact(n):
        nonlocal buf
        arm()
        while len(buf) < n:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("websocket closed")
            buf += chunk
            arm()
        out, buf = buf[:n], buf[n:]
        return out

    def recv():
        payload = b""
        while True:
            b1, b2 = recv_exact(2)
            n = b2 & 0x7F
            if n == 126:
                n = int.from_bytes(recv_exact(2), "big")
            elif n == 127:
                n = int.from_bytes(recv_exact(8), "big")
            if len(payload) + n > gateway.MAX_RESPONSE:   # gateway.max_response_mib, as http.rest
                raise http.ResponseTooLarge(f"the answer is over {gateway.MAX_RESPONSE // (1024 * 1024)} MiB "
                                            "(gateway.max_response_mib); refused unread: narrow the call")
            data, op = recv_exact(n), b1 & 0x0F
            if op == 0x8:   # close: a 2-byte code, then a reason
                code = int.from_bytes(data[:2], "big") if len(data) >= 2 else "not given"
                raise ConnectionError(f"websocket closed by the server (code {code})")
            if op & 0x8:   # a ping is answered, a pong ignored; either may come between a message's frames
                if op == 0x9:
                    send_frame(0xA, data)
                continue
            payload += data
            if b1 & 0x80:
                return json.loads(payload)

    def send_frame(op, p):
        mask = os.urandom(4)
        n = len(p)
        hdr = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else
                                    bytes([0x80 | 126]) + n.to_bytes(2, "big") if n < 65536 else
                                    bytes([0x80 | 127]) + n.to_bytes(8, "big"))
        sock.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(p)))

    def send(obj):
        send_frame(0x1, json.dumps(obj).encode())

    recv()  # auth_required
    send({"type": "auth", "access_token": token})
    if recv().get("type") != "auth_ok":
        sys.exit(f"{gateway.PROG}: Home Assistant websocket auth failed")
    msg = dict(msg, id=1)
    render = msg.get("type") == "render_template"
    if render:   # without it, a template that fails to render sends no event at all; a caller's own false stands
        msg.setdefault("report_errors", True)
    send(msg)
    while True:
        try:
            r = recv()
        except TimeoutError:
            if deadline is None:
                raise
            raise TimeoutError(f"no rendered text came within {RENDER_WAIT} s; does the template fail? "
                               "(report_errors: true gives the reason)") from None
        if r.get("id") != 1:
            continue
        if r.get("type") == "result":
            if render and r.get("success"):
                deadline = time.monotonic() + RENDER_WAIT
                continue
            sock.close()
            return (200 if r.get("success") else 400), (r.get("result") if r.get("success") else r.get("error"))
        event = r.get("event") if render and r.get("type") == "event" else None
        if not isinstance(event, dict):
            continue
        if "result" in event:
            sock.close()
            return 200, event["result"]
        if "error" in event and event.get("level") != "WARNING":   # after a warning the text still comes
            sock.close()
            return 400, {"code": "template_error", "message": event["error"]}   # as a failed result's error

def hass_ws_read(msg):
    """hass WS messages on the read allowlist (is_read): READ_WS_TYPES, config/*/list, supervisor/api with get."""
    t = msg.get("type") if isinstance(msg, dict) else None
    if not isinstance(t, str):
        return False
    if t in READ_WS_TYPES or re.fullmatch(r"config/[a-z_]+/list", t):
        return True
    return t == "supervisor/api" and str(msg.get("method", "")).lower() == "get"


def hass_ws_call(env, arg, t):
    """labgate-api <name> ws '<json message>': one WebSocket request, logged like any call (only the message
    type). t: the target's config.Target."""
    target = t.name
    try:
        msg = json.loads(arg)
    except json.JSONDecodeError:
        policy.refuse("bad-ws-message", f"{gateway.PROG}: websocket message is not valid JSON")
    # Only the message type is logged: the rest can hold service data.
    logged = (target, "WS", "type:" + str(msg.get("type", "?") if isinstance(msg, dict) else "?"))
    policy.check_write(target, "WS", "", msg=msg)   # labgate.yaml's writes: (its ws: rules)
    policy.announce_call(*logged, msg=msg)
    with policy.no_hangup():
        try:
            status, out = hass_ws(hass_url(env, t), env.get(t.key("token"), ""), msg)
        except SystemExit:
            policy.audit("call", *logged, status="error"); raise
        except Exception as e:
            policy.audit("call", *logged, status=f"error:{type(e).__name__}")
            sys.exit(f"{gateway.PROG}: {type(e).__name__}: {e}")
        policy.audit("call", *logged, status=status)
    return status, out

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

# help --json (labgate.help): hass ws's read_when is hass_ws_read's rules (a test checks they agree)
HELP = {"call": "REST call under /api, e.g. GET /states/sun.sun",
        "verbs": [{"name": "ws", "argv": ["ws"], "effect": "depends", "output": "json", "jq": True,
                   "description": "one WebSocket request; its result (render_template: the rendered text)",
                   "params": [{"name": "message", "type": "json", "position": 0, "required": True,
                               "encoding": "json-word",
                               "description": "a JSON object with a string type; the gateway sets id"}],
                   "read_when": [{"field": "type", "in": sorted(READ_WS_TYPES)},
                                 {"field": "type", "pattern": "config/[a-z_]+/list"},
                                 {"all": [{"field": "type", "equals": "supervisor/api"},
                                          {"field": "method", "equals_ci": "get"}]}]}]}

TYPE = "home-assistant"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    key = t.key("token")
    return Target(
        base=lambda env: hass_url(env, t) + "/api",
        auth=lambda env: {"Authorization": f"Bearer {env.get(key, '')}"},
        ctx=lambda env: http.VERIFIED,   # no override for Home Assistant
        probe=("GET", "/"),
        read_posts=(r"/template",) + tuple("/services/" + s for s in READ_SERVICES),
        ws_read=hass_ws_read,
        methods={"ws": lambda env, arg: hass_ws_call(env, arg, t)},
        writes=targets.writes_for(t, PRESETS),
        title="Home Assistant", help=HELP)
