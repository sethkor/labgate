"""labgate.targets.home_assistant: Home Assistant (type home-assistant): REST, one WebSocket request
(labgate-api hass ws), and its events for a while (hass listen).

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import json, re, sys, time

from labgate import common, gateway, http, listen, policy, targets, websocket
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
                 # creating and dismissing one are service calls, which write. One can hold a code (HomeKit's, say): the
                 # owner's decision, docs/threat-model.md's residual risks
                 "persistent_notification/get",
                 "backup/info"}   # the list of backups; the other backup/* types write

# Services that only return data (registered SupportsResponse.ONLY in Home Assistant's source, 2026.12), so a POST to one
# is a read. A service call can do anything, so each is named in full, never matched by pattern. Not
# POST /config/core/check_config: it can install the packages an integration in configuration.yaml needs.
READ_SERVICES = ("weather/get_forecasts", "calendar/get_events", "todo/get_items")

WS_WAIT = 60       # s, one ws request in all, from connecting to its result, whatever else keeps coming
RENDER_WAIT = 30   # s, how long hass_ws waits for render_template's text once Home Assistant has accepted the template

def hass_url(env, t):
    """t's URL (t a config.Target of this type): targets.<name>.url (never secrets.env's), https only (device_url's
    check)."""
    return targets.device_url(t.name)

class AuthFailed(Exception):
    """Home Assistant didn't take the token."""


def hass_open(base_url, token, deadline=None, ctx=None):
    """A websocket.Socket to Home Assistant's WebSocket API, signed in. ctx: the target's TLS context."""
    ws = websocket.Socket(base_url + "/api/websocket", ctx or http.VERIFIED, deadline=deadline)
    try:
        ws.recv()   # auth_required
        ws.send({"type": "auth", "access_token": token})
        if json.loads(ws.recv()).get("type") != "auth_ok":
            raise AuthFailed("Home Assistant websocket auth failed")
    except BaseException:
        ws.close()
        raise
    return ws


def hass_ws(base_url, token, msg, ctx=None):
    """One HA WebSocket request and its response, within WS_WAIT. render_template is a subscription: its result is
    empty and the text comes in an event after it, within RENDER_WAIT more, so for that type the first event's text is
    the answer."""
    msg = dict(msg, id=1)
    render = msg.get("type") == "render_template"
    if render:   # without it, a template that fails to render sends no event at all; a caller's own false stands
        msg.setdefault("report_errors", True)
    try:
        ws = hass_open(base_url, token, time.monotonic() + WS_WAIT, ctx)
    except (AuthFailed, websocket.NotUpgraded) as e:
        sys.exit(f"{gateway.PROG}: {e}")
    with ws:
        ws.send(msg)
        accepted = False
        while True:
            try:
                r = json.loads(ws.recv())
            except TimeoutError as e:
                if e.errno:   # the network's (ETIMEDOUT); the deadline's has none
                    raise
                if not accepted:
                    raise TimeoutError(f"no result came within {WS_WAIT} s. The request was sent, so check before you "
                                       "repeat a change") from None
                raise TimeoutError(f"no rendered text came within {RENDER_WAIT} s; does the template fail? "
                                   "(report_errors: true gives the reason)") from None
            if r.get("id") != 1:
                continue
            if r.get("type") == "result":
                if render and r.get("success"):   # a deadline, so that warnings can't keep the call waiting
                    accepted, ws.deadline = True, time.monotonic() + RENDER_WAIT
                    continue
                return (200 if r.get("success") else 400), (r.get("result") if r.get("success") else r.get("error"))
            event = r.get("event") if render and r.get("type") == "event" else None
            if not isinstance(event, dict):
                continue
            if "result" in event:
                return 200, event["result"]
            if "error" in event and event.get("level") != "WARNING":   # after a warning the text still comes
                return 400, {"code": "template_error", "message": event["error"]}   # as a failed result's error


# --- listen: events for a while (labgate.listen) ----------------------------------------------------------------------
# subscribe_events changes nothing. Every other subscription is a write until it's certain to do the same:
# subscribe_trigger can register a webhook, subscribe to an MQTT topic or install what a device trigger needs.
LISTEN_TYPES = ("subscribe_events", "subscribe_trigger")
# The event types a read may name, one at a time: those Home Assistant lets a user who isn't an administrator listen to,
# as they hold nothing sensitive (SUBSCRIBE_ALLOWLIST in its auth/permissions/events.py, December 2026). Any other is a
# write: call_service's hold what was sent to a service (an alarm's code, say), and a custom event can hold anything
READ_EVENTS = ("area_registry_updated", "category_registry_updated", "component_loaded", "core_config_updated",
               "device_registry_updated", "entity_registry_updated", "floor_registry_updated",
               "label_registry_updated", "labs_updated", "lovelace_updated", "panels_updated",
               "recorder_5min_statistics_generated", "recorder_hourly_statistics_generated",
               "repairs_issue_registry_updated", "service_registered", "service_removed", "shopping_list_updated",
               "state_changed", "themes_updated")


def listen_problem(msg):
    """Why msg isn't something hass listen can send, or None."""
    if msg.get("type") not in LISTEN_TYPES:
        return f"type is {' or '.join(LISTEN_TYPES)}"
    return "the gateway sets id" if "id" in msg else None


def listen_read(msg):
    """Whether a listen only reads (policy.is_read): subscribe_events to one of READ_EVENTS."""
    t = msg.get("event_type") if isinstance(msg, dict) else None
    return isinstance(t, str) and msg.get("type") == "subscribe_events" and t in READ_EVENTS


def listen_label(msg):
    """What the audit line shows: the message type, as ws's, and for a read its event type (fixed characters)."""
    return f"type:{msg.get('type')}" + (f":{msg['event_type']}" if listen_read(msg) else "")


def listen_open(env, t, msg, deadline):
    """(the subscribed websocket.Socket, event(message) -> the event or None), or listen.NotOpened."""
    try:
        ws = hass_open(hass_url(env, t), env.get(t.key("token"), ""), deadline, http.verified(t.min_tls))
    except AuthFailed as e:
        raise listen.NotOpened(401, str(e)) from None
    except websocket.NotUpgraded as e:
        raise listen.not_opened(e) from None
    except OSError as e:
        bad = http.not_verified(hass_url(env, t), http.verified(t.min_tls), e)
        if bad:
            raise bad from None
        raise
    try:
        ws.send(dict(msg, id=1))
        while True:
            r = json.loads(ws.recv())
            if r.get("id") == 1 and r.get("type") == "result":
                break
        if not r.get("success"):
            raise listen.NotOpened(400, r.get("error"))
    except BaseException:
        ws.close()
        raise
    return ws, lambda m: m.get("event") if m.get("id") == 1 and m.get("type") == "event" else None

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
        msg = common.load_json(arg)
    except json.JSONDecodeError:
        policy.refuse("bad-ws-message", f"{gateway.PROG}: websocket message is not valid JSON")
    # Only the message type is logged: the rest can hold service data.
    logged = (target, "WS", "type:" + str(msg.get("type", "?") if isinstance(msg, dict) else "?"))
    policy.check_write(target, "WS", "", msg=msg)   # labgate.yaml's writes: (its ws: rules)
    policy.announce_call(*logged, msg=msg)
    with policy.no_hangup():
        try:
            status, out = hass_ws(hass_url(env, t), env.get(t.key("token"), ""), msg, http.verified(t.min_tls))
        except SystemExit:
            policy.audit("call", *logged, status="error"); raise
        except Exception as e:
            if isinstance(e, OSError):   # a certificate or TLS version refused: its own words
                e = http.not_verified(hass_url(env, t), http.verified(t.min_tls), e) or e
            policy.audit("call", *logged, status=f"error:{type(e).__name__}")
            sys.exit(f"{gateway.PROG}: {type(e).__name__}: {e}")
        policy.audit("call", *logged, status=status)
    return status, out

# Named write rule sets for writes: [<preset>, …]. Once released, a preset never gains a call or a key: a labgate.yaml
# that names it would allow more after an upgrade. A wider one gets a name of its own (a test pins these).
# Each is a list of calls to allow, never "everything but locks": homeassistant.turn_on, a script or an automation can
# reach a lock, so none of those is here. A service acts only on its own domain's entities (light.turn_on on a lock does
# nothing), so no values: is needed and one call may name several. REST only: a WebSocket call_service is logged
# without its service. Keys: Home Assistant's services.yaml (2026.12), and color_temp and kelvin for older versions.
_WHERE = ["entity_id", "device_id", "area_id", "floor_id", "label_id"]
_LIGHT = ["transition", "rgb_color", "rgbw_color", "rgbww_color", "color_name", "hs_color", "xy_color",
          "color_temp_kelvin", "color_temp", "kelvin", "brightness", "brightness_pct", "brightness_step",
          "brightness_step_pct", "white", "profile", "flash", "effect"]


def _services(domain, services):
    """Rules for a domain's services: {service: the keys it takes besides where}."""
    return [{"method": "POST", "path": f"/services/{domain}/{s}", "body": _WHERE + keys}
            for s, keys in services.items()]


PRESETS = {
    "lights": {
        "note": "any light: on, off, brightness, colour and effects",
        "rules": _services("light", {"turn_on": _LIGHT, "turn_off": ["transition", "flash"], "toggle": _LIGHT})},
    "switches": {
        "note": "any switch on or off, whatever it's wired to: a garage door, a siren or a server's plug too",
        "rules": _services("switch", {"turn_on": [], "turn_off": [], "toggle": []})},
    "scenes": {
        "note": "any scene. A scene can unlock a lock or turn an alarm off, if yours are set up to",
        "rules": _services("scene", {"turn_on": ["transition"]})},
    # Not play_media: it plays any address it's given, and a voice assistant may obey what a speaker says
    "media-players": {
        "note": "any media player: power, volume, playback and source (on some, a saved favourite or station)",
        "rules": _services("media_player", {
            "turn_on": [], "turn_off": [], "toggle": [], "volume_up": [], "volume_down": [],
            "volume_mute": ["is_volume_muted"], "volume_set": ["volume_level"], "media_play_pause": [],
            "media_play": [], "media_pause": [], "media_stop": [], "media_next_track": [],
            "media_previous_track": [], "media_seek": ["seek_position"], "select_source": ["source"],
            "select_sound_mode": ["sound_mode"], "shuffle_set": ["shuffle"], "repeat_set": ["repeat"]})},
}

# help --json (labgate.help): hass ws's read_when is hass_ws_read's rules (a test checks they agree)
HELP = {"call": "REST call under /api, e.g. GET /states/sun.sun",
        "verbs": [{"name": "ws", "argv": ["ws"], "effect": "depends", "output": "json", "jq": True,
                   "timeout_s": WS_WAIT + RENDER_WAIT,
                   "description": "one WebSocket request; its result (render_template: the rendered text)",
                   "params": [{"name": "message", "type": "json", "position": 0, "required": True,
                               "encoding": "json-word",
                               "description": "a JSON object with a string type; the gateway sets id"}],
                   "read_when": [{"field": "type", "in": sorted(READ_WS_TYPES)},
                                 {"field": "type", "pattern": "config/[a-z_]+/list"},
                                 {"all": [{"field": "type", "equals": "supervisor/api"},
                                          {"field": "method", "equals_ci": "get"}]}]}]}

LISTEN = {"description": "Home Assistant's events for a while: up to seconds (default 30) or events, whichever is "
                         "first",
          "message": "type subscribe_events with an event_type (state_changed, say), or subscribe_trigger with a "
                     "trigger; and seconds, events and match",
          "instead": "event_type state_changed needs no writes:. To allow this one, add its type to writes:'s ws: "
                     "rules",
          "read_when": [{"all": [{"field": "type", "equals": "subscribe_events"},
                                 {"field": "event_type", "in": list(READ_EVENTS)}]}]}

TYPE = "home-assistant"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    key = t.key("token")
    return Target(
        base=lambda env: hass_url(env, t) + "/api",
        auth=lambda env: {"Authorization": f"Bearer {env.get(key, '')}"},
        ctx=lambda env: http.verified(t.min_tls),   # no override for Home Assistant
        probe=("GET", "/"),
        # answers that never end; events come by listen, with its own rules and limits
        get_denied=("stream", "camera_proxy_stream", "follow"),   # follow: a Supervisor log's
        read_posts=(r"/template",) + tuple("/services/" + s for s in READ_SERVICES),
        ws_read=hass_ws_read,
        methods={"ws": lambda env, arg: hass_ws_call(env, arg, t)},
        writes=targets.writes_for(t, PRESETS),
        listen=listen.Listen(target=t.name, problem=listen_problem, read=listen_read, label=listen_label,
                             open=lambda env, msg, deadline: listen_open(env, t, msg, deadline), doc=LISTEN),
        title="Home Assistant", help=HELP)
