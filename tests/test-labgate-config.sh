#!/usr/bin/env bash
# labgate.config: the loader on its own (public defaults, every refusal with its file and line, BaseLoader's
# strings), and the entry run from an install of its own refusing every call on a file it can't use. Needs
# python3-yaml.
# No network. Run: tests/test-labgate-config.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 120 python3 -I - "$PWD/lib" "$PWD/labgate-api" "$PWD/tests/fixtures/labgate.yaml" "$T" <<'PY'
import importlib.machinery, importlib.util, json, os, re, shutil, subprocess, sys
from datetime import datetime, timedelta, timezone
sys.dont_write_bytecode = True
LIB, HL, OURS, T = sys.argv[1:5]
sys.path.insert(0, LIB)
from labgate import config
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:300]}"))
    fails += 0 if cond else 1

PK = {"monitor": {"clients": (config.ipv4_list, ())}, "mail": {"client_ssh": (config.template({"name"}), None)}}
def parse(text):
    return config.parse(text, "f.yaml", PK)
def refused(name, text, want):
    """parse(text) raises ConfigError whose text starts with want (the file, the line and the start of why)."""
    try:
        parse(text)
    except config.ConfigError as e:
        check(name, str(e).startswith(want), str(e))
        return
    check(name, False, "loaded")

# --- public defaults: an empty file, or comments only ---
d = parse("# nothing\n")
check("defaults: no name (the caller's: the host name), role agent, labgate's own secrets file and state",
      d.name is None and d.caller_role == "agent" and d.secrets_file == os.path.expanduser("~/.config/labgate/secrets.env")
      and d.state_dir == os.path.expanduser("~/.local/state/labgate"))
check("defaults: UTC, the cert check at 10 with 14 days, no secret sources",
      d.tz is timezone.utc and d.tz_name == "UTC" and (d.check_hour, d.min_days) == (10, 14) and d.secret_sources == {})
check("defaults: the refs file, the boot fetch's directory and the units have the names they always had",
      (d.refs_file, d.run_dir) == ("secret-refs", "/run/labgate")
      and d.units == {"secrets": "labgate-secrets.service", "actions": "labgate-actions.service"}, vars(d))
check("defaults: journalctl hints, ssh {name} and {name}-admin",
      d.hint("log", name="gw", id="9") == "journalctl -t gw" and d.hint("log_unit", unit="u.service") == "journalctl -u u.service"
      and d.hint("client_ssh", name="gw") == "ssh gw" and d.hint("admin_ssh", name="gw") == "ssh -t gw-admin")
check("defaults: notify none, plain labels, no targets, every plugin key at its default",
      d.notify is None and d.notifier == "none" and d.alerts_label == "the alerts channel"
      and d.routine_label == "the routine channel"
      and d.webhook_source == "the installer's webhook file" and d.targets == {}
      and d.plugins == {"monitor": {"clients": ()}, "mail": {"client_ssh": None}})
check("defaults(): the same, for a caller that has to refuse", vars(config.defaults("f", PK)).keys() == vars(d).keys())

# --- the shapes docs/design.md documents ---
c = parse("""
gateway: {name: gw1, timezone: '-03:30', certs: {check_hour: 0, min_days: 90}}
notify:
  slack: {webhook_file: /etc/labgate/slack-webhook}
targets:
  home-assistant:
    url: https://homeassistant.example:8123
  proxmox-ve:
    url: [https://pve-1.example:8006, https://198.51.100.20:8006]
  unifi-network:
    url: https://198.51.100.1
    writes: open
  unifi-protect: {url: 'https://[2001:db8::1]:443'}
  second-hass: {type: home-assistant, url: https://hass2.example}
""")
check("a fixed offset", c.tz.utcoffset(None) == -timedelta(hours=3, minutes=30) and c.tz_name == "-03:30")
check("certs at their bounds", (c.check_hour, c.min_days) == (0, 90))
check("notify.slack: the webhook, no routine one, the labels' defaults",
      c.notify == {"slack": {"webhook_file": "/etc/labgate/slack-webhook", "routine_webhook_file": None}}
      and c.notifier == "slack"
      and c.alerts_label == "the alerts channel")
check("targets in file order, type from the name or type:",
      [(t.name, t.type) for t in c.targets.values()] == [("home-assistant", "home-assistant"), ("proxmox-ve", "proxmox-ve"),
       ("unifi-network", "unifi-network"), ("unifi-protect", "unifi-protect"), ("second-hass", "home-assistant")])
check("urls: one, a list (proxmox-ve), an IP, IPv6 in brackets",
      c.targets["proxmox-ve"].urls == ["https://pve-1.example:8006", "https://198.51.100.20:8006"]
      and c.targets["unifi-network"].url == "https://198.51.100.1" and c.targets["unifi-protect"].url == "https://[2001:db8::1]:443")
check("writes: absent is None (read-only), open; site defaults to default on unifi-network only",
      c.targets["home-assistant"].writes is None and c.targets["unifi-network"].writes == "open"
      and c.targets["unifi-network"].site == "default" and c.targets["home-assistant"].site is None)
keyed = {n: [t.key(s) for s in config.TYPES[t.type]["slots"]] for n, t in c.targets.items()}
check("key slots from the name: upper-cased, - as _, one per slot", keyed == {
    "home-assistant": ["HOME_ASSISTANT_TOKEN"], "proxmox-ve": ["PROXMOX_VE_TOKEN_ID", "PROXMOX_VE_TOKEN_SECRET"],
    "unifi-network": ["UNIFI_NETWORK_API_KEY"], "unifi-protect": ["UNIFI_PROTECT_API_KEY"],
    "second-hass": ["SECOND_HASS_TOKEN"]}, keyed)
k = parse("targets:\n  door: {type: unifi-access, keys: {token: OLD_DOOR_TOKEN}}\n").targets["door"]
check("keys: overrides one slot's key name", (k.key("token"), k.prefix) == ("OLD_DOOR_TOKEN", "DOOR"))
k = parse("targets:\n  unvr: {type: unifi-protect}\n").targets["unvr"]
check("optional slots: named as the others, but not among the ones a target must have",
      (k.key("username"), k.key("password"), k.slots()) == ("UNVR_USERNAME", "UNVR_PASSWORD", ["api_key"]))
k = parse("targets:\n  unvr: {type: unifi-protect, keys: {password: CAMS_PW}}\n").targets["unvr"]
check("... keys: names one", (k.key("password"), k.slots()) == ("CAMS_PW", ["api_key", "password"]))
# files from before the slots existed: a name that's something else's already isn't sent to Protect, and the file loads
for label, text in (
        ("another target's key", "targets:\n  unvr: {type: unifi-protect}\n"
                                 "  cams: {type: frigate, keys: {password: UNVR_PASSWORD}}\n"),
        ("its own API key's", "targets:\n  unvr: {type: unifi-protect, keys: {api_key: UNVR_PASSWORD}}\n"),
        ("a secret source's token", "secret_sources:\n  v: {command: [/usr/bin/v, '{ref}'], token: UNVR_PASSWORD}\n"
                                    "targets:\n  unvr: {type: unifi-protect}\n")):
    k = parse(text).targets["unvr"]
    check(f"an optional slot whose name is {label}: no key, and no error",
          (k.key("password"), k.key("username")) == (None, "UNVR_USERNAME"))
k = parse("targets:\n  slack-cam: {type: unifi-protect, keys: {api_key: CAM_KEY}}\n").targets["slack-cam"]
check("... nor one with SLACK in it", (k.key("username"), k.key("password")) == (None, None))
refused("an optional slot named by keys: is checked as any other",
        "targets:\n  hass: {type: home-assistant}\n  unvr: {type: unifi-protect, keys: {password: HASS_TOKEN}}\n",
        "f.yaml:3: targets.unvr: its password would be HASS_TOKEN, targets.hass's already")
check("a target with nothing under it: on by name, no url (off)", parse("targets:\n  proxmox-backup:\n").targets["proxmox-backup"].urls == [])
check("an IANA zone", parse("gateway: {timezone: Asia/Tokyo}\n").tz.utcoffset(datetime(2026, 1, 1)) == timedelta(hours=9))
check("plugins: registered keys, checked", parse("plugins:\n  monitor: {clients: [192.0.2.1, 192.0.2.2]}\n").plugins["monitor"]
      == {"clients": ("192.0.2.1", "192.0.2.2")})
check("hint templates: {{ }} escapes kept", parse("gateway: {hints: {log: 'see {{x}} {name}'}}\n").hint("log", name="g") == "see {x} g")

# BaseLoader: every scalar a string, so YAML 1.1's booleans and octals never happen
s = parse("gateway: {caller_role: 'on', name: on0101}\ntargets:\n  unifi-network: {site: '0101'}\n")
check("on and 0101 stay strings (BaseLoader)", s.caller_role == "on" and s.targets["unifi-network"].site == "0101")
check("a bare on stays the string on", parse("gateway: {caller_role: on}\n").caller_role == "on")

# --- every refusal names the file and the line ---
refused("an unknown top-level key", "gateway: {}\nnotfiy: none\n", "f.yaml:2: unknown key notfiy")
refused("an unknown gateway key", "gateway:\n  name: gw\n  nmae: x\n", "f.yaml:3: unknown key gateway.nmae")
refused("an unknown target key", "targets:\n  unifi-protect:\n    site: default\n", "f.yaml:3: unknown key targets.unifi-protect.site")
refused("a bad time zone", "gateway:\n  timezone: Mars/Olympus\n", "f.yaml:2: gateway.timezone: an IANA time zone")
refused("a time zone path outside the zone files", "gateway:\n  timezone: ../../etc/passwd\n", "f.yaml:2: gateway.timezone")
refused("an offset out of range", "gateway: {timezone: '+25:00'}\n", "f.yaml:1: gateway.timezone")
refused("a bad type: a list where a value goes", "gateway:\n  name: [a, b]\n", "f.yaml:2: gateway.name: expected a single value")
refused("a bad type: a value where a mapping goes", "gateway: testgw\n", "f.yaml:1: gateway: expected a mapping")
refused("a number out of range", "gateway:\n  certs: {check_hour: 24}\n", "f.yaml:2: gateway.certs.check_hour: a whole number from 0 to 23")
refused("a number that isn't one", "gateway:\n  certs: {min_days: 1e3}\n", "f.yaml:2: gateway.certs.min_days")
refused("a bad gateway name", "gateway: {name: Gateway}\n", "f.yaml:1: gateway.name")
refused("caller_role admin", "gateway: {caller_role: admin}\n", "f.yaml:1: gateway.caller_role: admin")
refused("a relative path", "gateway: {secrets_file: secrets.env}\n", "f.yaml:1: gateway.secrets_file")
refused("a path with ..", "gateway: {state_dir: /var/lib/../../tmp}\n", "f.yaml:1: gateway.state_dir")
# secrets_file and state_dir: strictly below the gateway user's home (install.sh has that user make them)
H = os.path.expanduser("~")
refused("state_dir /etc", "gateway: {state_dir: /etc}\n", "f.yaml:1: gateway.state_dir: a path under the gateway user's home")
refused("state_dir /", "gateway: {state_dir: /}\n", "f.yaml:1: gateway.state_dir: a path under")
refused("secrets_file in /", "gateway: {secrets_file: /secrets.env}\n", "f.yaml:1: gateway.secrets_file: a path under")
refused("state_dir: the home itself", "gateway: {state_dir: '%s'}\n" % H, "f.yaml:1: gateway.state_dir: a path under")
refused("state_dir: ~/ alone", "gateway: {state_dir: ~/}\n", "f.yaml:1: gateway.state_dir")
refused("state_dir: beside the home (a shared prefix)", "gateway: {state_dir: '%s-x/s'}\n" % H, "f.yaml:1: gateway.state_dir: a path under")
refused("state_dir: a trailing /", "gateway: {state_dir: ~/s/}\n", "f.yaml:1: gateway.state_dir: a path under")
refused("state_dir: an empty component", "gateway: {state_dir: ~/a//s}\n", "f.yaml:1: gateway.state_dir: a path under")
refused("state_dir: a . component", "gateway: {state_dir: ~/a/./s}\n", "f.yaml:1: gateway.state_dir: a path under")
refused("state_dir: a trailing ..", "gateway: {state_dir: ~/a/..}\n", "f.yaml:1: gateway.state_dir")
refused("secrets_file in state_dir", "gateway: {state_dir: ~/s, secrets_file: ~/s/secrets.env}\n",
        "f.yaml:1: gateway.secrets_file and gateway.state_dir overlap")
refused("secrets_file in the default state_dir", "gateway:\n  secrets_file: ~/.local/state/labgate/seq\n",
        "f.yaml:2: gateway.secrets_file and gateway.state_dir overlap")
refused("state_dir in the secrets file's place", "gateway:\n  state_dir: ~/.config/labgate/secrets.env\n",
        "f.yaml:2: gateway.secrets_file and gateway.state_dir overlap")
c = parse("gateway: {secrets_file: ~/s/secrets.env, state_dir: '%s/st'}\n" % H)
check("secrets_file and state_dir under the home, as ~/ or spelled out",
      (c.secrets_file, c.state_dir) == (H + "/s/secrets.env", H + "/st"), (c.secrets_file, c.state_dir))
refused("op_bin is gone (secret_sources instead)", "gateway: {op_bin: /usr/local/bin/op}\n",
        "f.yaml:1: unknown key gateway.op_bin")
# refs_file, run_dir, units: the names an install already uses
g = parse("gateway: {refs_file: key-refs, run_dir: /run/gateway, units: {secrets: gw-fetch.service}}\n")
check("refs_file, run_dir and units load; a unit left out keeps its default", (g.refs_file, g.run_dir) == ("key-refs", "/run/gateway")
      and g.units == {"secrets": "gw-fetch.service", "actions": "labgate-actions.service"}, vars(g))
check("units: a template's instance loads", parse("gateway: {units: {secrets: gw-fetch@site.service}}\n").units["secrets"]
      == "gw-fetch@site.service")
check("units: one file's setting doesn't change the defaults", parse("").units["secrets"] == "labgate-secrets.service")
check("run_dir: deeper under /run", parse("gateway: {run_dir: /run/a/b}\n").run_dir == "/run/a/b")
for bad in ("instance", "targets", "max-writes-per-window", "setkey-keys", "source-keys", "slack-webhook",
            "slack-webhook-routine", "lib", "labgate-api", "labgate-ssh", "labgate.yaml", "../key-refs", "/etc/key-refs",
            "a/b", "Keys", "-keys", "", "a", "x" * 33):
    refused(f"refs_file {bad[:24]!r}: one of labgate's own, or not a plain name", f"gateway: {{refs_file: '{bad}'}}\n",
            "f.yaml:1: gateway.refs_file")
for bad in ("/run", "/run/", "/run/../etc", "/run/x/..", "/run//x", "/run/./x", "/run/x/", "/runx", "/tmp/x", "/", "~/x", "run/x", ""):
    refused(f"run_dir {bad!r}: not a directory under /run", f"gateway: {{run_dir: '{bad}'}}\n", "f.yaml:1: gateway.run_dir")
for bad in ("gw-fetch", "@site.service", "gw-fetch.timer", "-x.service", "a b.service", "../x.service", "$(id).service", ".service",
            "x" * 101 + ".service"):
    refused(f"units {bad[:24]!r}: not a service's name", f"gateway:\n  units: {{secrets: '{bad}'}}\n", "f.yaml:2: gateway.units.secrets")
refused("units: one labgate doesn't name", "gateway:\n  units: {slack: x.service}\n", "f.yaml:2: unknown key gateway.units.slack")
refused("units: not a mapping", "gateway: {units: x.service}\n", "f.yaml:1: gateway.units: expected a mapping")
refused("a webhook file under ~", "notify:\n  slack: {webhook_file: ~/hook}\n", "f.yaml:2: notify.slack.webhook_file: an absolute path")
refused("a hint naming a field it doesn't take", "gateway:\n  hints:\n    client_ssh: 'ssh {id}'\n", "f.yaml:3: gateway.hints.client_ssh: {id}")
refused("a hint reaching for an attribute", "gateway:\n  hints:\n    log: '{name.__class__}'\n", "f.yaml:3: gateway.hints.log")
refused("a hint with a format spec", "gateway:\n  hints:\n    log: '{name:>99999}'\n", "f.yaml:3: gateway.hints.log")
refused("a hint with an unbalanced brace", "gateway:\n  hints:\n    log: 'x {'\n", "f.yaml:3: gateway.hints.log: unbalanced")
refused("an unknown hint", "gateway:\n  hints:\n    shell: x\n", "f.yaml:3: unknown key gateway.hints.shell")
refused("notify: a word but none", "notify: slack\n", "f.yaml:1: notify: none, or a slack: mapping")
refused("notify.slack without its webhook file", "notify:\n  slack: {alerts_label: x}\n", "f.yaml:2: notify.slack: webhook_file is required")
refused("notify.slack: a label over 40", "notify:\n  slack: {webhook_file: /w, alerts_label: '%s'}\n" % ("x" * 41), "f.yaml:2: notify.slack.alerts_label")
refused("an unknown notifier", "notify:\n  ntfy: {}\n", "f.yaml:2: unknown key notify.ntfy")
refused("a target type that doesn't exist", "targets:\n  nas: {type: synology, url: https://nas.example}\n", "f.yaml:2: targets.nas.type")
refused("a target with no type that isn't a type's name", "targets:\n  nas:\n    url: https://nas.example\n", "f.yaml:2: targets.nas: no type: line")
refused("a target's bad name", "targets:\n  Unifi_Network: {type: unifi-network}\n", "f.yaml:2: targets.Unifi_Network")
refused("http, not https", "targets:\n  home-assistant:\n    url: http://hass.example:8123\n", "f.yaml:3: targets.home-assistant.url: https://")
refused("a url with a path", "targets:\n  home-assistant: {url: 'https://hass.example/api'}\n", "f.yaml:2: targets.home-assistant.url")
refused("a url with credentials", "targets:\n  home-assistant: {url: 'https://u:p@hass.example'}\n", "f.yaml:2: targets.home-assistant.url")
refused("a list of urls for a type that takes one", "targets:\n  home-assistant:\n    url: [https://a.example, https://b.example]\n",
        "f.yaml:3: targets.home-assistant.url: one URL")
refused("an empty url list", "targets:\n  proxmox-ve: {url: []}\n", "f.yaml:2: targets.proxmox-ve.url: an empty list")
refused("a bad site", "targets:\n  unifi-network: {site: 'a b'}\n", "f.yaml:2: targets.unifi-network.site")
# --- unifi-access's cert_sha256: no default; 64 hex digits, bare or colon pairs, either case, kept lower bare ---
H = "0123456789abcdef" * 4
a = parse("targets:\n  unifi-access: {url: 'https://u.example:12445'}\n").targets["unifi-access"]
check("cert_sha256: unset is None (no shipped default)", a.cert_sha256 is None)
for label, v in (("bare lower", H), ("bare upper", H.upper()),
                 ("openssl's colon pairs", ":".join(H.upper()[i:i + 2] for i in range(0, 64, 2)))):
    a = parse(f"targets:\n  unifi-access: {{cert_sha256: '{v}'}}\n").targets["unifi-access"]
    check(f"cert_sha256: {label} loads as 64 lower-case hex digits", a.cert_sha256 == H, a.cert_sha256)
for label, v in (("63 digits", H[:63]), ("65 digits", H + "0"), ("not hex", "g" + H[1:]), ("empty", ""),
                 ("openssl's whole line", "sha256 Fingerprint=" + H), ("mixed colons", H[:2] + ":" + H[2:]),
                 ("a trailing colon", ":".join(H[i:i + 2] for i in range(0, 64, 2)) + ":"),
                 ("SHA-1 (40 digits)", H[:40])):
    refused(f"cert_sha256: {label} refused at load", f"targets:\n  unifi-access: {{cert_sha256: '{v}'}}\n",
            "f.yaml:2: targets.unifi-access.cert_sha256: the certificate's SHA-256")
refused("cert_sha256: a list refused", "targets:\n  unifi-access:\n    cert_sha256: [a]\n",
        "f.yaml:3: targets.unifi-access.cert_sha256: expected a single value")
pinned = ":".join(H[i:i + 2] for i in range(0, 64, 2))
check("cert_sha256: frigate takes one, or none", [parse(f"targets:\n  frigate: {t}\n").targets["frigate"].cert_sha256
      for t in (f"{{cert_sha256: '{pinned}'}}", "{url: 'https://frigate.example:8971'}")] == [H.lower(), None])
refused("cert_sha256: only unifi-access and frigate take it", f"targets:\n  unifi-protect: {{cert_sha256: '{H}'}}\n",
        "f.yaml:2: unknown key targets.unifi-protect.cert_sha256")
w = parse("targets:\n  proxmox-ve:\n    writes:\n      presets: [vm-power]\n      rules: [POST /x]\n")
w = w.targets["proxmox-ve"].writes
check("writes: presets and rules load (tests/test-labgate-writes.sh has the rest)",
      [n for n, _ in w.presets] == ["vm-power"] and [r.path for r in w.rules] == ["/x"])
refused("writes: a bad rule, with its line", "targets:\n  proxmox-ve:\n    writes:\n      rules: [POST x]\n",
        "f.yaml:4: targets.proxmox-ve.writes.rules")
refused("writes: a word but open", "targets:\n  proxmox-ve: {writes: yes}\n", "f.yaml:2: targets.proxmox-ve.writes")
refused("a plugin that takes no settings", "plugins:\n  reviewer: {}\n", "f.yaml:2: plugins.reviewer: no plugin")
refused("a plugin key it doesn't take", "plugins:\n  monitor: {client: [192.0.2.1]}\n", "f.yaml:2: unknown key plugins.monitor.client")
refused("a plugin value its check refuses", "plugins:\n  monitor:\n    clients: [192.0.2.1, 192.0.2.300]\n", "f.yaml:3: plugins.monitor.clients")
refused("keys: a slot the type doesn't have", "targets:\n  pve:\n    type: proxmox-ve\n    keys: {token: X}\n",
        "f.yaml:4: targets.pve.keys.token: a proxmox-ve target's key slots are token_id, token_secret")
refused("keys: a name that isn't a key's", "targets:\n  home-assistant:\n    keys: {token: hass-token}\n",
        "f.yaml:3: targets.home-assistant.keys.token: a secrets.env key's name")
VSRC = "secret_sources:\n  vault:\n    command: [/usr/bin/bao, read, '{ref}']\n    token: VAULT_GW_TOKEN\n"
refused("keys: a secret source's token, never a device's (the source after the targets)",
        "targets:\n  home-assistant:\n    keys: {token: VAULT_GW_TOKEN}\n" + VSRC,
        "f.yaml:2: targets.home-assistant: its token would be secrets.env's VAULT_GW_TOKEN, "
        "secret_sources.vault's token")
refused("a name whose slot is a secret source's token (the source first)",
        VSRC + "targets:\n  vault-gw: {type: home-assistant}\n",
        "f.yaml:6: targets.vault-gw: its token would be secrets.env's VAULT_GW_TOKEN")
refused("keys: OP_SERVICE_ACCOUNT_TOKEN is reserved, with no source naming it",
        "targets:\n  home-assistant:\n    keys: {token: OP_SERVICE_ACCOUNT_TOKEN}\n",
        "f.yaml:2: targets.home-assistant: its token would be secrets.env's OP_SERVICE_ACCOUNT_TOKEN, which isn't a "
        "device key")
refused("a name whose slot is OP_SERVICE_ACCOUNT_TOKEN, with no source naming it",
        "targets:\n  op-service-account: {type: home-assistant}\n",
        "f.yaml:2: targets.op-service-account: its token would be secrets.env's OP_SERVICE_ACCOUNT_TOKEN")
refused("keys: a Slack-shaped key", "targets:\n  home-assistant: {keys: {token: SLACK_TOKEN}}\n",
        "f.yaml:2: targets.home-assistant: its token would be secrets.env's SLACK_TOKEN")
refused("two targets sharing one key",
        "targets:\n  hass: {type: home-assistant}\n  hass2: {type: home-assistant, keys: {token: HASS_TOKEN}}\n",
        "f.yaml:3: targets.hass2: its token would be HASS_TOKEN, targets.hass's already")
refused("keys: two of one target's slots on one key",
        "targets:\n  pve:\n    type: proxmox-ve\n    keys: {token_id: PVE_TOKEN_SECRET}\n",
        "f.yaml:2: targets.pve: two of its key slots would be PVE_TOKEN_SECRET")

# --- secret_sources: strict, since each command runs with a token (docs/design.md "Secret sources") ---
s = parse("secret_sources:\n  1password:\n    command: [/usr/local/bin/op, read, --no-newline, '{ref}']\n"
          "    token: OP_SERVICE_ACCOUNT_TOKEN\n    env_prefix: OP_\n    env: {OP_CACHE: 'false'}\n"
          "    ref_pattern: 'op://[a-z0-9]+/[a-z0-9]+/[a-z0-9]+'\n"
          "  vault:\n    command: [/usr/bin/bao, kv, get, -field=value, '{ref}']\n    token: VAULT_GW_TOKEN\n"
          "    token_env: BAO_TOKEN\n    env_allow: [BAO_ADDR, SSL_CERT_FILE]\n"
          "    env: {BAO_ADDR: 'https://bao.home.arpa:8200', SSL_CERT_FILE: /etc/ssl/bao.pem, TZ: UTC}\n"
          "    timeout: 5\n    ref_spaces: 'true'\n"
          "  creds:\n    command: [/usr/bin/systemd-creds, decrypt, '{ref}', '-']\n").secret_sources
check("secret_sources: each source's command, token, its variable, env and timeout",
      list(s) == ["1password", "vault", "creds"]
      and s["1password"].command == ("/usr/local/bin/op", "read", "--no-newline", "{ref}")
      and (s["1password"].token, s["1password"].token_env, s["1password"].env, s["1password"].timeout)
      == ("OP_SERVICE_ACCOUNT_TOKEN", "OP_SERVICE_ACCOUNT_TOKEN", {"OP_CACHE": "false"}, 20)
      and (s["vault"].token, s["vault"].token_env, s["vault"].timeout) == ("VAULT_GW_TOKEN", "BAO_TOKEN", 5)
      and s["vault"].env == {"BAO_ADDR": "https://bao.home.arpa:8200", "SSL_CERT_FILE": "/etc/ssl/bao.pem", "TZ": "UTC"}
      and (s["creds"].token, s["creds"].token_env, s["creds"].env) == (None, None, {}), vars(s["vault"]))
check("refs: no spaces unless ref_spaces; ref_pattern narrows",
      not s["creds"].ref_ok("op://Vault/pve item/x") and s["vault"].ref_ok("op://Vault/pve item/x")
      and s["1password"].ref_ok("op://abc/def/ghi") and not s["1password"].ref_ok("op://Abc/def/ghi")
      and not s["1password"].ref_ok("op://abc/def") and not s["vault"].ref_ok("-x") and not s["vault"].ref_ok(" x"))
check("a source's definition changes with its command, env, token and reference rules",
      len({repr(src.definition()) for src in s.values()}) == 3)
SRC = "secret_sources:\n  v:\n"
CMD = "    command: [/usr/bin/bao, '{ref}']\n"
w = {h: parse(SRC + CMD + (f"    wait_for: {h}\n" if h else "")).secret_sources["v"]
     for h in (None, "vault.example.com", "vault", "a-b.example", "x" * 63 + ".example")}
check("wait_for: a host name, none unless it's set", [s.wait_for for s in w.values()] == list(w), [s.wait_for for s in w.values()])
check("wait_for isn't part of a source's definition: adding it doesn't drop the values already fetched",
      len({repr(s.definition()) for s in w.values()}) == 1)
for bad in ("https://vault.example.com", "vault.example.com:8200", "vault.example.com/x", "a b", "-a.example", "a-.example",
            "a..example", "a.example.", "", "a_b.example", "[2001:db8::1]", "x" * 64 + ".example", "a." * 127 + "com"):
    refused(f"wait_for {bad[:24]!r}: not a host name", SRC + CMD + f"    wait_for: '{bad}'\n",
            "f.yaml:4: secret_sources.v.wait_for: a host name")
refused("wait_for: a list", SRC + CMD + "    wait_for: [a.example]\n", "f.yaml:4: secret_sources.v.wait_for: expected a single value")
for name, body, want in (
        ("no command", "    token: T\n", "f.yaml:2: secret_sources.v: command is required"),
        ("a command that isn't a list", "    command: /usr/bin/bao kv get {ref}\n", "f.yaml:3: secret_sources.v.command: a list"),
        ("a command of one item", "    command: ['{ref}']\n", "f.yaml:3: secret_sources.v.command: a list"),
        ("a relative program", "    command: [bao, '{ref}']\n", "f.yaml:3: secret_sources.v.command's program: an absolute path"),
        ("a program under ~", "    command: [~/bin/bao, '{ref}']\n", "f.yaml:3: secret_sources.v.command's program: an absolute path"),
        *((f"a program path {v!r}", f"    command: ['{v}', '{{ref}}']\n",
           "f.yaml:3: secret_sources.v.command's program: a plain absolute path")
          for v in ("//usr/bin/bao", "/usr/bin/bao/", "/usr//bin/bao", "/usr/./bin/bao")),
        ("{ref} in the program", "    command: ['/usr/bin/{ref}', x]\n", "f.yaml:3: secret_sources.v.command: {ref} must be a whole"),
        ("no {ref}", "    command: [/usr/bin/bao, kv, get]\n", "f.yaml:3: secret_sources.v.command: {ref} exactly once"),
        ("{ref} twice", "    command: [/usr/bin/bao, '{ref}', '{ref}']\n", "f.yaml:3: secret_sources.v.command: {ref} exactly once, as a whole argument (found 2)"),
        ("{ref} joined to an option", "    command: [/usr/bin/bao, '--path={ref}']\n", "f.yaml:3: secret_sources.v.command: {ref} must be a whole"),
        ("{ref} inside a word", "    command: [/usr/bin/sops, -d, '[\"{ref}\"]']\n", "f.yaml:3: secret_sources.v.command: {ref} must be a whole"),
        ("an argument with a line break", '    command: [/usr/bin/bao, "a\\nb", "{ref}"]\n', "f.yaml:3: secret_sources.v.command: one line"),
        ("an argument that isn't a value", "    command: [/usr/bin/bao, [a], '{ref}']\n", "f.yaml:3: secret_sources.v.command: expected a single value"),
        ("an unknown key", "    command: [/usr/bin/bao, '{ref}']\n    shell: true\n", "f.yaml:4: unknown key secret_sources.v.shell"),
        ("a token that isn't a key's name", "    command: [/usr/bin/bao, '{ref}']\n    token: vault-token\n", "f.yaml:4: secret_sources.v.token: a secrets.env key's name"),
        ("the targets list as a token", "    command: [/usr/bin/bao, '{ref}']\n    token: HL_TARGETS\n", "f.yaml:4: secret_sources.v.token: HL_TARGETS isn't"),
        ("a URL key as a token", "    command: [/usr/bin/bao, '{ref}']\n    token: VAULT_URL\n", "f.yaml:4: secret_sources.v.token: VAULT_URL isn't"),
        ("a Slack key as a token", "    command: [/usr/bin/bao, '{ref}']\n    token: SLACK_HOOK\n", "f.yaml:4: secret_sources.v.token: SLACK_HOOK isn't"),
        ("token_env without a token", "    command: [/usr/bin/bao, '{ref}']\n    token_env: BAO_TOKEN\n", "f.yaml:4: secret_sources.v.token_env: only with a token"),
        ("token_env PATH", "    command: [/usr/bin/bao, '{ref}']\n    token: T\n    token_env: PATH\n", "f.yaml:5: secret_sources.v.token_env: PATH is set by labgate"),
        ("token_env LD_PRELOAD", "    command: [/usr/bin/bao, '{ref}']\n    token: LD_PRELOAD\n", "f.yaml:4: secret_sources.v.token_env: LD_PRELOAD is set by labgate"),
        ("env HOME", "    command: [/usr/bin/bao, '{ref}']\n    env: {HOME: /root}\n", "f.yaml:4: secret_sources.v.env.HOME: set by labgate"),
        ("env LD_PRELOAD", "    command: [/usr/bin/bao, '{ref}']\n    env: {LD_PRELOAD: /tmp/x.so}\n", "f.yaml:4: secret_sources.v.env.LD_PRELOAD"),
        ("env PYTHONPATH", "    command: [/usr/bin/bao, '{ref}']\n    env: {PYTHONPATH: /tmp}\n", "f.yaml:4: secret_sources.v.env.PYTHONPATH"),
        ("env the token's variable", "    command: [/usr/bin/bao, '{ref}']\n    token: BAO_TOKEN\n    env: {BAO_TOKEN: x}\n",
         "f.yaml:5: secret_sources.v.env.BAO_TOKEN: the token's variable"),
        ("env a lower-case name", "    command: [/usr/bin/bao, '{ref}']\n    env: {bao_addr: x}\n", "f.yaml:4: secret_sources.v.env.bao_addr"),
        ("env a name nothing allows", "    command: [/usr/bin/bao, '{ref}']\n    env: {BAO_ADDR: x}\n",
         "f.yaml:4: secret_sources.v.env.BAO_ADDR: not allowed"),
        ("env a name outside its prefix", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: BAO_\n    env: {VAULT_ADDR: x}\n",
         "f.yaml:5: secret_sources.v.env.VAULT_ADDR: not allowed"),
        ("env a proxy without env_allow", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: BAO_\n    env: {HTTPS_PROXY: x}\n",
         "f.yaml:5: secret_sources.v.env.HTTPS_PROXY: not allowed"),
        ("env SSL_CERT_FILE without env_allow", "    command: [/usr/bin/bao, '{ref}']\n    env: {SSL_CERT_FILE: /tmp/ca}\n",
         "f.yaml:4: secret_sources.v.env.SSL_CERT_FILE: not allowed"),
        ("env GODEBUG without env_allow", "    command: [/usr/bin/bao, '{ref}']\n    env: {GODEBUG: x509ignoreCN=0}\n",
         "f.yaml:4: secret_sources.v.env.GODEBUG: not allowed"),
        ("env_prefix steering proxies", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: HTTPS_\n",
         "f.yaml:4: secret_sources.v.env_prefix: HTTPS_ starts like"),
        ("env_prefix steering git", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: GIT_\n", "f.yaml:4: secret_sources.v.env_prefix: GIT_"),
        ("env_prefix steering XDG", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: XDG_\n", "f.yaml:4: secret_sources.v.env_prefix: XDG_"),
        ("env_prefix steering Java", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: JAVA_\n", "f.yaml:4: secret_sources.v.env_prefix: JAVA_"),
        ("env_prefix steering OpenSSL", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: OPENSSL_\n", "f.yaml:4: secret_sources.v.env_prefix: OPENSSL_"),
        ("env_prefix the loader's", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: LD_\n", "f.yaml:4: secret_sources.v.env_prefix"),
        ("env_prefix too short", "    command: [/usr/bin/bao, '{ref}']\n    env_prefix: B_\n", "f.yaml:4: secret_sources.v.env_prefix: an environment"),
        ("env_allow LD_PRELOAD", "    command: [/usr/bin/bao, '{ref}']\n    env_allow: [LD_PRELOAD]\n", "f.yaml:4: secret_sources.v.env_allow: LD_PRELOAD"),
        ("env_allow GLIBC_TUNABLES", "    command: [/usr/bin/bao, '{ref}']\n    env_allow: [GLIBC_TUNABLES]\n", "f.yaml:4: secret_sources.v.env_allow: GLIBC_TUNABLES"),
        ("env_allow LUA_PATH", "    command: [/usr/bin/bao, '{ref}']\n    env_allow: [LUA_PATH]\n", "f.yaml:4: secret_sources.v.env_allow: LUA_PATH"),
        *((f"env_allow {n}", f"    command: [/usr/bin/bao, '{{ref}}']\n    env_allow: [{n}]\n",
           f"f.yaml:4: secret_sources.v.env_allow: {n}") for n in
          ("OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "SSLKEYLOGFILE", "DOTNET_STARTUP_HOOKS",
           "CORECLR_PROFILER_PATH", "CLASSPATH", "GEM_PATH", "GIT_EXEC_PATH", "GIT_SSH_COMMAND", "GIT_CONFIG_GLOBAL",
           "PAGER", "EDITOR")),
        ("env_allow PATH","    command: [/usr/bin/bao, '{ref}']\n    env_allow: [PATH]\n", "f.yaml:4: secret_sources.v.env_allow: PATH"),
        ("env_allow not a list", "    command: [/usr/bin/bao, '{ref}']\n    env_allow: BAO_ADDR\n", "f.yaml:4: secret_sources.v.env_allow: a list"),
        ("ref_spaces not a boolean", "    command: [/usr/bin/bao, '{ref}']\n    ref_spaces: yes\n", "f.yaml:4: secret_sources.v.ref_spaces: true or false"),
        ("ref_pattern not a regex", "    command: [/usr/bin/bao, '{ref}']\n    ref_pattern: 'a('\n", "f.yaml:4: secret_sources.v.ref_pattern: not a regular expression"),
        ("a timeout out of range", "    command: [/usr/bin/bao, '{ref}']\n    timeout: 0\n", "f.yaml:4: secret_sources.v.timeout: a whole number from 1 to 120"),
        ("a timeout too long", "    command: [/usr/bin/bao, '{ref}']\n    timeout: 121\n", "f.yaml:4: secret_sources.v.timeout")):
    refused(f"secret_sources: {name}", SRC + body, want)
refused("secret_sources: a bad name", "secret_sources:\n  Vault:\n    command: [/usr/bin/bao, '{ref}']\n",
        "f.yaml:2: secret_sources.Vault: a source's name")
refused("secret_sources: a name with a colon", "secret_sources:\n  'a:b':\n    command: [/usr/bin/bao, '{ref}']\n",
        "f.yaml:2: secret_sources.a:b: a source's name")
import re
REPO = os.path.dirname(LIB)
blocks = [b for b in re.findall(r"```yaml\n(.*?)```", open(os.path.join(REPO, "docs", "design.md")).read(), re.S)
          if b.startswith("secret_sources:")]
loaded = [list(parse(b).secret_sources) for b in blocks]
check("docs/design.md: every secret_sources example loads as written",
      loaded == [["1password"], ["1password"], ["creds"], ["sops"], ["bitwarden"], ["openbao"]], loaded)
ex = open(os.path.join(REPO, "packaging", "config", "labgate.yaml.example")).read()
block = ex[ex.index("# secret_sources:"):].split("\n\n")[0]
block = "\n".join(l[2:] for l in block.splitlines())
check("labgate.yaml.example: its secret_sources example loads uncommented",
      list(parse(block).secret_sources) == ["1password"], block)
from labgate import config as cfgmod
check("a reference's ref: never an option, a space, a line break, at most 256",
      all(cfgmod.SECRET_REF.fullmatch(r) for r in ("op://Vault/pve-item/credential", "secret/labgate/udm", "/etc/labgate/creds/udm.cred",
                                                  "0f3c2a1b-9d4e-4b6f-8a7c-1e2d3c4b5a69", "a" * 256))
      and not any(cfgmod.SECRET_REF.fullmatch(r) for r in ("-x", "--output=/tmp/x", " op://x", "a\nb", "a\x00b", "a" * 257, "",
                                                          "op://x?attribute=otp", "$(id)", "`id`", "a;b", "~/x", "a'b", 'a"b',
                                                          "op://Vault/pve item/credential")))
refused("a key set twice", "gateway:\n  name: a1\n  name: b2\n", "f.yaml:3: gateway.name: set twice")
refused("an anchor", "gateway: &g {name: gw}\n", "f.yaml:1: an anchor (&)")
refused("an alias", "gateway:\n  name: gw\nx: *g\n", "f.yaml:3: an alias (*)")
refused("a tag", "gateway:\n  name: !!str gw\n", "f.yaml:2: a tag (!)")
refused("a python tag", "gateway: !!python/object:os.system {}\n", "f.yaml:1: a tag (!)")
refused("two documents", "gateway: {}\n---\ngateway: {}\n", "f.yaml:")
refused("YAML that doesn't parse", "gateway: {name: gw\n", "f.yaml:")
refused("a top level that isn't a mapping", "- a\n- b\n", "f.yaml:1: the file: expected a mapping")

# --- the file itself: read() checks it before it's parsed ---
def readerr(name, path, want, owner=None):
    try:
        config.read(path, os.getuid() if owner is None else owner)
    except config.ConfigError as e:
        check(name, want in str(e) and str(e).startswith(path), str(e)); return
    check(name, False, "read")
f = os.path.join(T, "labgate.yaml")
open(f, "w").write("gateway: {}\n"); os.chmod(f, 0o644)
check("read: a 0644 file of the entry's owner", config.read(f, os.getuid()) == "gateway: {}\n")
os.chmod(f, 0o664); readerr("read: group-writable refused", f, "writable by group or other (mode 664")
os.chmod(f, 0o646); readerr("read: other-writable refused", f, "writable by group or other")
os.chmod(f, 0o644)
if os.getuid() == 0:
    os.chown(f, 12345, -1); readerr("read: owned by someone but root and the entry's owner refused", f, "owned by uid 12345", owner=0)
    os.chown(f, 0, -1)
else:
    readerr("read: owned by someone but root and the entry's owner refused", f, f"owned by uid {os.getuid()}", owner=os.getuid() + 1)
os.symlink(f, os.path.join(T, "link.yaml")); readerr("read: a symlink refused", os.path.join(T, "link.yaml"), "can't be opened")
os.mkdir(os.path.join(T, "dir.yaml")); readerr("read: a directory refused", os.path.join(T, "dir.yaml"), "not a regular file")
os.mkfifo(os.path.join(T, "fifo.yaml")); readerr("read: a FIFO refused, without blocking", os.path.join(T, "fifo.yaml"), "not a regular file")
readerr("read: a missing file refused", os.path.join(T, "none.yaml"), "can't be opened (FileNotFoundError)")
big = os.path.join(T, "big.yaml"); open(big, "w").write("#" * (64 * 1024) + "\n"); os.chmod(big, 0o644)
readerr("read: over 64 KiB refused", big, "over 64 KiB")
ok64 = os.path.join(T, "ok64.yaml"); open(ok64, "w").write("#" * (64 * 1024 - 1) + "\n"); os.chmod(ok64, 0o644)
check("read: exactly 64 KiB is fine", len(config.read(ok64, os.getuid())) == 64 * 1024)
bad = os.path.join(T, "latin.yaml"); open(bad, "wb").write(b"gateway: {name: \xe9}\n"); os.chmod(bad, 0o644)
readerr("read: not UTF-8 refused", bad, "not UTF-8")

sys.path.insert(0, os.path.abspath("tests")); import labgatecore
def load_hl(path, name):
    return labgatecore.load(path, name)   # labgate's modules afresh each time (tests/labgatecore.py)

# --- hl from an install of its own (lib/ and labgate.yaml beside it): a file it can't use refuses every call ---
gw = os.path.join(T, "gw"); os.mkdir(gw)
shutil.copy(HL, os.path.join(gw, "hl")); shutil.copytree(LIB, os.path.join(gw, "lib"))
os.makedirs(os.path.join(gw, "lib", "plugins"), exist_ok=True)   # one plugin, so a target can't take its name
with open(os.path.join(gw, "lib", "plugins", "demo.py"), "w") as fh:
    fh.write("PLUGIN_API = 1\n\ndef register(api):\n    pass\n")
cfgf = os.path.join(gw, "labgate.yaml")
home = os.path.join(T, "home"); os.mkdir(home)
def run(text, *args, mode=0o644, role="agent"):
    with open(cfgf, "w") as fh: fh.write(text)
    os.chmod(cfgf, mode)
    audit = os.path.join(T, "audit.log")
    if os.path.exists(audit): os.unlink(audit)
    env = {"PATH": os.environ["PATH"], "HOME": home, "HL_RESTRICTED": "1", "HL_ROLE": role, "HL_AUDIT_FILE": audit,
           "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22"}
    p = subprocess.run([sys.executable, "-I", os.path.join(gw, "hl"), *args], env=env, capture_output=True, text=True, timeout=30)
    return p.returncode, p.stderr.strip(), open(audit).read() if os.path.exists(audit) else ""
rc, err, log = run("gateway:\n  name: gw\n  colour: blue\n", "check")
check("hl: an unknown key refuses the call, naming the file and line", rc == 3 and err == f"hl: {cfgf}:3: unknown key gateway.colour "
      "(known: caller_role, certs, hints, max_download_mib, max_listen_events, max_listen_seconds, max_listeners, max_response_mib, max_upload_mib, max_writes_per_window, name, refs_file, run_dir, secrets_file, state_dir, timezone, units)", err)
check("hl: the refusal is in the audit log (reason bad-config), nothing else ran", "event=refused" in log and "reason=bad-config" in log
      and log.count("\n") == 1, log)
check("hl: nothing written under the state directory's default", not os.path.exists(os.path.join(home, ".local")))
for args in (["--help"], ["--slack-flush"], ["--fetch-secrets"], ["udm", "GET", "/x"], ["setkey", "X"]):
    rc, err, _ = run("notify: maybe\n", *args)
    check(f"hl: every call refused ({' '.join(args)})", rc == 3 and err.startswith(f"hl: {cfgf}:1: notify"), err)
# A file it can't use counts as a notifier with no webhook: a refusal labgate-ssh posts then is logged unreported, not
# taken as notify: none's unnotified
with open(cfgf, "w") as fh: fh.write("notify: maybe\n")
os.chmod(cfgf, 0o644)
p = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                    "from labgate import gateway, policy; "
                    "print(bool(gateway.CONFIG_ERROR), gateway.NOTIFIER, policy.notifying())",
                    os.path.join(gw, "lib")], env={"PATH": os.environ["PATH"], "HOME": home}, capture_output=True,
                   text=True, timeout=30)
check("hl: a bad labgate.yaml isn't taken as notify: none", p.stdout.split() == ["True", "slack", "True"],
      (p.stdout, p.stderr[-300:]))
# A real notify: none file, loaded through gateway: a restricted write's start line is marked
# reason=unnotified, and nothing is posted, spooled or grouped (the call itself then fails: nothing listens on :9)
# writes: open: a write with no writes: line is refused before its start line
none_yaml = "notify: none\ntargets:\n  hass: {type: home-assistant, url: 'https://127.0.0.1:9', writes: open}\n"
with open(cfgf, "w") as fh: fh.write(none_yaml)
os.chmod(cfgf, 0o644)
p = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                    "from labgate import gateway, policy; "
                    "print(gateway.CONFIG_ERROR, gateway.NOTIFIER, policy.notifying())",
                    os.path.join(gw, "lib")], env={"PATH": os.environ["PATH"], "HOME": home}, capture_output=True,
                   text=True, timeout=30)
check("hl: notify: none loaded through gateway: NOTIFIER none", p.stdout.split() == ["None", "none", "False"],
      (p.stdout, p.stderr[-300:]))
rc, err, log = run(none_yaml, "hass", "POST", "/api/services/light/turn_on", role="agent")   # the public role
start = [l for l in log.splitlines() if l.endswith(" status=start")]
check("hl: notify: none: a restricted write's start line marked reason=unnotified", len(start) == 1 and
      start[0].startswith("event=call ") and start[0].endswith(
          "role=agent target=hass method=POST path=/api/services/light/turn_on reason=unnotified status=start"), log)
state = os.path.join(home, ".local", "state", "labgate")
slack_state = [n for n in os.listdir(state) if n.startswith("slack")] if os.path.isdir(state) else None
grouping = os.path.join(state, "slack-group.json")   # the write budget still counts with notify: none
budgets_only = slack_state == ["slack-group.json"] and all(k.startswith("budget:") for k in json.load(open(grouping)))
check("hl: notify: none: the write posted, spooled and grouped nothing (no unreported line; its state directory, "
      "seq file and all, has no slack state but the write budget's)",
      "event=unreported" not in log and os.path.isfile(os.path.join(state, "seq")) and budgets_only,
      (slack_state, log))
rc, err, _ = run("gateway: {}\n", "check", mode=0o666)
check("hl: a group-writable file refuses", rc == 3 and "writable by group or other" in err, err)
os.unlink(cfgf)
p = subprocess.run([sys.executable, "-I", os.path.join(gw, "hl"), "check"], env={"PATH": os.environ["PATH"], "HOME": home},
                   capture_output=True, text=True, timeout=30)
check("hl: no labgate.yaml refuses", p.returncode == 3 and "labgate.yaml: can't be opened (FileNotFoundError)" in p.stderr, p.stderr)
rc, err, _ = run("targets:\n  check: {type: home-assistant, url: https://hass.example}\n", "check")
check("hl: a target named after one of hl's own words refused", rc == 3 and
      err.startswith(f"hl: {cfgf}:2: targets.check: check is one of labgate-api's own words"), err)
rc, err, _ = run("targets:\n  demo: {type: home-assistant, url: https://hass.example}\n", "check")
check("hl: a target named after a plugin refused (the install's lib/plugins/demo.py)", rc == 3 and
      err.startswith(f"hl: {cfgf}:2: targets.demo: demo is a plugin's (lib/plugins/demo.py)"), err)
rc, err, _ = run("targets:\n  github: {type: home-assistant, url: https://hass.example}\n", "check")
check("hl: a key slot that is a plugin's secret refused (GITHUB_TOKEN)", rc == 3 and
      err.startswith(f"hl: {cfgf}:2: targets.github: its token would be GITHUB_TOKEN, a plugin's secret"), err)
rc, err, _ = run("targets:\n  hass: {type: home-assistant, url: https://hass.example, keys: {token: MAIL_PASSWORD}}\n",
                 "check")
check("hl: a keys: line naming a plugin's secret refused (MAIL_*)", rc == 3 and
      err.startswith(f"hl: {cfgf}:2: targets.hass: its token would be MAIL_PASSWORD, a plugin's secret"), err)
box = "keys: {token: MAILBOX_AWS_PASSWORD}"
rc, err, _ = run(f"targets:\n  hass: {{type: home-assistant, url: https://hass.example, {box}}}\n", "check")
check("hl: a mailbox's password refused too (MAILBOX_*)", rc == 3 and
      err.startswith(f"hl: {cfgf}:2: targets.hass: its token would be MAILBOX_AWS_PASSWORD, a plugin's secret"), err)

# A device not listed is off; one listed without a url too; a targets file still decides there
open(cfgf, "w").write("targets:\n  hass: {type: home-assistant, url: https://hass.example}\n  pbs: {type: proxmox-backup}\n")
os.chmod(cfgf, 0o644)
sub = load_hl(os.path.join(gw, "hl"), "hl_sub")
check("hl: only the devices listed with a url are enabled", sub.CONFIG_ERROR is None and sub.enabled_targets({}) == ["hass"],
      (sub.CONFIG_ERROR, sub.enabled_targets({})))
check("hl: a device without a url can't be called", sub.TARGETS["hass"].base({}) == "https://hass.example/api")
open(cfgf, "w").write("targets:\n  hass: {type: home-assistant, url: https://hass.example}\n"
                      "  pbs: {type: proxmox-backup}\n")
sub = load_hl(os.path.join(gw, "hl"), "hl_sub")   # back to the file the checks below read
try:
    sub.TARGETS["pbs"].base({}); check("hl: pbs without a url refuses", False)
except SystemExit as e:
    check("hl: pbs without a url refuses", str(e.code) == f"labgate-api: pbs has no url in {cfgf}", e.code)
check("hl: public defaults for what the file leaves out (no Slack: no webhook, post() says no)",
      sub.WEBHOOK_FILE is None and sub.ROUTINE_WEBHOOK_FILE is None and sub.post("x") is False and sub.CALLER_ROLE == "agent"
      and "agent" in sub.ROLES and "claude" not in sub.ROLES)

# The names in use: the defaults', then an install's own
def names():
    sec, pol = sys.modules["labgate.secrets"], sys.modules["labgate.policy"]
    pol.TIMER_KINDS.add("write")   # as a plugin's timed action does
    return (os.path.relpath(sec.REFS_FILE, os.path.realpath(gw)), sec.CACHE_FILE, sec.UNIT,
            re.findall(r"[a-z-]+[.]service", pol._group_summary("write", 3)))
got = names()
check("hl: by default the refs file, the copy and the units are where they always were",
      got == ("secret-refs", "/run/labgate/secrets", "labgate-secrets.service", ["labgate-actions.service"]), got)
open(cfgf, "w").write("gateway:\n  refs_file: key-refs\n  run_dir: /run/gateway\n"
                      "  units: {secrets: gw-fetch.service, actions: gw-timer.service}\n")
load_hl(os.path.join(gw, "hl"), "hl_names")
got = names()
check("hl: ... and labgate.yaml's when it sets them, the Slack summary's too",
      got == ("key-refs", "/run/gateway/secrets", "gw-fetch.service", ["gw-timer.service"]), got)
# plugins/ is looked for beside the labgate package, wherever that is
def plugin_dir(lib):
    return subprocess.run([sys.executable, "-I", "-c", "import sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1]); "
                           "from labgate import gateway; print(gateway.PLUGIN_DIR)", lib], capture_output=True, text=True).stdout.strip()
other = os.path.join(os.path.realpath(T), "elsewhere")
shutil.copytree(LIB, other)
check("the plugin directory is lib/plugins in a normal install", plugin_dir(LIB) == os.path.join(os.path.realpath(LIB), "plugins"),
      plugin_dir(LIB))
check("... and beside the package when it's installed somewhere else", plugin_dir(other) == os.path.join(other, "plugins"), plugin_dir(other))
sys.exit(1 if fails else 0)
PY
