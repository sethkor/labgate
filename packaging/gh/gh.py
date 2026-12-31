"""gh: the GitHub writes gateway for an agent's bot account, on a labgate instance of its own (docs/github.md).

A plugin shipped with labgate: packaging/gh/install-gh.sh installs it at /etc/labgate/lib/plugins/gh.py (root, 0644),
with labgate's site-data scanner (tools/scan_site_data.py) beside the core at /etc/labgate/lib/scan_site_data.py. It
adds target gh (opt-in: name it in the instance's targets file), enabled once GITHUB_TOKEN is in secrets.env:

- `gh <METHOD> <path> [body]`: one REST call to GitHub's API as the bot account. Reads (GET, HEAD) of /user,
  /rate_limit and the listed repositories, journal only. Writes, in the listed repositories only and nothing else: a
  new issue, a comment, labels added or removed, closing an issue, a new pull request from a branch into the default
  branch, editing the title or body of an issue, comment or pull request the bot wrote, and closing the bot's own open
  pull request that nobody approved. Each write is posted before it's sent, as labgate's device writes are.
- `gh invitations`: accept the bot's pending invitations to listed repositories (only with accept_invitations).

Refused always, for every role: merging, reviews (so approving), reopening, editing anyone else's text, adding or
removing a protected label and closing an issue that has one, settings, releases, contents and workflow files, keys,
secrets, collaborators, GraphQL, every other DELETE. Off unless set: re-running a run of a listed workflow (rerun),
starting a listed workflow on a branch (dispatch), accepting invitations (accept_invitations).

Policy in code, identifiers in config. Here, and reviewed with every release: the writes (method, path and body
fields), and the checks behind them. In labgate.yaml (plugins.gh): the bot's login, its repositories (each public or
not, and its default branch), the protected labels, the denylist and the extras. A labgate.yaml edit can't add a kind
of write. Text sent to a repository marked public (titles, bodies, labels) is scanned with the site-data scanner and
the denylist first, and refused on a hit (fail closed: no denylist set, or no scanner, refuses those writes).

A GitHub gateway is its own trust domain: gh calls are refused on a gateway that also has device targets, another
plugin's target or another plugin's role (policy.other_targets), so the bot's token and device keys never share a guest.
Standard library and labgate's own modules only.
"""
import html
import re
import unicodedata
import urllib.parse

from labgate import config, gateway, http, policy, targets, writes
from labgate import help as helpdoc  # not the builtin help
from labgate.targets import Target

PLUGIN_API = 1
SECRET_KEYS = ("GITHUB_TOKEN",)   # no device target's key may be the bot's token (labgate reads this line as text)
NAME = "gh"
# the bot's token, in secrets.env (setkey GITHUB_TOKEN)
TOKEN = "GITHUB_TOKEN"  # noqa: S105 (a secrets.env key's name, not a value)
API = "https://api.github.com"

LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}")
REPO = re.compile(r"(?!\.\.?\Z)[A-Za-z0-9._-]{1,100}")
# A branch name: the safe characters, nothing git refuses, no owner: (a fork's branch)
BRANCH = re.compile(r"(?![./-])(?!.*(?:\.\.|//|/\.|@\{|\.lock(?:/|\Z)|[./]\Z))[A-Za-z0-9._/-]{1,200}")
WORKFLOW = re.compile(r"[A-Za-z0-9._-]{1,100}\.ya?ml")
API_URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]+){0,4}")
LABEL = re.compile(r"[^\x00-\x1f\x7f]{1,50}")
N = r"[1-9][0-9]{0,9}"
CLOSE_REASONS = ("completed", "not_planned", "duplicate")
REVIEWS_MAX = 99            # one page of 100: more fails closed (an approval can't be ruled out)
INVITATION_PAGES = 10       # 100 a page

# The writes: (name, method, the path after /repos/<owner>/<repo>, the body's allowed fields). Nothing else is sent.
NEW_ISSUE = ("new-issue", "POST", r"/issues", {"title", "body", "labels"})
ISSUE_EDIT = ("issue-edit", "PATCH", rf"/issues/{N}", {"title", "body", "state", "state_reason"})
COMMENT = ("comment", "POST", rf"/issues/{N}/comments", {"body"})
COMMENT_EDIT = ("comment-edit", "PATCH", rf"/issues/comments/{N}", {"body"})
LABELS = ("labels", "POST", rf"/issues/{N}/labels", {"labels"})
UNLABEL = ("unlabel", "DELETE", rf"/issues/{N}/labels/[^/]+", set())
NEW_PR = ("new-pr", "POST", r"/pulls", {"title", "body", "head", "base"})
PR_EDIT = ("pr-edit", "PATCH", rf"/pulls/{N}", {"title", "body", "state"})
RERUN = ("rerun", "POST", rf"/actions/(?:runs/{N}/(?:rerun|rerun-failed-jobs)|jobs/{N}/rerun)", set())
DISPATCH = ("dispatch", "POST", r"/actions/workflows/([^/]+)/dispatches", {"ref"})
WRITES = (NEW_ISSUE, ISSUE_EDIT, COMMENT, COMMENT_EDIT, LABELS, UNLABEL, NEW_PR, PR_EDIT, RERUN, DISPATCH)
INVITATION = ("invitation", "PATCH", rf"/user/repository_invitations/{N}", set())
INVITE_PERMISSIONS = ("read", "triage", "write", "maintain")   # never admin: a person accepts that one
READS = ("/user", "/rate_limit")   # besides the listed repositories' own paths


# --- labgate.yaml's plugins.gh ---------------------------------------------------------------------------------------

def _null(node):
    return isinstance(node, config.yaml.ScalarNode) and node.value in ("", "~", "null")


def _items(node):
    return [] if _null(node) else node.value if isinstance(node, config.yaml.SequenceNode) else [node]


def _bool(path, node, key):
    v = config._scalar(path, node, key).lower()
    if v not in ("true", "false", "yes", "no"):
        raise config._err(path, node, f"{key}: true or false")
    return v in ("true", "yes")


def _api_url(path, node, key):
    """GitHub's API's address; its port, when it names one, 1 to 65535."""
    v = config._matching(API_URL, "https://<host>[:port][/path], no trailing /")(path, node, key)
    port = re.match(r"https://[^:/]+:([0-9]+)", v)
    if port and not 1 <= int(port.group(1)) <= 65535:
        raise config._err(path, node, f"{key}: the port must be 1 to 65535")
    return v


def _repo_key(path, node, key, name):
    owner, _, repo = name.partition("/")
    if not (LOGIN.fullmatch(owner) and REPO.fullmatch(repo)):
        raise config._err(path, node, f"{key}: {name[:60]!r} isn't owner/repository")
    return name.casefold()   # GitHub's names ignore case


def _repos(path, node, key):
    """{owner/repo, casefolded: {"public": bool, "base": the default branch}}."""
    out = {}
    for name, (knode, vnode) in config._mapping(path, node, key).items():
        opts = {"public": False, "base": "main"}
        if not _null(vnode):
            e = config._mapping(path, vnode, f"{key}.{name}")
            config._check_keys(path, e, {"public", "base"}, f"{key}.{name}")
            if "public" in e:
                opts["public"] = _bool(path, e["public"][1], f"{key}.{name}.public")
            if "base" in e:
                opts["base"] = config._matching(BRANCH, "a branch name")(path, e["base"][1], f"{key}.{name}.base")
        out[_repo_key(path, knode, key, name)] = opts
    return out


def _labels(path, node, key):
    out = []
    for n in _items(node):
        v = config._scalar(path, n, key)
        if not LABEL.fullmatch(v) or not v.strip():
            raise config._err(path, n, f"{key}: {v[:40]!r} isn't a label name")
        out.append(fold(v))
    return frozenset(out)


def _workflows(path, node, key):
    """{owner/repo: (workflow file names)}: rerun's and dispatch's."""
    out = {}
    for name, (knode, vnode) in config._mapping(path, node, key).items():
        files = []
        for n in _items(vnode):
            v = config._scalar(path, n, f"{key}.{name}")
            if not WORKFLOW.fullmatch(v):
                raise config._err(path, n, f"{key}.{name}: {v[:40]!r} isn't a workflow file name (open-pr.yml)")
            files.append(v)
        out[_repo_key(path, knode, key, name)] = tuple(files)
    return out


def settings():
    """plugins.gh, read at each call (checked once the plugins have loaded, labgate.cli)."""
    s = gateway.CFG.plugins.get(NAME, {})
    return {"bot": s.get("bot"), "repos": s.get("repos", {}),
            "protected_labels": s.get("protected_labels", frozenset()),
            "denylist": s.get("denylist"), "api_url": s.get("api_url", API), "rerun": s.get("rerun", {}),
            "dispatch": s.get("dispatch", {}), "accept_invitations": s.get("accept_invitations", False)}


# --- the gate: method, path and body, before the token is read -------------------------------------------------------

def fold(name):
    """A label name as compared with protected_labels: NFKD with combining marks dropped, trimmed, casefolded
    (GitHub trims and ignores case), and format characters (zero-width, bidi) dropped, so an accented, fullwidth or
    padded look-alike of a protected label counts as it."""
    d = unicodedata.normalize("NFKD", name)
    return "".join(c for c in d if not unicodedata.combining(c) and unicodedata.category(c) != "Cf").strip().casefold()


def protected(name, s):
    """The protected label name is, as GitHub might read it, else None: folded, and anything after a first dot
    ignored too (a router may read `x.json` as `x`), so it fails closed."""
    f = fold(name)
    stem = f.split(".", 1)[0].strip()
    return f if f in s["protected_labels"] else stem if stem in s["protected_labels"] else None


def split(p):
    """(owner/repo casefolded, the rest of the path) for /repos/<owner>/<repo>[/…], else (None, p)."""
    m = re.fullmatch(r"/repos/([^/]+)/([^/]+)(/.*)?", p)
    if not m or not LOGIN.fullmatch(m.group(1)) or not REPO.fullmatch(m.group(2)):
        return None, p
    return f"{m.group(1)}/{m.group(2)}".casefold(), m.group(3) or ""


def label_from_path(p):
    """(the label's name, None) for an unlabel path, its last segment percent-decoded (UTF-8, strict), else (None,
    why not). Only that segment may hold %; a name that decodes to blanks, . or .., or holds /, \\, % or a control
    character is refused: GitHub would read it as another path or another name."""
    head, _, seg = p.rpartition("/")
    if "%" in head:
        return None, "no encoded characters outside the label's name"
    if not re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:@%-]+", seg):
        return None, "percent-encode the label's name"
    try:
        name = urllib.parse.unquote(seg, errors="strict")
    except UnicodeDecodeError:
        return None, "the label's name isn't percent-encoded UTF-8"
    if (not name.strip() or name in (".", "..") or any(c in name for c in "/\\%")
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        return None, f"the label's name {policy._clean(name)[:60]!r} isn't a plain label name"
    return name, None


def caller():
    """The role whose call this is: labgate-ssh's; a run on the gateway itself is the caller role."""
    return gateway.role("") if gateway.restricted() else gateway.CALLER_ROLE


def path_refusal(method, path, s):
    """(why not, None) when no call with this method and path may go, else (None, its WRITES rule; None for a read).
    No ., .., // or one of policy.ODD (; \\ #), and no % but in an unlabel's label name; the caller role only; reads of
    /user and the listed repositories; a write one of WRITES in a listed repository (rerun and dispatch only where
    set), no query string."""
    p = path.split("?", 1)[0]
    if {".", ".."} & set(p.split("/")) or "//" in p or any(c in p for c in policy.ODD):
        return f"{method} {policy.path_only(path)}: no ., .., //, ;, # or \\ in a GitHub path", None
    if caller() != gateway.CALLER_ROLE:
        return (f"role {policy._clean(caller())[:20]}: gh calls are the {gateway.CALLER_ROLE} role's (the admin key "
                "runs check, help and setkey)"), None
    repo, rest = split(p)
    if method == "DELETE" and repo and re.fullmatch(UNLABEL[2], rest):
        name, why = label_from_path(p)
        if why:
            return f"{method} {policy.path_only(path)}: {why}", None
        if protected(name, s):
            return f"{method} {p}: label {protected(name, s)} is protected (only a person removes it)", None
    elif "%" in p:
        return f"{method} {policy.path_only(path)}: no encoded characters in a GitHub path", None
    if method in ("GET", "HEAD"):
        if p in READS or repo in s["repos"]:
            return None, None
        return f"{method} {policy.path_only(path)}: reads are {', '.join(READS)} and the listed repositories", None
    if "?" in path:
        return f"{method} {p}: no query string on a write", None
    if method == INVITATION[1] and re.fullmatch(INVITATION[2], p):
        if not s["accept_invitations"]:
            return f"{method} {p}: accepting invitations isn't on (plugins.gh.accept_invitations)", None
        return None, INVITATION
    if repo is None or repo not in s["repos"]:
        return f"{method} {p}: not one of the listed repositories (plugins.gh.repos)", None
    rule = next((r for r in WRITES if r[1] == method and re.fullmatch(r[2], rest)), None)
    if rule is None:
        return (f"{method} {p} isn't one of gh's writes (issues, comments, labels, a new pull request, the bot's own "
                "text and pull requests)"), None
    if rule is RERUN and not s["rerun"].get(repo):
        return f"{method} {p}: re-running workflows isn't on for {repo} (plugins.gh.rerun)", None
    if rule is DISPATCH and re.fullmatch(DISPATCH[2], rest).group(1) not in s["dispatch"].get(repo, ()):
        return f"{method} {p}: that workflow isn't one plugins.gh.dispatch lists for {repo}", None
    return None, rule


def body_refusal(method, p, body, rule, s):
    """None when a write's body is one its rule takes (p: the path, no query), else why not. Text for a public
    repository is scanned last (scan_refusal)."""
    body = {} if body is None else body
    if not isinstance(body, dict):
        return f"{method} {p}: the body must be a JSON object"
    extra = sorted(set(body) - rule[3])
    if extra:
        return (f"{method} {p}: body field(s) {', '.join(policy._clean(k) for k in extra)} not allowed here "
                f"(only {', '.join(sorted(rule[3])) or 'none'})")
    for k in ("title", "body"):
        if k in body and not isinstance(body[k], str):
            return f"{method} {p}: {k} must be text"
    labels = body.get("labels", [])
    if not isinstance(labels, list) or not all(isinstance(x, str) for x in labels):
        return f"{method} {p}: labels must be a list of names"
    if "state" in body and body["state"] != "closed":
        return f"{method} {p}: state may only be closed (no reopening)"
    if "state_reason" in body and (body.get("state") != "closed" or body["state_reason"] not in CLOSE_REASONS):
        return f"{method} {p}: state_reason goes with state closed, and is one of {', '.join(CLOSE_REASONS)}"
    if rule is PR_EDIT and "state" in body and set(body) != {"state"}:
        return f"{method} {p}: closing a pull request is {{\"state\": \"closed\"}} alone"
    repo, _ = split(p)
    if rule is NEW_PR:
        why = new_pr_refusal(body, s["repos"][repo]["base"])
        if why:
            return f"{method} {p}: {why}"
    if rule is DISPATCH:
        ref = body.get("ref")
        if (not isinstance(ref, str) or not BRANCH.fullmatch(ref) or ref in ("HEAD", s["repos"][repo]["base"])
                or re.fullmatch(r"[0-9a-fA-F]{40}", ref) or ref.startswith(("refs/", "heads/", "tags/", "remotes/"))):
            return f"{method} {p}: ref {policy._clean(str(ref))[:60]!r} isn't a plain branch (not the default one)"
    hit = sorted({fold(x) for x in labels} & s["protected_labels"])
    if hit:
        return f"{method} {p}: label {', '.join(hit)} is protected (only a person adds it)"
    if repo and s["repos"][repo]["public"]:
        why = scan_refusal([body.get("title", ""), body.get("body", "")] + labels, s)
        if why:
            return f"{method} {p}: {why}"
    return None


def new_pr_refusal(body, base):
    """None when a new pull request's body may go (fields already checked), else why not: title, head and base,
    base the repository's default branch, head a plain branch of the same repository that isn't it."""
    for k in ("title", "head", "base"):
        if not isinstance(body.get(k), str) or not body[k].strip():
            return f"a new pull request needs {k}"
    if body["base"] != base:
        return f"a new pull request's base may only be {base}"
    if body["head"] == base or not BRANCH.fullmatch(body["head"]):
        return f"head {policy._clean(body['head'])[:60]!r} isn't a plain branch of this repository (not {base})"
    return None


MD_ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")   # Markdown's backslash escape of ASCII punctuation


def rendered(text):
    """text as GitHub shows it, near enough for the scan: HTML entities decoded, Markdown's backslash escapes of
    punctuation dropped, NFKC (fullwidth and other compatibility forms to plain ones) and format characters
    (zero-width, bidi) dropped, so `secret&#45;host`, `secret\\-host` or a zero-width space inside a name is still
    the name."""
    t = unicodedata.normalize("NFKC", MD_ESCAPE.sub(r"\1", html.unescape(text)))
    return "".join(c for c in t if unicodedata.category(c) != "Cf")


def scan_refusal(texts, s):
    """None when no text has site data, else why not: labgate's site-data scanner (its built-in patterns: private
    addresses, MACs, keys, tokens) and the denylist's regexes, line by line, over each text as sent and as rendered
    (rendered). Fails closed: no denylist set, the file unreadable or a bad regex in it, or no scanner installed,
    refuses."""
    if not s["denylist"]:
        return "the repository is public and plugins.gh.denylist isn't set (refused: nothing is published unscanned)"
    try:
        import scan_site_data as scanner  # /etc/labgate/lib/scan_site_data.py, from install-gh.sh
    except ImportError:
        return "the site-data scanner isn't installed (run packaging/gh/install-gh.sh again)"
    site = []
    try:
        with open(s["denylist"], encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if line and not line.startswith("#"):
                    site.append(re.compile(line, re.IGNORECASE))
    except (OSError, UnicodeDecodeError, re.error) as e:
        return f"the denylist can't be used ({type(e).__name__}), so nothing goes to a public repository"
    for t in texts:
        t = str(t)
        r = rendered(t)
        for line in t.splitlines() + (r.splitlines() if r != t else []):
            for cat, text, redact in scanner.scan_line(line, site, ()):
                return (f"{cat} {policy._clean(scanner.show(text, redact))[:60]!r} in text for a public repository "
                        "(site data never goes there: reword it)")
    return None


def gate(method, path, body):
    """Target.allowed: None when this call may go, else why not. body writes.UNKNOWN_BODY (classify, or not read yet):
    the method and path alone, the body checked when the call is sent."""
    s = settings()
    why, rule = path_refusal(method, path, s)
    if why or rule is None or body is writes.UNKNOWN_BODY:
        return why
    return body_refusal(method, path.split("?", 1)[0], body, rule, s)


# --- the second check, once the token is read: whose text, and what it is --------------------------------------------

def _obj(v):
    """v if it's a JSON object, else {}: GitHub's fields are read as data, never trusted to have a shape."""
    return v if isinstance(v, dict) else {}


def get(conn, path):
    """(status, answer) of one GET the checks make, journalled; (error:<type>, None) when it raises."""
    try:
        status, out = http.rest(*conn, "GET", path, None)
    except Exception as e:  # noqa: BLE001 (any failure refuses the write: fail closed)
        status, out = f"error:{type(e).__name__}", None
    policy.audit("call", NAME, "GET", policy.path_only(path), status=status)
    return status, out


def owner_check(conn, method, path, body=None):
    """Target.owner: None when this write may go, else why not. An edit (PATCH of an issue, comment or pull request)
    reaches only the bot's text, read from GitHub first; closing an issue goes whoever wrote it, unless it has a
    protected label or is a pull request; closing a pull request is pr_close's; an invitation is invitation_check's.
    First, for any write to a repository not marked public: GitHub must say it's private (GET of the repository),
    else refused, so a repository made public later is never written to unscanned."""
    s = settings()
    if method == INVITATION[1] and re.fullmatch(INVITATION[2], path):
        return invitation_check(conn, path, s)
    repo, rest = split(path)
    if repo is None:
        return None
    if method not in ("GET", "HEAD") and not s["repos"][repo]["public"]:   # public on GitHub, unmarked: refused
        status, out = get(conn, f"/repos/{path.split('/')[2]}/{path.split('/')[3]}")
        if status != 200 or _obj(out).get("private") is not True:
            return (f"{method} {path}: GitHub doesn't say {repo} is private (status {status}): mark it public: true "
                    "in plugins.gh.repos, so its text is scanned")
    if method == RERUN[1] and re.fullmatch(RERUN[2], rest):
        return rerun_check(conn, path, repo, rest, s)
    if method == DISPATCH[1] and re.fullmatch(DISPATCH[2], rest):
        return branch_check(conn, path, (body or {}).get("ref"))
    if method != "PATCH":
        return None
    issue, pr = re.fullmatch(ISSUE_EDIT[2], rest), re.fullmatch(PR_EDIT[2], rest)
    if not (issue or pr or re.fullmatch(COMMENT_EDIT[2], rest)):
        return None
    body = body if isinstance(body, dict) else {}
    status, out = get(conn, path)
    login = _obj(_obj(out).get("user")).get("login")
    if status != 200 or not isinstance(login, str):
        return f"PATCH {path}: couldn't read who wrote it (status {status})"
    if issue and {"state", "state_reason"} & set(body) and "pull_request" in out:
        return f"PATCH {path}: it's a pull request; close the bot's own with PATCH …/pulls/<n>"
    if pr and "state" in body:
        return pr_close(conn, path, out, login, s)
    if issue and body.get("state") == "closed":
        names = out.get("labels")
        if not isinstance(names, list):
            return f"PATCH {path}: couldn't read its labels"
        hit = sorted({fold(str(_obj(lb).get("name") if isinstance(lb, dict) else lb)) for lb in names}
                     & s["protected_labels"])
        if hit:
            return f"PATCH {path}: labelled {', '.join(hit)}: closing it is a person's"
        if set(body) <= {"state", "state_reason"}:   # a plain close, of anyone's issue: it changes no text
            return None
    if login.casefold() != s["bot"].casefold():
        return f"PATCH {path}: written by {policy._clean(login)}; gh edits only {s['bot']}'s own text"
    return None


def rerun_check(conn, path, repo, rest, s):
    """None when the run (or the job's run) is one of a workflow plugins.gh.rerun lists for repo, read from GitHub
    first, else why not: a re-run replays its commit with the rights of whoever started it."""
    head = path[:len(path) - len(rest)]
    run = re.fullmatch(rf"/actions/runs/({N})/.*", rest)
    if run is None:   # a job: its run first
        status, job = get(conn, head + rest.rsplit("/", 1)[0])
        rid = _obj(job).get("run_id")
        if status != 200 or not isinstance(rid, int) or isinstance(rid, bool):
            return f"POST {path}: couldn't read the job's run (status {status})"
    else:
        rid = int(run.group(1))
    status, out = get(conn, f"{head}/actions/runs/{rid}")
    wf = _obj(out).get("path")
    m = re.fullmatch(r"\.github/workflows/([^/@]+)", wf) if isinstance(wf, str) else None
    if status != 200 or m is None:
        return f"POST {path}: couldn't read the run's workflow (status {status})"
    if m.group(1) not in s["rerun"].get(repo, ()):
        return f"POST {path}: {policy._clean(m.group(1))[:60]} isn't a workflow plugins.gh.rerun lists for {repo}"
    return None


def branch_check(conn, path, ref):
    """None when ref is a branch of the repository and no tag has its name (GitHub reads a short ref as either), read
    from GitHub first, else why not."""
    head = path.split("/actions/", 1)[0]
    status, out = get(conn, f"{head}/branches/{ref}")
    if status != 200 or _obj(out).get("name") != ref:
        return f"POST {path}: {policy._clean(str(ref))[:60]} isn't a branch here (status {status})"
    status, _ = get(conn, f"{head}/git/ref/tags/{ref}")
    if status != 404:
        return f"POST {path}: a tag is also named {policy._clean(str(ref))[:60]} (status {status}): use another branch"
    return None


def pr_close(conn, path, pr, login, s):
    """None when this pull request may be closed: the bot opened it, it's open and not merged, and no reviewer's latest
    decisive review (APPROVED, CHANGES_REQUESTED or DISMISSED) is APPROVED (an approved one is a person's to drop).
    Closing is one-way: reopening is refused."""
    if login.casefold() != s["bot"].casefold():
        return f"PATCH {path}: opened by {policy._clean(login)}; gh closes only {s['bot']}'s own pull requests"
    if pr.get("state") != "open" or pr.get("merged") is not False:
        return f"PATCH {path}: not an open, unmerged pull request"
    names = pr.get("labels")
    hit = sorted({fold(str(_obj(lb).get("name"))) for lb in names} & s["protected_labels"]) \
        if isinstance(names, list) else None
    if hit is None or hit:
        return f"PATCH {path}: labelled {', '.join(hit or ['?'])}: closing it is a person's"
    status, out = get(conn, path + "/reviews?per_page=100")
    if status != 200 or not isinstance(out, list):
        return f"PATCH {path}: couldn't read its reviews (status {status})"
    if len(out) > REVIEWS_MAX:
        return f"PATCH {path}: more than {REVIEWS_MAX} reviews, so an approval can't be ruled out"
    latest = {}
    for r in out:
        who, state = _obj(_obj(r).get("user")).get("login"), _obj(r).get("state")
        if not isinstance(who, str) or not isinstance(state, str):
            return f"PATCH {path}: couldn't read a review's reviewer or state"
        if state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[who] = state
    approved = sorted(w for w, st in latest.items() if st == "APPROVED")
    if approved:
        return f"PATCH {path}: approved by {policy._clean(', '.join(approved))[:60]}; closing it is a person's"
    return None


# --- invitations (accept_invitations) --------------------------------------------------------------------------------

def invitations_pending(conn):
    """(status, every pending invitation), up to INVITATION_PAGES pages; any page that fails fails the whole read."""
    found = []
    for page in range(1, INVITATION_PAGES + 1):
        status, out = get(conn, f"/user/repository_invitations?per_page=100&page={page}")
        if status != 200 or not isinstance(out, list):
            return status, []
        found += [_obj(i) for i in out]
        if len(out) < 100:
            return 200, found
    return "too-many", []


def invitation_why(inv, s):
    """None when this invitation may be accepted (to a listed repository, not expired, not admin), else why not.
    Only GitHub's own fields decide; a field missing or of the wrong shape refuses."""
    name = _obj(inv.get("repository")).get("full_name")
    if not isinstance(inv.get("id"), int) or isinstance(inv.get("id"), bool):
        return "no id"
    if not isinstance(name, str) or name.casefold() not in s["repos"]:
        return f"{policy._clean(name)[:60]} isn't one of the listed repositories"
    if inv.get("expired") is not False:
        return "expired (or GitHub didn't say it isn't)"
    if inv.get("permissions") not in INVITE_PERMISSIONS:
        return f"permission {policy._clean(inv.get('permissions'))[:20]}: a person accepts that one"
    return None


def invitation_check(conn, path, s):
    status, pending = invitations_pending(conn)
    if status != 200:
        return f"PATCH {path}: couldn't read the pending invitations (status {status})"
    iid = int(path.rsplit("/", 1)[1])
    inv = next((i for i in pending if i.get("id") == iid), None)
    if inv is None:
        return f"PATCH {path}: no such pending invitation"
    why = invitation_why(inv, s)
    return f"PATCH {path}: {why}" if why else None


def invitations(word, ts):
    """gh invitations: accept each pending invitation invitation_why passes; the others are listed with why not."""
    s = settings()
    why, _ = path_refusal("PATCH", "/user/repository_invitations/1", s)
    if why:
        policy.refuse("not-allowed", f"{gateway.PROG}: gh: {why.split(': ', 1)[-1]} (refused, nothing sent)", NAME)
    conn = targets.connect(ts, NAME)
    status, pending = invitations_pending(conn)
    if status != 200:
        return 502, {"error": f"couldn't read the pending invitations ({status})"}
    done, worst = {"accepted": [], "skipped": [], "failed": []}, 200
    for inv in pending:
        row = {"id": inv.get("id") if isinstance(inv.get("id"), int) else None,
               "repo": policy._clean(_obj(inv.get("repository")).get("full_name"))}
        why = invitation_why(inv, s)
        if why:
            done["skipped"].append(dict(row, why=why))
            continue
        path = f"/user/repository_invitations/{row['id']}"
        policy.announce_call(NAME, "PATCH", path)
        with policy.no_hangup():
            try:
                st, _ = http.rest(*conn, "PATCH", path, None)
            except Exception as e:  # noqa: BLE001 (listed as failed, the rest go on)
                policy.audit("call", NAME, "PATCH", path, status=f"error:{type(e).__name__}")
                done["failed"].append(dict(row, why=type(e).__name__))
                worst = 502
                continue
            policy.audit("call", NAME, "PATCH", path, status=st)
        if 200 <= st < 300:
            done["accepted"].append(row)
        else:
            done["failed"].append(dict(row, why=f"HTTP {st}"))
            worst = max(worst, st if st >= 400 else 502)
    return worst, done


# --- a gateway of its own, check and help ---------------------------------------------------------------------------

def precheck(args):
    """Every gh call, before the token is read: refused on a gateway with any other target, or with no bot or
    repositories set."""
    o = policy.other_targets(NAME)
    if o:
        policy.refuse("gh-mixed", f"{gateway.PROG}: gh: this gateway also has {', '.join(o[:5])}: a GitHub gateway "
                                  "is its own instance, with no device targets (docs/github.md; refused, nothing sent)",
                      NAME)
    s = settings()
    if not s["bot"] or not s["repos"]:
        policy.refuse("gh-not-configured", f"{gateway.PROG}: gh isn't set up on this gateway: plugins.gh needs bot "
                                           f"and repos in {gateway.CONFIG_FILE} (docs/github.md; refused, "
                                           "nothing sent)",
                      NAME)


def problems(s):
    """check's warnings about the settings, each a line."""
    out = []
    if not s["bot"] or not s["repos"]:
        out.append("WARNING: plugins.gh needs bot and repos: every gh call is refused until they're set")
    public = [r for r, o in s["repos"].items() if o["public"]]
    if public and not s["denylist"]:
        out.append(f"WARNING: {', '.join(public[:3])} public and no plugins.gh.denylist: writes there are refused")
    if public:
        try:
            import scan_site_data  # noqa: F401
        except ImportError:
            out.append("WARNING: the site-data scanner isn't installed: writes to public repositories are refused "
                       "(packaging/gh/install-gh.sh)")
    for r in set(s["rerun"]) | set(s["dispatch"]):
        if r not in s["repos"]:
            out.append(f"WARNING: {r} is in rerun or dispatch but not in repos: nothing goes there")
    return out


def gh_check(env):
    """check's lines: whether the gateway is GitHub's alone, the settings, then GET /user with the token: the login,
    and a warning when it isn't plugins.gh.bot."""
    o = policy.other_targets(NAME)
    if o:
        return [(f"WARNING: this gateway also has {', '.join(o[:5])}: every gh call is refused until it's "
                 "GitHub's alone (docs/github.md)")]
    s = settings()
    lines = problems(s)
    try:
        status, out = http.rest(*policy.TARGETS[NAME].connect(env), "GET", "/user", None)
    except Exception as e:  # noqa: BLE001 (check's line says why)
        return lines + [f"error: {type(e).__name__}: {policy._clean(e)[:200]}"]
    login = _obj(out).get("login")
    if status != 200 or not isinstance(login, str):
        return lines + [f"HTTP {status}: the token doesn't work (setkey {TOKEN})"]
    if s["bot"] and login.casefold() != s["bot"].casefold():
        lines.append(f"WARNING: the token is {policy._clean(login)}'s, not plugins.gh.bot {s['bot']}'s: edits and "
                     "closes of its own text are refused")
    return lines + [f"ok, signed in as {policy._clean(login)}, {len(s['repos'])} repositories"]


def help_access(role):
    """help --json's access entry: reads of /user and the listed repositories, and each write of WRITES there as an
    allow rule (method, path, body fields). The checks made when a call is sent (whose text, protected labels, the
    public scan, rerun and dispatch's lists, which invitation is accepted) aren't in these rules: a client may think
    a call allowed that the gateway refuses, never the other way. With accept_invitations on, the invitation PATCH is
    one too, as the invitations verb sends it."""
    s = settings()
    repos = "(?:" + "|".join(re.escape(r) for r in sorted(s["repos"])) + ")" if s["repos"] else "(?!)"
    base = f"(?i:/repos/{repos})"
    reads = {"methods": ["GET", "HEAD"], "path": f"(?:{'|'.join(map(re.escape, READS))}|{base}{helpdoc.READ_PATH})",
             "guards": ["no-percent"]}
    ours = (role or caller()) == gateway.CALLER_ROLE   # gh calls are the caller role's alone (path_refusal)
    allow = [reads] if ours else []
    if ours:
        for name, m, p, keys in WRITES:
            if (name == "rerun" and not s["rerun"]) or (name == "dispatch" and not s["dispatch"]):
                continue
            guards = ["no-webhook-segment"] if name == "unlabel" else ["no-percent", "no-webhook-segment"]
            allow.append({"methods": [m], "path": base + p, "guards": guards,
                          "body_keys": sorted(keys)})
        if s["accept_invitations"]:
            allow.append({"methods": [INVITATION[1]], "path": INVITATION[2], "guards": ["no-percent"],
                          "body_keys": []})
    return {"methods": ["GET", "HEAD", "POST", "PATCH", "DELETE"], "path_guards": ["no-dotdot-or-double-slash"],
            "reads": [reads] if ours else [], "writes": {"mode": "allowlist", "allow": allow}}


def register(api):
    api.config_key("bot", config._matching(LOGIN, "the bot account's GitHub login"), None)
    api.config_key("repos", _repos, {})
    api.config_key("protected_labels", _labels, frozenset())
    api.config_key("denylist", lambda p, n, k: config._file_path(p, n, k, home=False), None)
    api.config_key("api_url", _api_url, API)
    api.config_key("rerun", _workflows, {})
    api.config_key("dispatch", _workflows, {})
    api.config_key("accept_invitations", _bool, False)
    api.refusals("gh-mixed")   # posted
    api.target(NAME, Target(
        base=lambda env: settings()["api_url"],   # GitHub's API alone: labgate.yaml's, never secrets.env's
        auth=lambda env: {"Authorization": f"Bearer {env.get(TOKEN, '')}", "X-GitHub-Api-Version": "2022-11-28",
                          "User-Agent": "labgate-gh"},
        ctx=lambda env: http.VERIFIED,   # no override: GitHub's certificate always verifies
        probe=None,
        probe_fn=gh_check,
        commands={"invitations": invitations},
        allowed=gate,
        owner=owner_check,
        precheck=precheck,
        opt_in=True,
        redirects=True,   # a job's log, an archive or an artifact is on a storage host, at a signed URL
        needs=TOKEN,
        title="GitHub (a bot account's writes)",
        help={"call": "REST call to GitHub's API as the bot account, e.g. GET /user", "access": help_access,
              "verbs": [{"name": "invitations", "argv": ["invitations"], "params": [], "effect": "write",
                         "output": "json", "jq": True,
                         "description": "accept the bot's pending invitations to the listed repositories "
                                        "(with accept_invitations); the others listed"}]}))
