#!/usr/bin/env python3
"""Scan a tree (and optionally its git history) for site data before it is published.

Finds addresses, MACs, key material and tokens that must never reach a public repo, plus the site's own
patterns from a denylist file kept OUTSIDE the repo (a denylist names the site, so it is site data itself).
Exits 1 on any finding, 2 on a usage error or a scan that couldn't run, 0 when clean. Python 3 standard library only.

Run it through tools/scan-site-data.sh; `--help` lists the options.
"""

import argparse
import codecs
import ipaddress
import os
import re
import subprocess
import sys

# Addresses that are fine to publish: documentation ranges (RFC 5737, RFC 3849), loopback, unspecified,
# netmasks, and the documentation MAC block (RFC 7042).
DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
DOC_V6 = [ipaddress.ip_network("2001:db8::/32")]
GLOBAL_UNICAST_V6 = ipaddress.ip_network((0x2000 << 112, 3))   # global unicast, built from numbers so this file holds no address
SHARED_V4 = ipaddress.ip_network((0x64400000, 10))   # RFC 6598 carrier-grade NAT, 100.64/10
# Addresses this scan allows in text, nothing binds
ALLOWED_V4_TEXT = {"0.0.0.0", "255.255.255.255"}  # noqa: S104
DOC_MAC = "00005e0053"   # the first ten of a MAC's twelve hex digits

# Any letter or _ may touch an address (host_<address>, <address>_gw): only a digit or a dot makes it something else
IPV4 = re.compile(r"(?<![0-9.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?![0-9]|\.[0-9])")
# The four numbers joined by - or _, as in the host names clouds and DHCP servers make up; group 1 is the ip or ec2
# that says it's an address. Without one, a letter touching the numbers or another number joined to them (a name ending
# in a number and then the address, say) makes them something else: such an address is missed
IPV4_JOINED = re.compile(
    r"(?:(?<![0-9A-Za-z])(ip|ec2)[-_]?|(?<![0-9A-Za-z])(?<![0-9][-_]))"
    r"([0-9]{1,3}([-_])[0-9]{1,3}\3[0-9]{1,3}\3[0-9]{1,3})(?![0-9A-Za-z])(?(1)|(?![-_][0-9]))", re.IGNORECASE)
IPV6 = re.compile(r"(?<![0-9A-Za-z:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Za-z:])")
MAC = re.compile(r"(?<![0-9A-Za-z:-])([0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2})(?![0-9A-Za-z:-])")
# Three dotted groups, as switches print a MAC: with a digit and a letter, so neither a number nor words
MAC_DOTTED = re.compile(
    r"(?<![0-9A-Za-z.])(?=[0-9.]*[a-f])(?=[a-f.]*[0-9])([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})"
    r"(?![0-9A-Za-z]|\.[0-9A-Za-z])", re.IGNORECASE)
# Twelve bare hex digits look like a short commit SHA or an image ID too, so they count only right after a word that
# says MAC (and with a letter in them: twelve digits are an AWS account), or with a hypervisor's own prefix (Proxmox's,
# QEMU's). A MAC with neither is missed: the site's denylist can hold its prefix. "the Mac: <digits>" is a computer
# and a commit, so Mac written so after a word like the, my or on doesn't count
MAC_BARE = re.compile(
    r"(?:(?<![A-Za-z])|(?<=(?-i:[a-z]))(?=(?-i:M)))"   # a word's start, or the M of a name like wlanMac
    r"(?:macs?(?:[ _-]?addr(?:ess(?:es)?)?)?|hw[ _-]?addr(?:ess)?|bssid|lladdr|ether)"
    r"(?<!(?-i:(?:[Tt]he|his|our| my| on) Mac))(?<!(?-i: a Mac))(?: is)?[^0-9A-Za-z]{1,6}(?:0x)?"
    r"(?=[0-9]*[a-f])([0-9a-f]{12})(?![0-9A-Za-z])", re.IGNORECASE)
MAC_HYPERVISOR = re.compile(r"(?<![0-9A-Za-z])(?:0x)?((?:bc2411|525400)[0-9a-f]{6})(?![0-9A-Za-z])", re.IGNORECASE)
# A signed tag's signature: one block of base64 that ends the tag, in full-width lines but for the last two. Any other
# block, or one with other text in it, is scanned (and is itself a finding). The signature isn't verified, so base64
# characters made to look like one, or a word of them on those last lines, would go unseen
SIGNATURE = re.compile(
    r"^-----BEGIN ((?:SSH|PGP) SIGNATURE|SIGNED MESSAGE)-----\n\n?(?:[0-9A-Za-z+/=]{60,76}\n)+"
    r"(?:[0-9A-Za-z+/=]{1,76}\n){0,2}-----END \1-----\n?\Z", re.MULTILINE)

# (category, regex, redact): redact=True prints only the first characters, so a CI log never repeats a secret.
PATTERNS = [
    ("pem-block", re.compile(r"-----BEGIN [A-Z0-9 ]+-----"), False),
    ("ssh-public-key", re.compile(
        r"(?:ssh-(?:ed25519|rsa|dss|mldsa\d+-[a-z0-9]+)|ecdsa-sha2-nistp\d+"
        r"|sk-(?:ssh-ed25519|ecdsa-sha2-nistp\d+)@openssh\.com)"
        r"(?:-cert(?:-v01)?)?(?:@openssh\.com)? AAAA[0-9A-Za-z+/]{16,}"), True),
    ("slack-token", re.compile(r"xox[abposr]-[0-9A-Za-z-]{10,}"), True),
    ("slack-app-token", re.compile(r"xapp-\d-[0-9A-Za-z-]{10,}"), True),
    ("slack-webhook", re.compile(r"hooks\.slack\.com/services/T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{16,}"), True),
    ("github-token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}"), True),
    ("github-pat", re.compile(r"github_pat_[0-9A-Za-z_]{20,}"), True),
    # A token starts a word: not "ops_" inside a name (a test called ..._stops_the_call_...)
    ("1password-token", re.compile(r"(?<![0-9A-Za-z_])ops_[0-9A-Za-z_-]{20,}"), True),
    ("aws-access-key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"), True),
    # The lookbehind changes no finding: it stops a long run of word characters being tried from each of them
    ("proxmox-token", re.compile(
        r"(?<![\w.-])[\w.-]+@[\w.-]+![\w.-]+=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), True),
    ("jwt", re.compile(r"eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}"), True),
]


def ipv4_finding(text):
    """The category of four numbers joined by ., - or _ (zero-padded or not), or None when they may be published."""
    octets = [int(n) for n in re.split(r"[._-]", text)]
    if max(octets) > 255:
        return None   # 999.1.1.1 and the like: not an address
    ip = ipaddress.IPv4Address(bytes(octets))
    if str(ip) in ALLOWED_V4_TEXT or ip.is_loopback or any(ip in n for n in DOC_V4):
        return None
    if octets[0] == 255:   # netmasks
        return None
    if octets[0] and (ip.is_private or ip.is_link_local or ip in SHARED_V4):
        return "private-ipv4"
    # A public address (a WAN address is site data too), or one in 0/8, which no network uses: more likely a version
    return "ipv4"


def ipv4_unsure(line, m):
    """Whether a public address is more likely a version or a date: a letter touches it (v1.2.3.4, 1.2.3.4rc1), or
    it's zero-padded but not to three digits throughout (01.02.03.04). It's then let through; a private one never
    is, so a version or a date that happens to be a private address is a finding."""
    before, after = line[max(m.start(1) - 1, 0):m.start(1)], line[m.end(1):m.end(1) + 1]
    if re.match(r"[A-Za-z]", before) or re.match(r"[A-Za-z]", after):
        return True
    octets = m.group(1).split(".")
    return padded(octets) and any(len(n) != 3 for n in octets)


def padded(octets):
    return any(len(n) > 1 and n[0] == "0" for n in octets)


def ipv6_finding(text):
    if text.count(":") < 2 or "::" not in text and text.count(":") != 7:
        return None
    try:
        ip = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or any(ip in n for n in DOC_V6):
        return None
    if ip.is_private or ip.is_link_local:
        return "private-ipv6"
    if ip in GLOBAL_UNICAST_V6 and ip.is_global:
        return "ipv6"
    return None   # reserved ranges: what a slice like a[1::2] parses as


def mac_finding(text):
    digits = re.sub(r"[:.-]", "", text.lower())
    if digits.startswith(DOC_MAC) or digits in ("0" * 12, "f" * 12):
        return None
    return "mac"


def scan_line(line, site, allow):
    """Yield (category, match, redact) for one line."""
    found = []
    for m in IPV4.finditer(line):
        cat = ipv4_finding(m.group(1))
        if cat and not (cat == "ipv4" and ipv4_unsure(line, m)):
            found.append((cat, m.group(1), False))
    for m in IPV4_JOINED.finditer(line):
        # Joined numbers can be a date, a version or a grouped integer: a public address needs the ip or ec2 in front,
        # and zero-padded ones never count (10_000_000_000). Others that make a private address are findings
        cat = None if padded(re.split("[-_]", m.group(2))) else ipv4_finding(m.group(2))
        if cat == "private-ipv4" or cat and m.group(1):
            found.append((cat, m.group(2), False))
    for m in IPV6.finditer(line):
        cat = ipv6_finding(m.group(1))
        if cat:
            found.append((cat, m.group(1), False))
    macs = {m.span(1): m.group(1) for rx in (MAC, MAC_DOTTED, MAC_BARE, MAC_HYPERVISOR) for m in rx.finditer(line)}
    for text in macs.values():
        cat = mac_finding(text)
        if cat:
            found.append((cat, text, False))
    for cat, rx, redact in PATTERNS:
        for m in rx.finditer(line):
            found.append((cat, m.group(0), redact))
    for rx in site:
        for m in rx.finditer(line):
            found.append(("site-pattern", m.group(0), False))
    for cat, text, redact in found:
        if not any(a.search(text) for a in allow):
            yield cat, text, redact


def scan_raw(raw, site, allow):
    """scan_line over a line of a file's bytes. UTF-16 text has a NUL beside every ASCII character, so a line with NULs
    is scanned again as UTF-16 (either byte order, from the first byte or the second: a line cut out of a file, or of a
    patch, can start halfway through a character) and without its NULs. A binary file's bytes are scanned too: a false
    finding at worst."""
    line = raw.decode("utf-8", "replace")
    found = list(scan_line(line, site, allow))
    if "\0" in line:
        for other in (line.replace("\0", ""),
                      *(raw[k:].decode(c, "replace") for c in ("utf-16-le", "utf-16-be") for k in (0, 1))):
            found += [f for f in scan_line(other, site, allow) if f not in found]
    return found


def scan_bytes(data, site, allow):
    """(line number, finding) for a whole file: as the text its byte order mark says it is, if it has one, then its
    bytes as they are, for what that didn't show."""
    seen = []
    for bom, codec in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),   # LE's starts with UTF-16's
                       (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if data.startswith(bom):
            for n, raw in enumerate(data.decode(codec, "replace").encode().splitlines(), 1):
                for f in scan_raw(raw, site, allow):
                    seen.append(f)
                    yield n, f
            break
    for n, raw in enumerate(data.splitlines(), 1):
        for f in scan_raw(raw, site, allow):
            if f not in seen:
                yield n, f


def show(text, redact):
    return text[:6] + "…(redacted)" if redact else text


def die(msg):
    """A usage error or a scan that couldn't run (a bad or unreadable list, --history outside a work tree, a failed
    git log): the message on stderr and exit 2, never 1, which means a finding."""
    print(f"scan-site-data: {msg}", file=sys.stderr)
    sys.exit(2)


def load_patterns(paths, what):
    out = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as f:
                for n, raw in enumerate(f, 1):
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        out.append(re.compile(line, re.IGNORECASE))
                    except re.error as e:
                        die(f"{what} {p}:{n}: bad regex: {e}")
        except OSError as e:
            die(f"can't read {what} {p}: {e.strerror}")
    return out


def is_git(root):
    # Fixed git command, no shell
    r = subprocess.run(["git", "-C", root, "rev-parse", "--is-inside-work-tree"],  # noqa: S603, S607
                       check=False, capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == "true"


def tree_files(root):
    if is_git(root):
        # Fixed git command, no shell
        r = subprocess.run(["git", "-C", root, "ls-files", "-z", "-co", "--exclude-standard"],  # noqa: S603, S607
                           capture_output=True, check=True)
        return [os.path.join(root, p) for p in r.stdout.decode().split("\0") if p]
    files = []
    for d, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x != ".git"]
        files += [os.path.join(d, n) for n in names + [x for x in dirs if os.path.islink(os.path.join(d, x))]]
    return files


def scan_tree(root, site, allow, skip):
    """Every file's lines, binary and UTF-16 ones too, and where each symlink points (the path it holds, which git
    publishes; never the file it leads to)."""
    hits = 0
    for path in sorted(tree_files(root)):
        link = os.path.islink(path)
        if not link and (os.path.realpath(path) in skip or not os.path.isfile(path)):
            continue
        try:
            if link:
                data = os.fsencode(os.readlink(path))
            else:
                with open(path, "rb") as f:
                    data = f.read()
        except OSError as e:
            print(f"{path}: can't read: {e.strerror}", file=sys.stderr)
            hits += 1
            continue
        rel = os.path.relpath(path, root)
        for n, (cat, text, redact) in scan_bytes(data, site, allow):
            print(f"{rel}:{n}: {cat}: {show(text, redact)}")
            hits += 1
    return hits


def scan_history(root, site, allow):
    """Every commit on every ref: author, committer, message and the whole patch (removed lines too), merges as
    combined diffs (--cc). --text: no .gitattributes -diff or binary hides a patch, so a binary file's bytes are
    scanned too, line by line (a false finding at worst), never just "Binary files differ"."""
    if not is_git(root):
        die(f"--history: {root} isn't a git work tree")
    # core.attributesFile=/dev/null and GIT_ATTR_NOSYSTEM: a maintainer's global attributes (*.lock binary) and the
    # system-wide attributes file ($(prefix)/etc/gitattributes) can't hide a patch either
    cmd = ["git", "-C", root, "-c", "core.attributesFile=/dev/null", "log", "--all", "-p", "--text", "--cc",
           "--no-color", "--no-ext-diff", "--no-textconv",
           "--format=@@labgate-commit %H%n%an <%ae>%n%cn <%ce>%n%B"]
    # Fixed git command, no shell
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, env=dict(os.environ, GIT_ATTR_NOSYSTEM="1"))  # noqa: S603
    hits, commit = 0, "?"
    for raw in proc.stdout:
        if raw.startswith(b"@@labgate-commit "):
            commit = raw.decode("utf-8", "replace").split()[1][:12]
            continue
        for cat, text, redact in scan_raw(raw.rstrip(b"\n"), site, allow):
            print(f"history {commit}: {cat}: {show(text, redact)}")
            hits += 1
    if proc.wait() != 0:
        die("git log failed")
    return hits


def scan_tags(root, site, allow):
    """Every annotated tag: its name, tagger and message (a release's notes start with its tag's), which git log
    doesn't show, and those of a tag it tags. The signature (SIGNATURE) is left out. A tag that leads to a file or a
    tree, not a commit, is a finding of its own: git log doesn't show what's in it, so nothing here has scanned it."""
    # Fixed git commands, no shell
    r = subprocess.run(["git", "-C", root, "for-each-ref", "refs/tags",  # noqa: S603, S607
                        "--format=%(objectname) %(objecttype) %(refname)"], check=False, capture_output=True)
    if r.returncode != 0:
        die("git for-each-ref failed")
    hits = 0
    for entry in r.stdout.split(b"\n"):   # bytes: a tag's name can hold any but a control character's
        if not entry:
            continue
        sha, kind, ref = entry.split(b" ", 2)
        name = ref.removeprefix(b"refs/").decode("ascii", "backslashreplace")
        while kind == b"tag":
            r = subprocess.run(["git", "-C", root, "cat-file", "tag", sha.decode()],  # noqa: S603, S607
                               check=False, capture_output=True)
            head = re.match(rb"object ([0-9a-f]+)\ntype ([a-z]+)\n", r.stdout)
            if r.returncode != 0 or not head:
                die("git cat-file failed on a tag")
            # latin-1 keeps every byte as it is, there and back
            body = SIGNATURE.sub("", r.stdout.decode("latin-1")).encode("latin-1")
            for raw in body.splitlines():
                for cat, text, redact in scan_raw(raw, site, allow):
                    print(f"{name}: {cat}: {show(text, redact)}")
                    hits += 1
            sha, kind = head.groups()
        if kind != b"commit":
            print(f"{name}: unscanned: it leads to a {kind.decode()}, not a commit")
            hits += 1
    return hits


def main():
    ap = argparse.ArgumentParser(
        prog="scan-site-data.sh",
        description="Scan a tree for site data: private and public IPv4/IPv6 addresses (documentation ranges "
                    "allowed), MACs, PEM and SSH key material, tokens, and the site's own patterns.")
    ap.add_argument("path", nargs="?", default=".", help="tree to scan (default: .); a git work tree scans its "
                    "tracked and untracked, not-ignored files")
    ap.add_argument("--history", action="store_true", help="also scan every commit on every ref (git log --all -p) and "
                    "every annotated tag's message")
    ap.add_argument("--denylist", action="append", default=[], metavar="FILE",
                    help="site patterns, one case-insensitive Python regex per line (# comments); keep this file "
                         "outside the repo. Repeatable; also $LABGATE_SCAN_DENYLIST")
    ap.add_argument("--allow", action="append", default=[], metavar="FILE",
                    help="regexes; a finding whose matched text matches one is ignored. Repeatable")
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        ap.error(f"not a directory: {a.path}")
    env = os.environ.get("LABGATE_SCAN_DENYLIST")
    deny = a.denylist + ([env] if env else [])
    site = load_patterns(deny, "denylist")
    allow = load_patterns(a.allow, "allowlist")
    skip = {os.path.realpath(p) for p in deny}   # a denylist inside the tree would match itself
    hits = scan_tree(a.path, site, allow, skip)
    if a.history:
        hits += scan_history(a.path, site, allow) + scan_tags(a.path, site, allow)
    where = a.path + (" and its history" if a.history else "")
    if hits:
        print(f"scan-site-data: {hits} finding(s) in {where}", file=sys.stderr)
        return 1
    print(f"scan-site-data: clean: {where} ({len(site)} site pattern(s))", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
