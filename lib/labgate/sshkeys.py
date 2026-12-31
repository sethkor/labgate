"""labgate.sshkeys: the kinds of SSH key that may log in, for check's lines about the ones to replace.

It only reads the keys file, and only reports: install.sh decides which keys go in, sshd which ones work. A key is
named by its line and role, never by its comment or its value: the agent's role sees check's output too.
"""
import base64
import os
import pwd
import re

KEYS_DIR = "/etc/ssh/authorized_keys"   # install.sh's KEYS_DEST, and Docker's: a file per user, root's, 0644
USER = "labgate"   # install.sh's USER_NAME
MIN_RSA_BITS = 3072   # install.sh's
SSHD_MIN_RSA_BITS = 1024   # sshd refuses a shorter one (its RequiredRSASize, unless set higher)
# Options (a quoted value can hold spaces, and sshd reads \" in one as a quote; install.sh takes no backslash there),
# then the key's type and its base64
LINE_RE = re.compile(r'\s*(?P<opts>(?:[^\s"]|"(?:[^"\\]|\\.)*")+\s+)??'
                     r'(?P<type>(?:ssh|ecdsa|sk)-[^\s",=]+)\s+(?P<key>\S+)')
# Only labgate-ssh's own role: the last word of another command, in a file edited by hand, could be a secret
ROLE_RE = re.compile(r'(?:^|,)command="(?:[^"\s]*/)?labgate-ssh\s+([a-z][a-z0-9-]{0,31})"', re.IGNORECASE)
# NIST disallows these after 2027 (docs/post-quantum.md). Security keys (sk-…) aren't here: most can't make another
# kind, and docs/admin-keys.md still recommends them.
OLD_CURVES = {"ssh-ed25519": "Ed25519", "ecdsa-sha2-nistp256": "P-256"}


def keys_file():
    """The gateway user's keys file: this user's own, or labgate's when root runs check from a shell on the gateway."""
    uid = os.geteuid()
    return os.path.join(KEYS_DIR, pwd.getpwuid(uid).pw_name if uid else USER)


def rsa_bits(key):
    """The size of an ssh-rsa key's modulus, from its base64 (RFC 4253 6.6: the type, e and n, each with its length in
    front), or None when it can't be read."""
    try:
        blob, parts = base64.b64decode(key, validate=True), []
    except ValueError:   # binascii.Error is one
        return None
    while blob:
        size = int.from_bytes(blob[:4], "big")
        if len(blob) < 4 + size:
            return None
        parts.append(blob[4:4 + size])
        blob = blob[4 + size:]
    return int.from_bytes(parts[2], "big").bit_length() if len(parts) == 3 and parts[0] == b"ssh-rsa" else None


def weak(kind, key):
    """Why install.sh would refuse this key as a new one, and what to do, or None."""
    if kind == "ssh-dss":
        return "is a DSA key, which OpenSSH no longer accepts: take its line out"
    replace = ": replace it (docs/admin-keys.md, Rotation)"
    if kind == "ssh-rsa":
        bits = rsa_bits(key)
        if bits is None:
            return "is an RSA key that can't be read" + replace
        if bits < SSHD_MIN_RSA_BITS:
            return f"is an RSA key of {bits} bits, which OpenSSH no longer accepts: take its line out"
        if bits < MIN_RSA_BITS:
            return f"is an RSA key of {bits} bits, under {MIN_RSA_BITS}{replace}"
    return None


def key_lines(path=None):
    """check's lines about the keys that may log in: a WARNING for each weak one, then one line for all the Ed25519 and
    P-256 ones. No lines when there's nothing to replace, or no such file (keys kept somewhere else)."""
    try:
        with open(path or keys_file(), encoding="utf-8", errors="replace") as f:
            text = f.read()
    except (FileNotFoundError, KeyError):   # KeyError: this user has no name
        return []
    except OSError as e:
        return [f"ssh keys: can't be checked: {e.strerror}"]
    out, old = [], []
    for n, line in enumerate(text.split("\n"), 1):
        m = None if line.lstrip().startswith("#") else LINE_RE.match(line)
        if not m:
            continue
        role = ROLE_RE.search(m["opts"] or "")
        where = f"line {n}" + (f" ({role[1]})" if role else "")
        why = weak(m["type"], m["key"])
        if why:
            out.append(f"ssh keys WARNING: {where} {why}")
        elif m["type"] in OLD_CURVES:
            old.append(f"{where} {OLD_CURVES[m['type']]}")
    if old:
        out.append(f"ssh keys to replace by the end of 2027: {', '.join(old)}. They still work; NIST disallows these "
                   "kinds after that (docs/post-quantum.md)")
    return out
