"""labgate.uploads: a file sent to a device, as the whole request body (--upload) or in a multipart form (--form-file,
--form-field), from the client's stdin.

The client says how big each file is, because devices need the length first (Proxmox VE refuses a chunked upload) and
the gateway neither holds a file in memory nor writes it to disk. It's also how a file cut short is noticed: the
request is then broken off before its end, so the device never gets one that looks whole. Several files come one after
another on stdin, in the options' order.

Nothing here reads a path on the gateway: a file's name is only what the device is told. Stdlib only; no labgate module
is imported (labgate.writes checks an Upload against its rules).
"""
import os, re, secrets, select
from typing import NamedTuple

OPTIONS = ("--upload", "--upload-type", "--form-file", "--form-field")   # each takes a value
METHODS = ("POST", "PUT", "PATCH")
FIELD = r"[A-Za-z_][A-Za-z0-9_.-]{0,63}"
# What a file may be called: nothing that could end the header it's in, look like a path, or be trimmed by the device
NAME = r"[A-Za-z0-9_](?:[A-Za-z0-9._+@()\[\] =~-]{0,148}[A-Za-z0-9._+@()\[\]=~-])?"
TYPE = r"[A-Za-z0-9][A-Za-z0-9.+-]{0,60}/[A-Za-z0-9][A-Za-z0-9.+-]{0,60}"
# Types a device reads parameters from: JSON (its older x- names and one-per-line form too) and forms. A files: raw
# rule refuses them (labgate.writes)
PARAMS = (r"(?i:(?:application|text)/(?:x-)?(?:nd)?json|[^/]+/[^/]+\+json|application/x-www-form-urlencoded"
          r"|multipart/.+)")
SIZE = r"[0-9]{1,15}"
DEFAULT_TYPE = "application/octet-stream"
CHUNK = 64 * 1024
STDIN_TIMEOUT = 120   # s, each wait for the client's next bytes


class BadUpload(ValueError):
    """Upload options that can't be used."""


class UploadStopped(Exception):
    """An upload that didn't go through whole. size: the files' bytes passed on."""

    def __init__(self, text, size):
        super().__init__(text)
        self.size = size


class File(NamedTuple):
    """One file: its form field ("" for a raw body), the name the device is told ("" for a raw body), bytes, type."""
    field: str
    name: str
    size: int
    ctype: str


class Upload(NamedTuple):
    """What a call sends in place of a JSON body. raw: one file, the whole body; else a form of fields {name: text}
    and files."""
    raw: bool
    files: tuple
    fields: dict

    @property
    def size(self):
        return sum(f.size for f in self.files)

    @property
    def names(self):
        """The files' names for the audit line ("" for a raw body)."""
        return ",".join(f.name for f in self.files)


def parse(given):
    """The Upload for the options as given, [(option, value), …] in order; BadUpload saying what's wrong."""
    raw = [v for o, v in given if o == "--upload"]
    ctype = [v for o, v in given if o == "--upload-type"]
    if raw:
        if len(raw) > 1 or len(ctype) > 1 or len(given) > len(raw) + len(ctype):
            raise BadUpload("--upload sends one file as the whole body: once, with nothing but --upload-type")
        if not re.fullmatch(SIZE, raw[0]):
            raise BadUpload("--upload takes the file's size in bytes")
        if ctype and not re.fullmatch(TYPE, ctype[0]):
            raise BadUpload("--upload-type takes a content type, such as image/png")
        return Upload(True, (File("", "", int(raw[0]), ctype[0] if ctype else DEFAULT_TYPE),), {})
    if ctype:
        raise BadUpload("--upload-type goes with --upload (a form's file: --form-file <field>=<name>:<bytes>:<type>)")
    files, fields, seen = [], {}, set()
    for o, v in given:
        if o == "--form-file":
            m = re.fullmatch(f"({FIELD})=({NAME}):({SIZE})(?::({TYPE}))?", v)
            if not m:
                raise BadUpload("--form-file takes <field>=<file name>:<bytes>, then :<content type> if you like; a "
                                "name has letters, digits, spaces and ._+@()[]=~- (it needn't be the file's own)")
            files.append(File(m[1], m[2], int(m[3]), m[4] or DEFAULT_TYPE))
            name = m[1]
        else:
            m = re.fullmatch(f"({FIELD})=([^\\x00-\\x1f\\x7f]*)", v)
            if not m:
                raise BadUpload("--form-field takes <name>=<value>, the value one line of text")
            try:
                v.encode()
            except UnicodeEncodeError:   # bytes that aren't UTF-8 (a surrogate each)
                raise BadUpload("--form-field: the value isn't UTF-8 text") from None
            name = m[1]
            fields[name] = m[2]
        if name in seen:   # a device may take either one, and a rule would have checked the other
            raise BadUpload(f"form field {name} is given twice")
        seen.add(name)
    if not files:
        raise BadUpload("--form-field goes with --form-file: a form without a file isn't sent")
    return Upload(False, tuple(files), fields)


class Stream:
    """An Upload as a request body: iterated once by http.client, it passes on fd's bytes as they come. length: the
    whole body's (its Content-Length); ctype: its Content-Type; begun: whether any of it was asked for, after which
    the call can't be made again; sent: the files' bytes passed on. It has no read(), so http.client iterates it."""

    def __init__(self, upload, fd=0):
        self.upload, self.fd = upload, fd
        self.begun, self.sent = False, 0
        if upload.raw:
            self.ctype, self._heads, self._end = upload.files[0].ctype, [b""], b""
        else:
            b = secrets.token_hex(20)   # not guessable, so a field or file can't hold it
            self.ctype = f"multipart/form-data; boundary={b}"
            # The text fields first: Proxmox VE reads none after the file. Content-Disposition is each part's first
            # header: it looks for it there
            texts = "".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                            for k, v in upload.fields.items())
            heads = [f'--{b}\r\nContent-Disposition: form-data; name="{f.field}"; filename="{f.name}"\r\n'
                     f"Content-Type: {f.ctype}\r\n\r\n" for f in upload.files]
            heads = [texts + heads[0]] + ["\r\n" + h for h in heads[1:]]
            self._heads, self._end = [h.encode() for h in heads], f"\r\n--{b}--\r\n".encode()
        self.length = upload.size + sum(map(len, self._heads)) + len(self._end)

    def _read(self, n, slow="nothing more came on stdin"):
        try:
            if not select.select([self.fd], [], [], STDIN_TIMEOUT)[0]:
                raise UploadStopped(f"{slow} for {STDIN_TIMEOUT} s: broken off after {self.sent} of "
                                    f"{self.upload.size} bytes, so the device has at most part of it", self.sent)
            return os.read(self.fd, n)
        except OSError as e:   # not as an OSError: that would read as the device's connection
            raise UploadStopped(f"stdin can't be read ({type(e).__name__}): broken off after {self.sent} of "
                                f"{self.upload.size} bytes, so the device has at most part of it", self.sent) from None

    def _no_more(self):
        """Before the last byte goes: more on stdin than the options said means a wrong size, so a wrong file."""
        if self._read(1, f"all {self.upload.size} bytes came, but stdin wasn't closed"):
            raise UploadStopped(f"stdin has more than the {self.upload.size} bytes the options give: broken off, so the "
                                "device has at most part of it; give each file's exact size", self.sent)

    def __iter__(self):
        self.begun = True
        last = len(self.upload.files) - 1
        for i, (head, f) in enumerate(zip(self._heads, self.upload.files, strict=True)):
            if head:
                yield head
            left = f.size
            if not left and i == last:
                self._no_more()
            while left:
                data = self._read(min(CHUNK, left))
                if not data:
                    raise UploadStopped(f"stdin ended after {self.sent} of {self.upload.size} bytes: broken off, so the "
                                        "device has at most part of it", self.sent)
                left -= len(data)
                if not left and i == last:
                    self._no_more()
                yield data
                self.sent += len(data)
        if self._end:
            yield self._end
