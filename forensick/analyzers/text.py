import base64
import ipaddress
import json
import re

NAME = "text"
DEFAULT_FLAG = rb"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{1,31}\{[^\x00-\x1f\x7f{}]{1,256}\}"
CREDENTIAL = re.compile(rb'''(?i)(?<![\w.-])([\w.-]{0,128}(?:password|passwd|pwd|username|user_name|api[_-]?key|secret|access[_-]?token)[\w.-]{0,128})["']?\s*[:=]\s*["']?([^\s"'<>;,}{]{1,256})''')
CREDENTIAL_WORDS = (b"password", b"passwd", b"pwd", b"username", b"user_name", b"apikey", b"api_key", b"api-key", b"secret",
                    b"accesstoken", b"access_token", b"access-token")
KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
JWT = re.compile(rb"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,4096})\.(eyJ[A-Za-z0-9_-]{4,8192})\.([A-Za-z0-9_-]{0,1024})(?![A-Za-z0-9_-])")
HASH = re.compile(rb"(?<![a-zA-Z0-9])(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})(?![a-zA-Z0-9])")
MODULAR_HASH = re.compile(rb"(?:\$(?:2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|(?:[156]|apr1|argon2id|argon2i|argon2d)\$[^\s:\x00\"',;]{3,300})|pbkdf2_sha256\$[^\s\x00\"',;]{3,300}|\{SSHA\}[A-Za-z0-9+/=]{20,300})")
URL = re.compile(rb"(?:https?|ftp|ssh|postgres(?:ql)?|mysql|mongodb|redis)://[^\s<>\"'\x00-\x20]{3,512}", re.I)
MAIL = re.compile(rb"(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,190}\.[a-zA-Z]{2,16}")
IP = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def supports(a, data):
    return True


def flag_regex(ctx):
    if ctx.config.flag_prefixes:
        return re.compile(rb"(?<![A-Za-z0-9_])(?:" + b"|".join(re.escape(p.encode()) for p in ctx.config.flag_prefixes) + rb")\{[^\x00-\x1f\x7f{}]{1,256}\}")
    return re.compile(DEFAULT_FLAG)


def familiar(prefix):
    return prefix.lower().endswith((b"flag",b"ctf")) or prefix.lower() in (b"htb",b"thm",b"avg",b"vanguard")


KEYWORDS = frozenset(b"if else try catch finally do while for switch case default return function class struct enum union "
                     b"interface namespace static void const let var match loop unsafe impl trait type new import export from "
                     b"body html head main nav div span table thead tbody tr td th ul ol li img svg header footer section "
                     b"article aside form input button select label textarea code pre small strong summary details figure "
                     b"figcaption canvas video iframe hover focus active root before after child media page".split())
CSS_PROPERTY = re.compile(rb"\s*(?:--[\w-]+|-(?:webkit|moz|ms|o)-[\w-]+|(?:accent|align|animation|appearance|aspect|backdrop|background|border|bottom|box|break|"
                          rb"caret|clear|clip|color|column|content|cursor|direction|display|fill|filter|flex|float|font|gap|grid|height|inset|"
                          rb"justify|left|letter|line|list|margin|mask|max|min|object|opacity|order|outline|overflow|padding|page|place|pointer|"
                          rb"position|quotes|resize|right|row|scroll|src|stroke|tab|table|text|top|transform|transition|user|vertical|"
                          rb"visibility|white|width|will|word|writing|z|zoom)(?:-[a-z-]+)?)\s*:")


def looks_like_code(data, m):
    """Recognize CSS rules, LaTeX commands and program blocks that share the word{...} shape.

    Never applied to familiar or user-supplied prefixes.
    """
    prefix, body = m.group()[:-1].split(b"{", 1)
    # A letter before the backslash means a Windows path, not a LaTeX command.
    latex = prefix.isalpha() and re.search(rb"(?:^|[^\w:.])\\$", data[max(0, m.start()-2):m.start()])
    return (bool(latex) or prefix in KEYWORDS
            or bool(CSS_PROPERTY.match(body)) or body.rstrip().endswith(b";"))


def matches(ctx, data):
    """Avoid fabricating candidate strings from lossy binary conversions."""
    if b"{" not in data:
        return
    binary = None
    for m in flag_regex(ctx).finditer(data):
        prefix = m.group().split(b"{",1)[0]
        if len(prefix)<4 and not ctx.config.flag_prefixes and not familiar(prefix):
            if binary is None:
                from ..util import textlike
                binary = len(data)>512 and not textlike(data[:1024])
            # A window can start as text and continue as random data, so look around the match too.
            if binary or len(data)>512 and not textlike(data[max(0, m.start()-256):m.end()+256]):
                continue
        try:
            value = m.group().decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not value.isprintable():
            continue
        yield m, value


def scan_text(ctx, a, data, base=0, method="raw-bytes"):
    def offset(i):
        return base+i if base is not None else None
    for m, value in matches(ctx, data):
        prefix = m.group().split(b"{", 1)[0].lower()
        known = familiar(prefix)
        if not known and not ctx.config.flag_prefixes and looks_like_code(data, m):
            ctx.add(a, "clue", "Code or markup in flag-like braces", value, "low", method, offset(m.start()),
                    {"note": "Kept out of the flag list. Use --flag-prefix if this is the expected format."})
            continue
        confidence = "high" if known or ctx.config.flag_prefixes else "medium"
        if a.method.startswith(("ocr-", "image-ocr")):
            confidence = "low" if any(ch.isspace() for ch in value) else "medium"
        ctx.add(a, "flag", "Flag candidate", value, confidence, method, offset(m.start()))
    lower = data.lower()
    for m in CREDENTIAL.finditer(data) if any(word in lower for word in CREDENTIAL_WORDS) else ():
        key, value = (v.decode("utf-8", "replace") for v in m.groups())
        ctx.add(a, "credential", "Credential assignment candidate", f"{key}={value}", "medium", method,
                offset(m.start()), {"field": key, "value": value, "verified": False})
    for m in KEY.finditer(data):
        ctx.add(a, "key", "Private-key material marker", m.group().decode(), "high", method, offset(m.start()),
                {"note": "Marker detected; key validity and completeness not verified."})
        key_type = m.group()[11:-5]
        end_marker = b"-----END "+key_type+b"-----"
        end = data.find(end_marker, m.end(), min(len(data), m.end()+32768))
        if end != -1:
            from ..crypto import scan_key
            scan_key(ctx, a, data[m.start():end+len(end_marker)], offset(m.start()))
            ctx.derive(a, data[m.start():end+len(end_marker)], "private-key.pem", "pem-extract",
                       {"source_offset": offset(m.start()), "validity": "not cryptographically checked"})
    for m in re.finditer(rb"(?im)Authorization:\s*Basic\s+([A-Za-z0-9+/=]{4,2048})", data) if b"authorization:" in lower else ():
        try:
            decoded = base64.b64decode(m[1], validate=True).decode("utf-8")
            if ":" in decoded:
                ctx.add(a, "credential", "HTTP Basic credentials", decoded, "high", method, offset(m.start()), {"verified": False})
        except (ValueError, UnicodeError):
            pass
    for m in re.finditer(rb"(?im)(?:Authorization:\s*Bearer\s+|(?:Set-)?Cookie:\s*)([^\r\n\x00]{1,2048})", data) if b"authorization:" in lower or b"cookie:" in lower else ():
        ctx.add(a, "token", "Bearer token or cookie", m[1].decode("utf-8", "replace"), "medium", method, offset(m.start()))
    for m in JWT.finditer(data) if b"eyJ" in data else ():
        try:
            header = json.loads(base64.urlsafe_b64decode(m[1]+b"="*((-len(m[1]))%4)))
            payload = json.loads(base64.urlsafe_b64decode(m[2]+b"="*((-len(m[2]))%4)))
            ctx.add(a, "token", "JWT decoded (see separate verification result if a key was supplied)", m.group().decode(), "high", method, offset(m.start()),
                    {"header": header, "payload": payload, "signature_verified": None, "verification": "see separate jwt-verification finding when configured"})
            ctx.derive(a, json.dumps({"header": header, "payload": payload}).encode(), "jwt.json", "jwt-base64url", {"source_offset": offset(m.start())})
            from ..crypto import scan_jwt
            scan_jwt(ctx, a, m.group().decode(), offset(m.start()))
        except (ValueError, UnicodeError):
            pass
    for m in MODULAR_HASH.finditer(data):
        from ..hashes import identify
        if not m.group().isascii():
            continue
        identified = identify(m.group().decode())
        ctx.add(a, "hash", "Password hash candidate", m.group().decode(), identified["confidence"], method, offset(m.start()), identified)
    for m in HASH.finditer(data):
        size = len(m.group())
        ctx.add(a, "hash", "Hex digest candidate", m.group().decode(), "low", method, offset(m.start()),
                {"possible_formats": {32: "MD5 / NTLM / arbitrary 128-bit value", 40: "SHA-1 / arbitrary 160-bit value", 64: "SHA-256 / arbitrary 256-bit value", 128: "SHA-512 / arbitrary 512-bit value"}[size]})
    for regex, label in ((URL, "URL"), (MAIL, "Email"), (IP, "IPv4 address")):
        if label == "URL" and b"://" not in data:
            continue
        for i, m in enumerate(regex.finditer(data)):
            if i >= 500:
                break
            value = m.group().decode("utf-8", "replace")
            if label == "IPv4 address":
                try:
                    ipaddress.IPv4Address(value)
                except ValueError:
                    continue
            ctx.add(a, "ioc", label, value, "medium", method, offset(m.start()))
            if label == "URL":
                from urllib.parse import urlsplit, unquote
                try:
                    parts = urlsplit(value)
                    if parts.password is not None:
                        pwd = unquote(parts.password)
                        ctx.add(a, "credential", "Credentials in URL", f"{unquote(parts.username or '')}:{pwd}", "high", method, offset(m.start()), {"verified": False})
                except ValueError:
                    pass


def analyze(ctx, a, data):
    step = 1024*1024
    for pos in range(0, len(data), step):
        ctx.checkpoint()
        scan_text(ctx, a, data[pos:pos+step+8192], pos)
    scan_utf16(ctx, a, data)
    if len(data) <= 65536:
        pairs = re.findall(rb"\(\s*(-?\d{1,2}\.\d{3,9})\s*,\s*(-?\d{1,3}\.\d{3,9})\s*\)",data)
        pairs = [(float(x),float(y)) for x,y in pairs if abs(float(x)) <= 90 and abs(float(y)) <= 180]
        if 3 <= len(pairs) <= 256:
            ctx.add(a, "clue", "Geographic coordinates", f"{len(pairs)} latitude/longitude pairs in source order",
                    "medium", "coordinate-list", details={"coordinates": pairs})
            csv = "latitude,longitude\n"+"".join(f"{x},{y}\n" for x,y in pairs)
            ctx.derive(a, csv.encode(), "coordinates.csv", "coordinate-list")


def scan_utf16(ctx, a, data, base=0):
    # The opposite byte alignment can appear to be the same string minus
    # one letter. Prefer the longest span, then the earliest byte.
    hits = []
    for endian, regex in (("le", rb"(?:[\x20-\x7e]\x00){4,4096}"), ("be", rb"(?:\x00[\x20-\x7e]){4,4096}")):
        for i, m in enumerate(re.finditer(regex, data)):
            if i >= 1000:
                ctx.warn(f"{a.id}: UTF-16 string limit reached.")
                break
            decoded = m.group().decode("utf-16-"+endian).encode()
            if flag_regex(ctx).search(decoded) or CREDENTIAL.search(decoded) or b"http" in decoded:
                hits.append((m.start(), m.end(), endian, decoded))
    accepted = set()
    for start, end, endian, decoded in sorted(hits, key=lambda x: (x[0]-x[1], x[0])):
        if any((start+i, end+j) in accepted for i in (-1, 1) for j in (-1, 1)):
            continue
        accepted.add((start, end))
        ctx.derive(a, decoded, f"utf16-{endian}-{base+start}.txt", f"utf16-{endian}", {"source_offset": base+start})
