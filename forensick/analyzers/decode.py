import base64
import bisect
import html
import re
import struct
from urllib.parse import unquote_to_bytes

from ..util import kind, textlike

NAME = "decode"


def supports(a, data):
    return True


def wrapped(data):
    """Join encoded text that a tool broke into lines of equal length.

    base64 wraps at 76 characters, PEM at 64 and xxd -p at 60.
    """
    for block in re.finditer(rb"(?<![A-Za-z0-9+/_=-])(?:[A-Za-z0-9+/_-]{16,1024}[ \t]*\r?\n[ \t]*)+(?:[A-Za-z0-9+/_-]{1,1024}={0,6})?", data):
        lines = [(block.start()+m.start(), m.group()) for m in re.finditer(rb"[^\s]+", block.group())]
        i = 0
        while i < len(lines)-1:
            width, j = len(lines[i][1]), i+1
            while j < len(lines) and len(lines[j][1]) == width and not lines[j-1][1].endswith(b"="):
                j += 1
            # The last line may be shorter. A dashed line is a PEM marker.
            if j < len(lines) and len(lines[j][1]) < width and not lines[j-1][1].endswith(b"=") and not lines[j][1].startswith(b"--"):
                j += 1
            if j-i > 1:
                last = lines[j-1]
                yield lines[i][0], last[0]+len(last[1]), b"".join(text for _, text in lines[i:j])
            i = j


def unwrap(token):
    """Try the narrowest alphabet first: all hex is also valid Base64."""
    if re.fullmatch(rb"[0-9A-Fa-f]+", token) and len(token) % 2 == 0:
        return "hex", bytes.fromhex(token.decode())
    if re.fullmatch(rb"[A-Z2-7]+={0,6}", token):
        try:
            decoded = base64.b32decode(token+b"="*((-len(token))%8))
            if useful(decoded):
                return "base32", decoded
        except ValueError:
            pass
    return "base64", base64.b64decode(token+b"="*((-len(token))%4), altchars=b"-_" if re.search(rb"[-_]", token) else None, validate=True)


def useful(decoded):
    return textlike(decoded) or kind(decoded) not in ("unknown", "text")


def weak_candidates(data, deep):
    """Encodings that ordinary numbers and words also satisfy. The caller requires a flag in the result."""
    for m in re.finditer(rb"(?<![\w.])(?:[0-9]{1,3}[\s,;]{1,3}){5,}[0-9]{1,3}(?![\w.])", data):
        numbers = [int(x) for x in re.findall(rb"[0-9]+", m.group())]
        if max(numbers) < 256:
            yield "decimal", m.start(), bytes(numbers)
    if not deep:
        return
    for m in re.finditer(rb"(?<![!-~])[!-~]{15,4096}(?![!-~])", data):
        token = m.group()
        for name, decoder in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
            try:
                yield name, m.start(), decoder(token.removeprefix(b"<~").removesuffix(b"~>") if name == "ascii85" else token)
            except (ValueError, struct.error, OverflowError):
                continue


def candidates(data):
    spans = []
    for start, end, token in wrapped(data):
        try:
            encoding, decoded = unwrap(token)
        except ValueError:
            continue
        if useful(decoded):
            spans.append((start, end))
            yield encoding, start, decoded
    # The single lines of a joined block would only add fragments.
    for encoding, start, decoded in line_candidates(data):
        if encoding in ("hex", "base64", "base32"):
            index = bisect.bisect_right(spans, (start, float("inf")))-1
            if index >= 0 and start < spans[index][1]:
                continue
        yield encoding, start, decoded


def line_candidates(data):
    # derive() enforces the output limits. Hex and Base64 often hold a whole file on one line.
    patterns = [
        ("hex", rb"(?<![A-Fa-f0-9])[A-Fa-f0-9]{12,}(?![A-Fa-f0-9])"),
        ("base64", rb"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{12,}={0,2}(?![A-Za-z0-9_+/=-])"),
        ("binary", rb"(?<![01])(?:[01]{8}[ \t]?){3,4096}(?![01])"),
        ("percent", rb"(?:%[0-9a-fA-F]{2}|[A-Za-z0-9_.~{}-]){8,8192}"),
        ("escape", rb"(?:\\x[0-9a-fA-F]{2}){3,4096}"),
        ("html", rb"(?:&#(?:x[0-9a-fA-F]+|[0-9]+);){3,1024}"),
        ("base32", rb"(?<![A-Z2-7])[A-Z2-7]{16,8192}={0,6}(?![A-Z2-7])"),
        ("spaced-hex", rb"(?<![A-Fa-f0-9])[A-Fa-f0-9]{2}(?:[\s,:;-]{1,3}(?:0x)?[A-Fa-f0-9]{2}){5,}(?![A-Fa-f0-9])")]
    required = {"percent": b"%", "escape": b"\\x", "html": b"&#"}
    for encoding, pattern in patterns:
        if required.get(encoding, b"") not in data or encoding == "percent" and not re.search(rb"%[0-9a-fA-F]{2}", data):
            continue
        for m in re.finditer(pattern, data):
            token = m.group()
            try:
                if encoding == "hex":
                    decoded = bytes.fromhex(token.decode())
                elif encoding == "spaced-hex":
                    if not re.search(rb"[A-Fa-f]", token):
                        continue    # A table of decimal numbers
                    decoded = bytes.fromhex(re.sub(rb"0x|[\s,:;-]", b"", token).decode())
                elif encoding == "base64":
                    decoded = base64.b64decode(token+b"="*((-len(token))%4), altchars=b"-_", validate=True)
                elif encoding == "binary":
                    bits = re.sub(rb"\s", b"", token)
                    decoded = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
                elif encoding == "percent":
                    if b"%" not in token:
                        continue
                    decoded = unquote_to_bytes(token)
                elif encoding == "escape":
                    decoded = bytes.fromhex(token.decode().replace("\\x", ""))
                elif encoding == "html":
                    decoded = html.unescape(token.decode()).encode()
                else:
                    decoded = base64.b32decode(token+b"="*((-len(token))%8))
                if decoded != token and useful(decoded):
                    yield encoding, m.start(), decoded
            except (ValueError, UnicodeError):
                continue


FILES = {"png", "jpeg", "gif", "zip", "gzip", "bzip2", "xz", "7z", "rar", "pdf", "elf", "sqlite", "pcap", "pcapng", "wav"}


def deep_window(ctx, a, window, base):
    """The checks that read only the first 2 MiB elsewhere, for one later piece of a large file."""
    from .text import matches, familiar
    deep = ctx.config.mode == "deep"
    weak(ctx, a, window, base, deep)
    if not deep:
        return
    for m, value in matches(ctx, window[::-1]):
        if ctx.config.flag_prefixes or familiar(m.group().split(b"{", 1)[0]):
            ctx.derive(a, m.group(), f"reversed-{base+len(window)-m.end()}.txt", "reverse-bytes",
                       {"source_offset": base+len(window)-m.end(), "source_length": len(m.group())})
    escapes(ctx, a, window, base)


def escapes(ctx, a, data, base=0):
    """Handle escaped ASCII in JSON and JavaScript text without evaluating expressions."""
    from .text import matches
    if b"\\u00" not in data:
        return
    for match in re.finditer(rb"(?:\\u00[0-9a-fA-F]{2}){3,4096}", data):
        ctx.checkpoint()
        out = bytes.fromhex(match.group().replace(b"\\u00", b"").decode())
        if not textlike(out):
            continue
        count = ctx.decode_counts.get(a.id, 0)
        if count >= ctx.config.max_decode_candidates:
            ctx.warn(f"{a.id}: decode candidate limit reached. Later pieces were kept only if they held a flag or a known file type.")
            if count >= 2*ctx.config.max_decode_candidates or not next(matches(ctx, out), None):
                continue
        ctx.decode_counts[a.id] = count+1
        ctx.derive(a, out, f"unicode-{base+match.start()}.txt", "unicode-escape", {"source_offset": base+match.start()})


def analyze(ctx, a, data, base=0, allow_deep=True):
    from .text import matches
    count = ctx.decode_counts.get(a.id, 0)
    for encoding, offset, decoded in candidates(data):
        ctx.checkpoint()
        if count >= ctx.config.max_decode_candidates:
            # A disk image holds thousands of harmless pieces. Keep looking for the ones that matter.
            ctx.warn(f"{a.id}: decode candidate limit reached. Later pieces were kept only if they held a flag or a known file type.")
            if count >= 2*ctx.config.max_decode_candidates:
                break
            if kind(decoded) not in FILES and not next(matches(ctx, decoded), None):
                continue
        count += 1
        ctx.decode_counts[a.id] = count
        ctx.derive(a, decoded, f"{encoding}-{base+offset}.bin", encoding, {"source_offset": base+offset})
    if base:
        return      # The caller checks the later parts of a large file with deep_window().
    weak(ctx, a, data[:2*1024*1024], base, ctx.config.mode == "deep" and allow_deep)
    for start in range(2*1024*1024, len(data), 1024*1024):
        ctx.checkpoint()
        deep_window(ctx, a, data[start-8192:start+1024*1024], start-8192)
    if ctx.config.mode != "deep" or not allow_deep:
        return
    sample = data[:2*1024*1024]
    reversed_bytes = sample[::-1]
    if a.method != "reverse-bytes" and reversed_flag(ctx, sample, reversed_bytes):
        ctx.derive(a, reversed_bytes, "reversed.bin", "reverse-bytes", {"source_length": len(sample)})
    if len(data) <= 262144:
        whitespace(ctx, a, data)
        if len(data) >= 441 and re.fullmatch(rb"[01\s]+", data):
            from .vision import binary_grid
            binary_grid(ctx, a, b"".join(data.split()))
    escapes(ctx, a, sample)


def reversed_flag(ctx, data, backwards):
    """Program code read backwards is full of word{...} shapes, so it needs a known prefix."""
    from .text import matches, familiar, looks_like_code
    hits = [m.group().split(b"{", 1)[0] for m, _ in matches(ctx, backwards)]
    if not hits or ctx.config.flag_prefixes or any(map(familiar, hits)):
        return bool(hits)
    return not any(looks_like_code(data, m) for m, _ in matches(ctx, data))


def weak(ctx, a, data, base, deep):
    from .text import matches
    for encoding, offset, decoded in weak_candidates(data, deep):
        ctx.checkpoint()
        if textlike(decoded) and next(matches(ctx, decoded), None):
            ctx.derive(a, decoded, f"{encoding}-{base+offset}.bin", encoding, {"source_offset": base+offset})


def whitespace(ctx, a, data):
    """Pure two-symbol whitespace carriers, including zero-width characters."""
    from .text import matches
    if len(data) < 32:
        return
    try:
        chars = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return
    if not all(c.isspace() or c in "\u200b\u200c\u200d\ufeff" for c in chars):
        return
    for stream in dict.fromkeys([chars,chars.replace("\n","").replace("\r","")]):
        alphabet = sorted(set(stream))
        if len(alphabet) != 2 or len(stream)<32:
            continue
        for zero,one in (alphabet,alphabet[::-1]):
            ctx.checkpoint()
            digits = stream.translate(str.maketrans({zero:"0",one:"1"}))
            n = len(digits)//8
            payload = int(digits[:n*8],2).to_bytes(n,"big")
            if next(matches(ctx,payload),None) or textlike(payload):
                ctx.derive(a,payload,"whitespace.bin","whitespace-bits",
                           {"zero":f"U+{ord(zero):04X}","one":f"U+{ord(one):04X}",
                            "line_breaks_removed":len(stream)!=len(chars),"trailing_bits":len(digits)%8})
