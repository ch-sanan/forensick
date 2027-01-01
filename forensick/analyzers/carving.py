"""Find where embedded files end, and read damaged or unlisted compressed data.

Every function accepts bytes or a memory map, so large files need not be loaded.
"""
import bz2
import lzma
import struct
import zlib
from dataclasses import dataclass

LOCAL = b"PK\x03\x04"
CENTRAL = b"PK\x01\x02"
EOCD = b"PK\x05\x06"
STREAMS = {"gzip": lambda: zlib.decompressobj(31), "bzip2": bz2.BZ2Decompressor, "xz": lzma.LZMADecompressor}
MAGIC = {"gzip": b"\x1f\x8b", "bzip2": b"BZh", "xz": b"\xfd7zXZ\x00"}
ERRORS = (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError)


def at(data, pos, signature):
    """startswith() for bytes and memory maps alike."""
    return pos >= 0 and data[pos:pos+len(signature)] == signature


def slices(data, start, end):
    for pos in range(start, end, 1 << 20):
        yield data[pos:min(pos+(1 << 20), end)]


@dataclass
class Stream:
    data: bytes
    end: int        # offset just after the last complete or attempted member
    problem: str    # empty when every member passed its own integrity check


def pieces(data, kind, state, start=0, tick=lambda: None, size=1 << 20):
    """Decompress one or more members in blocks of at most size bytes.

    Yields everything readable before damage. state.end and state.problem describe the outcome.
    """
    pos, total = start, 0
    state.end = start
    while at(data, pos, MAGIC[kind]):
        decoder, fed, step = STREAMS[kind](), pos, 65536
        while not decoder.eof:
            tick()
            # zlib can copy its state, so a damaged block costs bytes instead of 64 KiB.
            saved = decoder.copy() if kind == "gzip" and step > 1 else None
            block = data[fed:fed+step] if kind == "gzip" or decoder.needs_input else b""
            hungry = kind == "gzip" or decoder.needs_input
            try:
                out = decoder.decompress(block, size)
            except ERRORS as exc:
                if saved is not None:
                    decoder, step = saved, 1
                    continue
                state.end, state.problem = len(data), f"damaged data after {total} bytes ({exc})"
                return
            fed += len(block)
            if kind == "gzip":
                fed -= len(decoder.unused_data if decoder.eof else decoder.unconsumed_tail)
            state.end = fed
            total += len(out)
            if out:
                yield out
            elif hungry and not block and not decoder.eof:
                state.end, state.problem = len(data), f"stream is cut short, {total} bytes recovered"
                return
        pos = fed if kind == "gzip" else fed-len(decoder.unused_data)
        state.end = pos


def expand(data, kind, limit, start=0, tick=lambda: None):
    """Decompress into memory. Returns at most limit+1 bytes so that callers can recognize an oversized stream."""
    state, out = Stream(b"", start, ""), bytearray()
    for block in pieces(data, kind, state, start, tick, min(limit+1, 1 << 20)):
        out += block
        if len(out) > limit:
            return Stream(bytes(out[:limit+1]), state.end, "output limit reached")
    state.data = bytes(out)
    return state


def inflate(data, start, stop, limit):
    """Raw deflate in small slices. Returns (output, end offset), or None if it does not end cleanly."""
    decoder, out, at = zlib.decompressobj(-15), bytearray(), start
    stop = min(stop, len(data))     # Headers can claim more than the file holds.
    try:
        while not decoder.eof and at < stop and len(out) <= limit:
            block = data[at:min(at+65536, stop)]
            out += decoder.decompress(block, limit+1-len(out))
            at += len(block)
    except zlib.error:
        return None
    if len(out) > limit or not decoder.eof:
        return None
    return bytes(out), at-len(decoder.unused_data)


def header_end(data, pos):
    """Offset of the member content that follows a local header."""
    return pos+30+sum(struct.unpack_from("<2H", data, pos+26)) if 0 <= pos <= len(data)-30 else pos+30


@dataclass
class Member:
    name: str
    data: bytes
    end: int
    verified: bool
    encrypted: bool


def zip_member(data, pos, limit, info=None):
    """Read a ZIP member from its local header. Ignores the encryption bit.

    info is the matching directory entry, which stays correct when the local
    header leaves the size and checksum to a trailing descriptor.
    Returns None if nothing trustworthy can be read.
    """
    if pos < 0 or pos+30 > len(data) or not at(data, pos, LOCAL):
        return None
    _, flags, method, _, _, crc, csize, usize, n, _ = struct.unpack_from("<5H3I2H", data, pos+4)
    start = header_end(data, pos)
    if method not in (0, 8) or not n or start > len(data):
        return None
    deferred = bool(flags & 8)
    if info is not None:
        crc, csize, usize, deferred = info.CRC, info.compress_size, info.file_size, False
    name = data[pos+30:pos+30+n].decode("utf-8" if flags & 0x800 else "cp437", "replace")
    if method == 0:
        if deferred or csize != usize or csize > limit or start+csize > len(data):
            return None
        body, end = data[start:start+csize], start+csize
    else:
        result = inflate(data, start, start+csize if csize and not deferred else len(data), limit)
        if result is None:
            return None
        body, end = result
        if deferred:
            tail = end+4 if at(data, end, b"PK\x07\x08") else end
            if tail+12 > len(data):
                return Member(name, body, end, False, bool(flags & 1))
            crc, end = int.from_bytes(data[tail:tail+4], "little"), tail+12
    return Member(name, body, end, zlib.crc32(body) == crc, bool(flags & 1))


def zip_end(data, pos):
    """End of the ZIP whose first local header is at pos, or None without a matching directory."""
    found = data.find(EOCD, pos)
    for _ in range(256):
        if found < 0 or found+22 > len(data):
            return None
        size, offset, comment = struct.unpack_from("<IIH", data, found+12)
        if found-size-offset == pos and at(data, found-size, CENTRAL):
            return min(found+22+comment, len(data))
        found = data.find(EOCD, found+4)
    return None


def png_end(data, pos):
    at = pos+8
    for _ in range(100000):
        if at+12 > len(data):
            return None
        size = int.from_bytes(data[at:at+4], "big")
        if at+12+size > len(data):
            return None
        at += 12+size
        if data[at-size-8:at-size-4] == b"IEND":
            return at
    return None


def jpeg_end(data, pos):
    """Walk the marker segments, so an EXIF thumbnail does not end the picture early."""
    at = pos+2
    for _ in range(100000):
        if at+4 > len(data) or data[at] != 0xff:
            return None
        tag = data[at+1]
        if tag == 0xd9:
            return at+2
        if tag == 0xff:
            at += 1
            continue
        size = int.from_bytes(data[at+2:at+4], "big")
        if size < 2:
            return None
        at += 2+size
        if tag == 0xda:
            # Inside scan data, ff is followed by 00 or a restart marker.
            while True:
                at = data.find(b"\xff", at)
                if at < 0 or at+1 >= len(data):
                    return None
                if data[at+1] == 0 or 0xd0 <= data[at+1] <= 0xd7:
                    at += 2
                else:
                    break
    return None


def pdf_end(data, pos):
    """Last end marker before another PDF starts. Saved revisions add several markers."""
    following = data.find(b"%PDF-", pos+5)
    last = data.rfind(b"%%EOF", pos, following if following > 0 else len(data))
    return last+5 if last > 0 else None
