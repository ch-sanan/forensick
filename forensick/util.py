import math
import re
from collections import Counter
from pathlib import PurePosixPath


def kind(data, name=""):
    signatures = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"),
                  (b"GIF8", "gif"), (b"BM", "bmp"), (b"PK\x03\x04", "zip"),
                  (b"PK\x05\x06", "zip"), (b"\x1f\x8b", "gzip"),
                  (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"),
                  (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!", "rar"),
                  (b"%PDF-", "pdf"), (b"\x7fELF", "elf"), (b"MZ", "pe"),
                  (b"SQLite format 3\x00", "sqlite"),
                  (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
                  (b"\x0a\x0d\x0d\x0a", "pcapng"), (b"regf", "registry"),
                  (b"ElfFile\x00", "evtx")]
    for magic, label in signatures:
        if data.startswith(magic):
            return label
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data.startswith(b"fLaC"):
        return "flac"
    if data.startswith(b"OggS"):
        return "ogg"
    if data.startswith(b"ID3") or (len(data)>2 and data[0] == 255 and data[1] & 0xe0 == 0xe0 and data[1] & 6):
        return "mp3"
    if data[:4] == b"FORM" and data[8:12] in (b"AIFF", b"AIFC"):
        return "aiff"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if data[:512] and sum(c in (9, 10, 13) or 32 <= c < 127 for c in data[:512]) / len(data[:512]) > .9:
        return "text"
    return "unknown"


def entropy(data):
    if not data:
        return 0
    return round(-sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()), 3)


def safe_member(name):
    # Reject both Windows and POSIX traversal even on Linux.
    if "\x00" in name or "\\" in name or ":" in name:
        return False
    p = PurePosixPath(name)
    return bool(name) and not p.is_absolute() and ".." not in p.parts


def safe_name(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)[-100:] or "artifact.bin"


def terminal(text, limit=220):
    # Evidence must never emit terminal control sequences.
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(text))[:limit]


def textlike(data):
    return bool(data) and sum(c in (9, 10, 13) or 32 <= c < 127 for c in data) / len(data) > .85
