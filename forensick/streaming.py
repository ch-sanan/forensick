"""Stream the remainder of large inputs without loading them into memory."""
import hashlib
from pathlib import Path


def scan_tail(ctx, a, prefix):
    from .analyzers import text, decode
    digest = hashlib.sha256(prefix)
    inspected = len(prefix)
    overlap = prefix[-65536:]
    try:
        with Path(a.path).open("rb") as source:
            source.seek(inspected)
            while True:
                ctx.checkpoint()
                chunk = source.read(1024*1024)
                if not chunk:
                    break
                digest.update(chunk)
                window = overlap+chunk
                base = inspected-len(overlap)
                inspected += len(chunk)
                a.inspected_bytes = inspected
                ctx.progress(a, inspected)
                if not chunk.strip(b"\0") and not overlap.strip(b"\0"):
                    overlap = window[-65536:]
                    continue        # Empty disk space
                if "text" not in ctx.config.disable:
                    text.scan_text(ctx, a, window, base, "streamed-bytes")
                    text.scan_utf16(ctx, a, window, base)
                if "decode" not in ctx.config.disable:
                    decode.analyze(ctx, a, window, base=base, allow_deep=False)
                    decode.deep_window(ctx, a, window[-len(chunk)-8192:], inspected-len(chunk)-min(8192, len(overlap)))
                overlap = window[-65536:]
    finally:
        a.sha256 = digest.hexdigest()
        a.hash_scope = "full" if inspected == a.size else "inspected-prefix"
        a.inspected_bytes = inspected
        a.metadata["streaming"] = {"bytes_read": inspected, "expected_bytes": a.size,
                                   "chunk_bytes": 1024*1024, "overlap_bytes": 65536}
