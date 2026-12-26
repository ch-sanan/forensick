"""Copy SQLite + WAL together before opening; never let SQLite touch original sidecars."""
import hashlib
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path


def sidecar(ctx, artifact, suffix):
    if artifact.parent is None:
        path = Path(artifact.path+suffix)
        return path if path.is_file() and not path.is_symlink() else None
    match = next((x for x in ctx.artifacts if x.parent == artifact.parent and x.label == artifact.label+suffix), None)
    return Path(match.path) if match else None


@contextmanager
def snapshot(ctx, artifact):
    source = Path(artifact.path)
    wal = sidecar(ctx, artifact, "-wal")
    if wal is None:
        conn = sqlite3.connect(source.as_uri()+"?mode=ro&immutable=1", uri=True)
        try:
            artifact.metadata["sqlite_snapshot"] = {"wal_incorporated": False, "reason": "No adjacent/matching WAL supplied"}
            yield conn, "read-only main database; no WAL supplied"
        finally:
            conn.close()
        return
    total = source.stat().st_size+wal.stat().st_size
    if total+ctx.extracted_bytes+ctx.work_bytes > ctx.config.max_extracted_bytes:
        raise ValueError("SQLite+WAL snapshot exceeds extraction/work byte budget; increase --max-extracted-mb")
    ctx.work_bytes += total
    try:
        with tempfile.TemporaryDirectory(prefix="sqlite-work-", dir=ctx.output) as directory:
            dest = Path(directory)/"snapshot.db"
            provenance = []
            for original, target in ((source,dest),(wal,Path(str(dest)+"-wal"))):
                before = original.stat()
                digest = hashlib.sha256()
                read = 0
                with original.open("rb") as src, target.open("xb") as out:
                    while True:
                        ctx.checkpoint()
                        block = src.read(min(1024*1024, before.st_size-read))
                        if not block:
                            break
                        read += len(block)
                        digest.update(block)
                        out.write(block)
                after = original.stat()
                if read != before.st_size or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
                    raise ValueError("SQLite evidence changed while copying; provide an offline consistent snapshot")
                provenance.append({"source": str(original), "size": read, "sha256": digest.hexdigest()})
            conn = sqlite3.connect(dest.as_uri()+"?mode=ro", uri=True)
            try:
                conn.execute("BEGIN")
                conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
                artifact.metadata["sqlite_snapshot"] = {"wal_supplied": True, "wal_incorporated": "SQLite-valid committed frames only",
                                                        "sources": provenance, "originals_modified": False}
                yield conn, "copied SQLite+WAL snapshot; valid committed WAL frames included"
            finally:
                conn.close()
    finally:
        ctx.work_bytes -= total
