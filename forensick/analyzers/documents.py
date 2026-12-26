import io
import json
import sqlite3
import time
from pathlib import Path

NAME = "documents"


def supports(a, data):
    return a.kind in {"pdf", "sqlite", "ole"}


def analyze(ctx, a, data):
    if a.kind == "ole":
        ctx.add(a, "next-step", "OLE document detected", "Use --tools olevba for static macro extraction.", "high", "ole-detection")
        return
    if a.kind == "pdf":
        if ctx.config.mode=="deep" and a.method != "signature-carve":
            interleaved_jpeg(ctx,a,data)
        try:
            from pypdf import PdfReader
        except ImportError:
            ctx.warn("pypdf not installed: PDF text/attachment extraction unavailable. Install .[documents] or use --tools pdftotext.")
            return
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            if not reader.decrypt(ctx.config.archive_password or ""):
                ctx.add(a, "archive", "Encrypted PDF", "Supply --password-file before scanning.", "high", "pdf-encryption")
                return
        if reader.metadata:
            ctx.derive(a, json.dumps(dict(reader.metadata), default=str).encode(), "pdf-metadata.json", "pdf-metadata")
        image_count = 0
        for i, page in enumerate(reader.pages):
            ctx.checkpoint()
            if i >= 100:
                ctx.warn(f"{a.id}: PDF page limit (100) reached.")
                break
            text = page.extract_text() or ""
            ctx.derive(a, text.encode(), f"pdf-page-{i+1}.txt", "pdf-text", {"page": i+1, "offset_units": "extracted UTF-8 bytes"})
            if ctx.config.mode=="deep" and image_count<16 and a.method!="signature-carve":
                # Avoid decoding oversized or malformed images during text extraction.
                try:
                    resources = page.get("/Resources",{})
                    if hasattr(resources,"get_object"):
                        resources = resources.get_object()
                    objs = resources.get("/XObject",{})
                    if hasattr(objs,"get_object"):
                        objs = objs.get_object()
                    for name,ref in objs.items():
                        if image_count>=16:
                            break
                        ctx.checkpoint()
                        obj = ref.get_object()
                        if obj.get("/Subtype") != "/Image":
                            continue
                        w,h = int(obj.get("/Width",0)),int(obj.get("/Height",0))
                        if not 0<w*h<=4_000_000:
                            ctx.warn(f"{a.id}: skipped oversized PDF image.")
                            continue
                        image_count += 1
                        img = page.images[name]
                        ctx.derive(a,img.data,img.name,"pdf-image",{"page":i+1,"object":str(name)})
                except (ImportError, KeyError, ValueError, OSError, TypeError, AttributeError) as exc:
                    ctx.warn(f"{a.id}: PDF image unavailable ({type(exc).__name__}).")
        for i, name in enumerate(reader.attachments):
            ctx.checkpoint()
            if i >= 100:
                ctx.warn(f"{a.id}: PDF attachment limit reached.")
                break
            for content in reader.attachments[name]:
                ctx.derive(a, content, name, "pdf-attachment")
        return
    from ..sqlite_snapshot import snapshot
    with snapshot(ctx, a) as (conn, snapshot_description):
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, ctx.config.max_child_bytes)
        conn.set_progress_handler(lambda: 1 if time.perf_counter()-ctx.started > ctx.config.budget else 0, 1000)
        tables = conn.execute("SELECT name FROM pragma_table_list WHERE schema='main' AND type='table' AND name NOT LIKE 'sqlite_%' LIMIT 101").fetchall()
        if len(tables) > 100:
            ctx.warn(f"{a.id}: SQLite table limit reached.")
            tables = tables[:100]
        for (name,) in tables:
            ctx.checkpoint()
            quoted = '"'+name.replace('"', '""')+'"'
            # Only real tables, never views or user-defined SQL/functions.
            rows = conn.execute(f"SELECT * FROM {quoted} LIMIT {ctx.config.max_sqlite_rows+1}")
            columns = [x[0] for x in rows.description]
            output = bytearray()
            for i, row in enumerate(rows):
                ctx.checkpoint()
                if i == ctx.config.max_sqlite_rows:
                    ctx.warn(f"{a.id}: SQLite table {name!r} limited to {ctx.config.max_sqlite_rows} rows.")
                    break
                mapped = {}
                for col, val in zip(columns, row):
                    if isinstance(val, bytes):
                        ctx.derive(a, val, f"{name}-{i}-{col}.bin", "sqlite-blob", {"table": name, "row_index": i, "column": col})
                        val = f"[BLOB: {len(val)} bytes]"
                    mapped[col] = val
                line = (json.dumps(mapped, default=str)+"\n").encode()
                if len(output)+len(line) > ctx.config.max_child_bytes:
                    ctx.warn(f"{a.id}: SQLite table output truncated at byte limit.")
                    break
                output.extend(line)
            ctx.derive(a, bytes(output), f"sqlite-{name}.jsonl", "sqlite-table", {"table": name, "snapshot": snapshot_description})


def interleaved_jpeg(ctx,a,data):
    """Test whether complete PDF segments interrupt an otherwise coherent JPEG."""
    if data.count(b"%PDF-")<2 or b"\xff\xd8\xff" not in data:
        return
    parts, removed, start = [], [], 0
    for _ in range(32):
        ctx.checkpoint()
        pos = data.find(b"%PDF-",start)
        if pos<0:
            break
        end = data.find(b"%%EOF",pos+5)
        if end<0:
            return
        end += 5
        if data[end:end+2]==b"\r\n":
            end+=2
        elif data[end:end+1] in (b"\n",b"\r"):
            end+=1
        parts.append(data[start:pos])
        removed.append((pos,end))
        start=end
    parts.append(data[start:])
    if sum(map(len,parts))>ctx.config.max_child_bytes:
        return
    raw=b"".join(parts)
    if raw.startswith(b"\xff\xd8\xff") and b"\xff\xd9" in raw:
        ctx.derive(a,raw,"interleaved.jpg","pdf-interleaved-jpeg",{"excluded_ranges":removed,"hypothesis":True})
