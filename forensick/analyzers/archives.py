import bz2
import gzip
import io
import lzma
import stat
import tarfile
import zipfile
import zlib
from pathlib import Path

from ..util import safe_member
from . import carving

NAME = "archives"
WHOLE_FILE = True
MAX_CARVES = 16             # Per type. Large files are allowed more, see carve_limit().
DAMAGE = (*carving.ERRORS, zipfile.BadZipFile, RuntimeError)


def supports(a, data):
    return not a.metadata.get("tool_output") and (len(data) == a.size or a.kind == "zip")


def open_zip(source):
    archive = zipfile.ZipFile(source)
    if any(info.compress_type == 99 for info in archive.infolist()):
        archive.close()
        try:
            import pyzipper
        except ImportError as exc:
            raise ValueError("AES ZIP requires the archives extra: pip install '.[archives]'") from exc
        if hasattr(source, "seek"):
            source.seek(0)
        archive = pyzipper.AESZipFile(source)
    return archive


def unsafe_name(ctx, a, name, kind):
    """The content is still analyzed: derive() stores it under a generated name inside the case."""
    ctx.warn(f"{a.id}: unsafe {kind} member name {name!r}. Content was saved under a generated name.")
    ctx.add(a, "anomaly", "Unsafe archive member name", name, "high", kind.lower()+"-directory")


def extract_zip(ctx, a, data):
    """Extract listed members. Returns the byte ranges that the directory accounts for."""
    known = []
    with open_zip(a.path) as z:
        if z.comment:
            ctx.derive(a, z.comment, "zip-comment.txt", "zip-comment")
        for index, member in enumerate(z.infolist()):
            ctx.checkpoint()
            known.append((member.header_offset, carving.header_end(data, member.header_offset)+member.compress_size))
            if index >= ctx.config.max_files:
                ctx.warn(f"{a.id}: ZIP member limit reached.")
                known.append((member.header_offset, a.size))
                break
            if member.is_dir():
                if not member.file_size:
                    continue
                ctx.add(a,"anomaly","ZIP directory contains a data stream",member.filename,"high",
                        "zip-directory-data",details={"index":index,"size":member.file_size})
            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                ctx.warn(f"{a.id}: unsafe ZIP member rejected (symbolic link): {member.filename!r}")
                continue
            if member.file_size > ctx.child_limit:
                ctx.warn(f"{a.id}: ZIP member size limit: {member.filename!r}")
                continue
            # Empty disk images shrink more than 250 times too, so with large files only the total limit applies.
            if not ctx.config.large_files and member.file_size > 1024*1024 and member.file_size / max(member.compress_size, 1) > 250:
                ctx.warn(f"{a.id}: ZIP expansion ratio >250 rejected: {member.filename!r}")
                continue
            encrypted = bool(member.flag_bits & 1)
            password = ctx.config.archive_password if encrypted else None
            metadata = {"member_index": index, "zip_time_local_unspecified_zone": list(member.date_time),
                        "encrypted": encrypted, "directory_entry": member.is_dir()}
            try:
                if encrypted and not password:
                    raise RuntimeError("Missing password")
                with z.open(member, pwd=password.encode() if password else None) as stream:
                    if member.file_size > ctx.config.max_child_bytes:
                        if not safe_member(member.filename):
                            unsafe_name(ctx, a, member.filename, "ZIP")
                        ctx.derive_stream(a, iter(lambda: stream.read(1 << 20), b""), member.filename, "zip-extract", metadata, DAMAGE)
                        continue
                    unpacked = stream.read(ctx.config.max_child_bytes+1)
                if len(unpacked) != member.file_size:
                    raise ValueError("Unexpected member length")
            except NotImplementedError as exc:
                ctx.warn(f"{a.id}: unsupported ZIP compression or encryption ({exc}).")
                continue
            except (RuntimeError, zipfile.BadZipFile, zlib.error, ValueError, EOFError, OSError) as exc:
                # A set encryption bit proves nothing. The checksum of the plain data does.
                plain = carving.zip_member(data, member.header_offset, ctx.memory_limit, member) if encrypted else None
                if plain and plain.verified and member.file_size:
                    ctx.add(a, "anomaly", "ZIP member is marked encrypted but is not", member.filename, "high", "zip-directory")
                    unpacked = plain.data
                    metadata["false_encryption_flag"] = True
                else:
                    if encrypted:
                        ctx.add(a, "archive", "Encrypted ZIP member remains locked or unreadable", member.filename, "high", "zip-directory",
                                details={"next_step": "Check the supplied password and archive integrity."})
                    ctx.warn(f"{a.id}: unable to read ZIP member {member.filename!r} ({type(exc).__name__}).")
                    continue
            if not safe_member(member.filename):
                unsafe_name(ctx, a, member.filename, "ZIP")
            ctx.derive(a, unpacked, member.filename, "zip-extract", metadata)
    return known


def unlisted_members(ctx, a, data, known):
    """Read members that no directory mentions: joined, truncated or edited archives."""
    known = sorted(known)
    pos, index, count, unreadable = data.find(carving.LOCAL), 0, 0, 0
    while pos != -1:
        ctx.checkpoint()
        while index < len(known) and known[index][1] <= pos:
            index += 1
        if index < len(known) and known[index][0] <= pos:
            pos = data.find(carving.LOCAL, known[index][1])
            continue
        if count >= ctx.config.max_files:
            ctx.warn(f"{a.id}: unlisted ZIP member limit reached.")
            break
        member = carving.zip_member(data, pos, ctx.memory_limit)
        if member is None or (member.encrypted and not member.verified):
            unreadable += 1
            pos = data.find(carving.LOCAL, pos+4)
            continue
        count += 1
        if not safe_member(member.name):
            unsafe_name(ctx, a, member.name, "ZIP")
        ctx.derive(a, member.data, member.name, "zip-unlisted-member",
                   {"source_offset": pos, "crc_verified": member.verified, "false_encryption_flag": member.encrypted,
                    "note": "Read from its local header. The archive directory does not list this member."})
        pos = data.find(carving.LOCAL, max(member.end, pos+4))
    if count:
        ctx.add(a, "anomaly", "ZIP members missing from the directory", f"{count} read from local headers", "high", "zip-local-headers")
    if unreadable:
        ctx.warn(f"{a.id}: {unreadable} unlisted ZIP member header(s) could not be read.")


def analyze(ctx, a, data):
    if a.depth >= ctx.config.max_depth:
        if a.kind in {"zip", "gzip", "bzip2", "xz", "tar"}:
            ctx.warn(f"{a.id}: archive depth limit reached.")
        return
    known, is_zip = [], zipfile.is_zipfile(a.path)
    if is_zip:
        ctx.add(a, "archive", "ZIP container found", "ZIP directory validated", "high", "zip-directory")
        try:
            known = extract_zip(ctx, a, data)
        except (zipfile.BadZipFile, NotImplementedError) as exc:
            ctx.warn(f"{a.id}: ZIP directory is damaged ({exc}).")
    elif a.kind == "zip":
        ctx.warn(f"{a.id}: ZIP signature found but no readable central directory.")
    if a.kind == "zip":
        unlisted_members(ctx, a, data, known)
        return
    if len(data) != a.size:
        return
    if a.kind in carving.STREAMS:
        decompress(ctx, a, data)
        return
    if a.kind == "tar":
        extract_tar(ctx, a, data)
        return
    if a.method == "signature-carve":
        return
    # Members of an extracted ZIP are analyzed one by one, so carve only what lies before it.
    first = min((start for start, _ in known), default=len(data)) if known else len(data)
    carve(ctx, a, data, min(first, len(data)))


def decompress(ctx, a, data):
    limit = ctx.config.max_child_bytes
    result = carving.expand(data, a.kind, limit, tick=ctx.checkpoint)
    if len(result.data) > limit and ctx.config.large_files:
        del result
        state = carving.Stream(b"", 0, "")
        child = ctx.derive_stream(a, carving.pieces(data, a.kind, state, tick=ctx.checkpoint), "decompressed.bin", a.kind+"-decompress")
        if state.problem:
            ctx.warn(f"{a.id}: {a.kind} {state.problem}. Integrity unverified.")
            if child:
                child.metadata.setdefault("integrity_problem", state.problem)
        elif child and "integrity_problem" not in child.metadata:
            trailing_data(ctx, a, data, state.end)
        return
    if len(result.data) > limit and ctx.config.mode == "deep":
        opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[a.kind]
        source = io.BytesIO(data)
        with (opener(fileobj=source, mode="rb") if a.kind == "gzip" else opener(source, mode="rb")) as stream:
            scan_overflow(ctx, a, stream, result.data)
        return
    if result.problem and len(result.data) <= limit:
        ctx.warn(f"{a.id}: {a.kind} {result.problem}. Integrity unverified.")
    ctx.derive(a, result.data, "decompressed.bin", a.kind+"-decompress",
               {"integrity_problem": result.problem} if result.problem else None)
    if not result.problem:
        trailing_data(ctx, a, data, result.end)


def trailing_data(ctx, a, data, end):
    if any(block.strip(b"\0") for block in carving.slices(data, end, len(data))):
        ctx.add(a, "anomaly", f"Data after {a.kind} stream", f"{len(data)-end} bytes", "high", a.kind+"-trailer", end)
        save(ctx, a, data, end, len(data), "after-stream.bin", a.kind+"-trailing-data", {"source_offset": end})


def save(ctx, a, data, start, end, name, method, metadata):
    if end-start > ctx.config.max_child_bytes and ctx.config.large_files:
        return ctx.derive_stream(a, carving.slices(data, start, end), name, method, metadata)
    return ctx.derive(a, data[start:end], name, method, metadata)


def extract_tar(ctx, a, data):
    with tarfile.open(a.path, mode="r:") as archive:
        for i, member in enumerate(archive):
            ctx.checkpoint()
            if i >= ctx.config.max_files:
                ctx.warn(f"{a.id}: TAR member limit reached.")
                break
            if not member.isfile():
                if not member.isdir():
                    ctx.warn(f"{a.id}: unsafe/nonregular TAR member rejected: {member.name!r}")
                continue
            if member.size > ctx.child_limit:
                ctx.warn(f"{a.id}: TAR member size limit: {member.name!r}")
                continue
            if not safe_member(member.name):
                unsafe_name(ctx, a, member.name, "TAR")
            with archive.extractfile(member) as f:
                if member.size > ctx.config.max_child_bytes:
                    ctx.derive_stream(a, iter(lambda: f.read(1 << 20), b""), member.name, "tar-extract",
                                      {"mtime_epoch": member.mtime}, (*DAMAGE, tarfile.TarError))
                    continue
                unpacked = f.read(ctx.config.max_child_bytes+1)
            ctx.derive(a, unpacked, member.name, "tar-extract", {"mtime_epoch": member.mtime})


def carve_limit(size):
    return min(1500, MAX_CARVES+size//(1024*1024))


def carve(ctx, a, data, stop):
    """Extract files embedded before stop. Each type has its own allowance, so one cannot use up the rest."""
    allowed = carve_limit(stop)
    signatures = [(carving.LOCAL, "zip"), (b"\x1f\x8b\x08", "gz"),
                  (b"%PDF-", "pdf"), (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg")]
    limit = ctx.config.max_child_bytes
    for signature, ext in signatures:
        count, pos = 0, data.find(signature, 1, stop)
        while pos != -1:
            ctx.checkpoint()
            if not plausible(data, pos, ext):
                pos = data.find(signature, pos+3, stop)
                continue
            if count >= allowed:
                ctx.warn(f"{a.id}: more than {allowed} embedded {ext} signatures. Those from byte {pos} on were not extracted.")
                break
            end = boundary(ctx, data, pos, ext, ctx.child_limit)
            if end == pos:
                pos = data.find(signature, pos+3, stop)     # Three bytes that occurred by chance
                continue
            count += 1
            ctx.add(a, "clue", "Embedded signature candidate", f"{ext} at byte {pos}", "medium", "signature-carve", pos)
            known_end = end is not None and end <= stop and end-pos <= ctx.child_limit
            if not known_end:
                end = min(pos+limit, stop)
                if end < stop:
                    ctx.warn(f"{a.id}: end of embedded {ext} at {pos} unknown or beyond the per-child limit. Saved the first {limit} bytes.")
            if not known_end:
                # Damaged or accidental signatures must not use up the budget of real files.
                ctx.unverified_carves = getattr(ctx, "unverified_carves", 0)+end-pos
                if ctx.unverified_carves > min(128*1024*1024, ctx.config.max_extracted_bytes//4):
                    ctx.warn(f"{a.id}: embedded {ext} at {pos} was not saved. Carves without a known end reached their share of --max-extracted-mb.")
                    pos = data.find(signature, pos+len(signature), stop)
                    continue
            save(ctx, a, data, pos, end, f"carved-{pos}.{ext}", "signature-carve",
                 {"source_offset": pos, "end": end if known_end else "EOF or size limit; boundary unverified"})
            # A carved ZIP reads all of its own members, listed or not.
            pos = data.find(signature, max(end, pos+len(signature)) if known_end or ext == "zip" else pos+len(signature), stop)


def plausible(data, pos, ext):
    if ext == "gz":
        return pos+10 <= len(data) and not data[pos+3] & 0xe0
    if ext == "jpg":
        return pos+4 <= len(data) and data[pos+3] in (0xdb,0xc0,0xc2,0xc4,0xfe,*range(0xe0,0xf0))
    return True


def boundary(ctx, data, pos, ext, limit):
    if ext == "gz":
        # Three signature bytes often occur by chance. Skip those that hold no data at all.
        state, size = carving.Stream(b"", pos, ""), 0
        for block in carving.pieces(data, "gzip", state, pos, ctx.checkpoint):
            size += len(block)
            if size > limit:
                return None
        if state.problem:
            return None if size >= 16 else pos
        return state.end
    return {"zip": carving.zip_end, "png": carving.png_end, "jpg": carving.jpeg_end, "pdf": carving.pdf_end}[ext](data, pos)


def scan_overflow(ctx,a,stream,initial):
    """Search bounded decompressed chunks without writing a large disk image."""
    from .text import matches
    limit = ctx.config.max_extracted_bytes - getattr(ctx,"stream_work",0)
    consumed = 0
    overlap = b""
    seen = set()
    complete = False
    try:
        stream.seek(len(initial))
    except carving.ERRORS:
        pass    # The next read reports the damage, after the readable part was searched.
    while consumed < limit:
        ctx.checkpoint()
        n = min(1024*1024,limit-consumed)
        try:
            chunk = initial[consumed:consumed+n] if consumed < len(initial) else stream.read(n)
        except carving.ERRORS as exc:
            ctx.warn(f"{a.id}: decompression stopped after {consumed} bytes ({type(exc).__name__}).")
            break
        if not chunk:
            complete = True
            break
        window = overlap + chunk
        base = consumed-len(overlap)
        consumed += len(chunk)
        ctx.stream_work = getattr(ctx,"stream_work",0) + len(chunk)
        for match,value in matches(ctx,window):
            if value in seen:
                continue
            seen.add(value)
            pos = base+match.start()
            ctx.derive(a,match.group(),f"stream-hit-{pos}.txt",a.kind+"-stream-hit",
                       {"decompressed_offset":pos,"integrity_checked":False})
            if len(seen)>=64:
                ctx.warn(f"{a.id}: decompression candidate limit reached.")
                break
        if len(seen)>=64:
            break
        overlap = window[-1024:]
    a.metadata["decompression_scan"] = {"inspected":consumed,"reached_eof":complete}
    ctx.warn(f"{a.id}: decompressed data exceeds per-child limit. Searched {consumed} bytes for flags only. "
             + ("Reached end of stream." if complete else "Partial coverage, integrity unverified."))
