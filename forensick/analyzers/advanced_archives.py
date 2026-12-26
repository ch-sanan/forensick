"""7z and RAR extraction through bounded member streams; never trust member paths."""
import io
import threading
from ..util import safe_member
from ..core import BudgetExpired

NAME = "advanced-archives"


def supports(a, data):
    return a.kind in {"7z", "rar"}


def extract_7z(ctx, a, password):
    import py7zr
    from py7zr.io import Py7zIO, WriterFactory
    lock = threading.RLock()
    total = 0
    remaining = ctx.config.max_extracted_bytes-ctx.extracted_bytes

    class Sink(Py7zIO):
        def __init__(self):
            self.buffer = io.BytesIO()
        def write(self, data):
            nonlocal total
            with lock:
                ctx.checkpoint()
                if self.buffer.tell()+len(data) > ctx.config.max_child_bytes or total+len(data) > remaining:
                    raise ValueError("7z output byte limit exceeded")
                total += len(data)
                return self.buffer.write(data)
        def read(self, size=None):
            return self.buffer.read(-1 if size is None else size)
        def seek(self, offset, whence=0):
            return self.buffer.seek(offset, whence)
        def flush(self):
            pass
        def size(self):
            return self.buffer.getbuffer().nbytes

    class Factory(WriterFactory):
        def __init__(self, allowed):
            self.allowed = set(allowed)
            self.products = {}
        def create(self, filename):
            with lock:
                if filename not in self.allowed or len(self.products) >= ctx.config.max_files:
                    raise ValueError("Unexpected 7z member or member limit")
                product = Sink()
                self.products[filename] = product
                return product

    with py7zr.SevenZipFile(a.path, "r", password=password) as archive:
        allowed = []
        for i, entry in enumerate(archive.files):
            ctx.checkpoint()
            if i >= ctx.config.max_files:
                ctx.warn(f"{a.id}: 7z member limit reached.")
                break
            name = entry.filename
            if entry.is_directory:
                continue
            if not safe_member(name) or any(bool(getattr(entry, field, False)) for field in ("is_symlink", "is_junction", "is_socket")):
                ctx.warn(f"{a.id}: unsafe 7z member rejected: {name!r}")
                continue
            if entry.uncompressed > ctx.config.max_child_bytes:
                ctx.warn(f"{a.id}: 7z member exceeds child limit: {name!r}")
                continue
            allowed.append(name)
        factory = Factory(allowed)
        if allowed:
            archive.extract(targets=allowed, factory=factory)
        for name, sink in factory.products.items():
            ctx.derive(a, sink.buffer.getvalue(), name, "7z-extract", {"encrypted": archive.needs_password()})
        return archive.needs_password()


def extract_rar(ctx, a, password):
    import rarfile
    encrypted = False
    with rarfile.RarFile(a.path) as archive:
        if password is not None:
            archive.setpassword(password)
        encrypted = archive.needs_password()
        for i, member in enumerate(archive.infolist()):
            ctx.checkpoint()
            if i >= ctx.config.max_files:
                ctx.warn(f"{a.id}: RAR member limit reached.")
                break
            if member.isdir():
                continue
            if not safe_member(member.filename) or member.is_symlink() or getattr(member, "file_redir", None):
                ctx.warn(f"{a.id}: unsafe RAR member rejected: {member.filename!r}")
                continue
            if member.file_size > ctx.config.max_child_bytes or member.file_size > ctx.config.max_extracted_bytes-ctx.extracted_bytes:
                ctx.warn(f"{a.id}: RAR member exceeds byte limit: {member.filename!r}")
                continue
            key = (a.id, i)
            if key in ctx.archive_done:
                continue
            with archive.open(member, pwd=password) as stream:
                output = stream.read(ctx.config.max_child_bytes+1)
            if len(output) != member.file_size:
                raise ValueError("RAR member length/integrity mismatch")
            ctx.derive(a, output, member.filename, "rar-extract", {"encrypted": member.needs_password()})
            ctx.archive_done.add(key)
    return encrypted


def analyze(ctx, a, data):
    if a.depth >= ctx.config.max_depth:
        ctx.warn(f"{a.id}: archive depth limit reached.")
        return
    try:
        if a.kind == "7z":
            import py7zr
            extractor = extract_7z
        else:
            import rarfile
            extractor = extract_rar
    except ImportError:
        ctx.warn(f"{a.id}: {a.kind} support requires pip install '.[archives]'. Compressed RAR also needs an unrar/7z backend.")
        return
    try:
        extractor(ctx, a, ctx.config.archive_password)
    except BudgetExpired:
        raise
    except Exception as exc:
        ctx.warn(f"{a.id}: {a.kind} unavailable, locked or invalid ({type(exc).__name__}: {str(exc)[:160]})")
