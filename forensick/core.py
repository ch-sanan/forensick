"""Bounded breadth-first artifact processing and provenance tracking."""
import hashlib
import mmap
import os
import shutil
import stat
import sys
import time
from collections import deque
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .models import Artifact, Finding
from .util import kind, safe_name, terminal


def is_link(path):
    if path.is_symlink():
        return True
    if hasattr(path, "is_junction"):
        return path.is_junction()
    return getattr(path.lstat(), "st_reparse_tag", None) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


MIB = 1024*1024
FREE_SPACE = 512*MIB        # Never fill the disk completely.
SECONDS_PER_MIB = {"quick": 0.5, "standard": 1, "deep": 2}


class BudgetExpired(Exception):
    pass


class Context:
    def __init__(self, config, output):
        self.config = config
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True, exist_ok=False)
        os.chmod(self.output, 0o700)
        (self.output / "artifacts").mkdir()
        # Windows Python 3.12 monotonic() can advance in 15.6 ms steps.
        self.started = time.perf_counter()
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.queue = deque()
        self.artifacts = []
        self.findings = []
        self.warnings = []
        self.finding_keys = set()
        self.seen = {}
        self.derived_keys = set()
        self.archive_done = set()
        self.decode_counts = {}
        self.crypto_cache = {}
        self.extracted_bytes = 0
        self.work_bytes = 0
        self.tool_runs = []
        self.status = "complete"
        self.input_paths = []
        self.last_progress = self.started

    @property
    def memory_limit(self):
        """Largest unpacked file that is held in memory."""
        return max(self.config.max_child_bytes, 64*MIB) if self.config.large_files else self.config.max_child_bytes

    @property
    def child_limit(self):
        """Largest unpacked file that may be written."""
        left = self.config.max_extracted_bytes-self.extracted_bytes-self.work_bytes
        return left if self.config.large_files else min(left, self.config.max_child_bytes)

    def scale_limits(self):
        """Large evidence needs more room than the defaults for small files."""
        if "extracted" in self.config.auto_limits:
            total = 0
            for a in self.artifacts:
                try:
                    total += Path(a.path).stat().st_size
                except OSError:
                    pass
            room = max(0, shutil.disk_usage(self.output).free-FREE_SPACE)//2
            self.config.max_extracted_bytes = min(max(2048*MIB, 20*total), 16384*MIB, max(room, 1))

    def progress(self, a, done):
        """One short line every few seconds while a large file is read, only in a terminal."""
        now = time.perf_counter()
        if now-self.last_progress >= 5 and sys.stderr is not None and sys.stderr.isatty():
            self.last_progress = now
            print(f"  {a.id}: {done//MIB} of {a.size//MIB} MiB searched, {now-self.started:.0f} s", file=sys.stderr, flush=True)

    def checkpoint(self):
        if time.perf_counter() - self.started >= self.config.budget:
            raise BudgetExpired("Scan time budget exhausted")

    def warn(self, message):
        message = message[:1024]
        if len(self.warnings) < 2000 and message not in self.warnings:
            self.warnings.append(message)

    def enqueue(self, path, label=None, parent=None, method="input", depth=0, metadata=None):
        if len(self.artifacts) >= self.config.max_files:
            self.warn("Artifact limit reached; additional files were skipped.")
            return None
        a = Artifact(f"A{len(self.artifacts)+1:05d}", str(Path(path).resolve()),
                     label or str(path), parent, method, depth, metadata=metadata or {})
        self.artifacts.append(a)
        self.queue.append(a)
        return a

    def derive(self, parent, data, name, method, metadata=None):
        self.checkpoint()
        if parent.depth >= self.config.max_depth:
            self.warn(f"{parent.id}: depth limit reached.")
            return None
        member = method in {"zip-extract", "tar-extract", "7z-extract", "rar-extract", "pdf-attachment", "sqlite-blob"}
        if not data and not member:
            return None
        if len(data) > self.memory_limit:
            self.warn(f"{parent.id}: derived artifact exceeds per-child limit ({method}).")
            return None
        if self.extracted_bytes + self.work_bytes + len(data) > self.config.max_extracted_bytes:
            self.warn("Total extracted-byte limit reached.")
            return None
        if len(self.artifacts) >= self.config.max_files:
            self.warn("Artifact limit reached; additional files were skipped.")
            return None
        digest = hashlib.sha256(data).hexdigest()
        key = (parent.id, digest)
        if not member and (key in self.derived_keys or (parent.hash_scope == "full" and digest == parent.sha256)):
            return None
        self.derived_keys.add(key)
        filename = f"A{len(self.artifacts)+1:05d}_{safe_name(name)}"
        path = self.output / "artifacts" / filename
        with path.open("xb") as f:
            f.write(data)
        self.extracted_bytes += len(data)
        return self.enqueue(path, name, parent.id, method, parent.depth+1, metadata)

    def derive_stream(self, parent, blocks, name, method, metadata=None, errors=(OSError,)):
        """Like derive(), for content of any size. blocks is an iterable of bytes, written as it arrives.

        Keeps what was readable before damage or a limit, and records the reason.
        """
        self.checkpoint()
        if parent.depth >= self.config.max_depth:
            self.warn(f"{parent.id}: depth limit reached.")
            return None
        if len(self.artifacts) >= self.config.max_files:
            self.warn("Artifact limit reached; additional files were skipped.")
            return None
        path = self.output / "artifacts" / f"A{len(self.artifacts)+1:05d}_{safe_name(name)}"
        digest, size, problem, limit, checked = hashlib.sha256(), 0, "", self.child_limit, 0
        kept = False
        try:
            with path.open("xb") as f:
                blocks = iter(blocks)
                while not problem:
                    self.checkpoint()
                    try:
                        block = next(blocks, None)
                    except errors as exc:
                        problem = f"damaged or unreadable after {size} bytes ({type(exc).__name__})"
                        break
                    if block is None:
                        break
                    if size+len(block) > limit:
                        block = block[:max(0, limit-size)]
                        problem = f"size limit reached, only the first {size+len(block)} bytes were saved"
                    if size >= checked:
                        checked = size+64*MIB
                        if shutil.disk_usage(self.output).free < FREE_SPACE:
                            problem = f"disk is almost full, only the first {size} bytes were saved"
                            break
                    f.write(block)
                    digest.update(block)
                    size += len(block)
            if problem:
                self.warn(f"{parent.id}: {terminal(name, 200)}: {problem}.")
            key = (parent.id, digest.hexdigest())
            if not size or key in self.derived_keys:
                return None
            self.derived_keys.add(key)
            self.extracted_bytes += size
            kept = True
        finally:
            if not kept:
                path.unlink(missing_ok=True)
        metadata = dict(metadata or {})
        if problem:
            metadata["integrity_problem"] = problem
        return self.enqueue(path, name, parent.id, method, parent.depth+1, metadata)

    def add(self, artifact, category, title, value, confidence="medium", method="content",
            offset=None, details=None):
        self.checkpoint()
        value = str(value)[:8192]
        key = (artifact.id, category, value, "raw-bytes" if method == "streamed-bytes" else method, offset)
        if key in self.finding_keys:
            return
        if len(self.findings) >= self.config.max_findings:
            # Thousands of addresses in a disk image must not push out the flag.
            self.warn("Finding limit reached. Later flags, keys and archive findings are still listed.")
            if category not in {"flag", "key", "archive", "anomaly"} or len(self.findings) >= 2*self.config.max_findings:
                return
        self.finding_keys.add(key)
        f = Finding(f"F{len(self.findings)+1:05d}", artifact.id, category, title, value,
                    confidence, method, offset, details or {})
        self.findings.append(f)
        focus = self.config.focus
        if not self.config.quiet and (not focus or category in focus) and (bool(focus) or category in {
                "flag", "credential", "key", "token", "archive", "anomaly", "hash", "clue", "next-step"}):
            if self.config.redact:
                print(f"[{f.id}] {category.upper():10} [REDACTED] | {artifact.id}", flush=True)
            else:
                print(f"[{f.id}] {category.upper():10} {terminal(value, 600)}", flush=True)
                print(f"         {artifact.id} | {terminal(artifact.label, 100)} | {terminal(method, 80)}", flush=True)

    def add_input(self, root):
        root = Path(root).absolute()
        if is_link(root):
            raise ValueError(f"Input symlinks are not followed: {root}")
        root = root.resolve()
        self.input_paths.append(str(root))
        if root.is_file():
            self.enqueue(root)
        elif root.is_dir():
            def onerror(exc):
                self.warn(f"Cannot enumerate input: {exc}")
            for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
                self.checkpoint()
                allowed = []
                for name in sorted(dirs):
                    child = Path(directory)/name
                    try:
                        if is_link(child):
                            self.warn(f"Skipped directory link: {child}")
                        elif child.resolve() != self.output:
                            allowed.append(name)
                    except (OSError, RuntimeError) as exc:
                        onerror(exc)
                dirs[:] = allowed
                for name in sorted(files):
                    self.checkpoint()
                    path = Path(directory)/name
                    try:
                        if is_link(path) or not stat.S_ISREG(path.stat().st_mode):
                            self.warn(f"Skipped symlink or special file: {path}")
                            continue
                        if not self.enqueue(path):
                            return
                    except (OSError, RuntimeError) as exc:
                        onerror(exc)
        else:
            raise ValueError(f"Input is not a regular file or directory: {root}")

    def process(self, artifact):
        from .analyzers import ANALYZERS
        from .external import run_selected
        self.checkpoint()
        path = Path(artifact.path)
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            artifact.status = "skipped"
            self.warn(f"{artifact.id}: symlink or special file skipped.")
            return
        artifact.size = path.stat().st_size
        artifact.metadata["filesystem_mtime_epoch"] = path.stat().st_mtime
        if "budget" in self.config.auto_limits:
            extra = max(0, artifact.size-16*MIB)/MIB*SECONDS_PER_MIB[self.config.mode]
            self.config.budget = min(self.config.budget+extra, max(self.config.budget, 4*3600))
        with path.open("rb") as f:
            data = f.read(self.config.max_file_bytes)
        self.checkpoint()
        artifact.inspected_bytes = len(data)
        artifact.sha256 = hashlib.sha256(data).hexdigest()
        artifact.hash_scope = "full" if len(data) == artifact.size else "inspected-prefix"
        artifact.kind = kind(data, path.name)
        artifact.metadata["buffered_bytes"] = len(data)
        if artifact.hash_scope != "full" and not self.config.prefix_only:
            from .streaming import scan_tail
            scan_tail(self, artifact, data)
            artifact.metadata["structural_scope"] = (f"Text, encodings, archives, embedded files and network packets: whole file. "
                                                     f"Other parsers: first {len(data)} bytes, or the file itself")
            if artifact.kind not in {"unknown", "text", "pcap", "pcapng", "zip", "gzip", "bzip2", "xz", "tar", "sqlite"}:
                self.warn(f"{artifact.id}: {artifact.kind} structure was checked in the first {len(data)} bytes. The whole file was searched for text, encodings and embedded files.")
        elif artifact.hash_scope != "full":
            self.warn(f"{artifact.id}: only first {len(data)} of {artifact.size} bytes inspected by built-ins; hash is prefix-only.")
        cache_key = (artifact.sha256, artifact.size, artifact.hash_scope)
        # A filename may be the only clue. Identical main databases may have different WALs.
        if "text" not in self.config.disable:
            from .analyzers.text import scan_text
            scan_text(self, artifact, Path(artifact.label).name.encode("utf-8", "replace") if not artifact.parent else artifact.label.encode("utf-8", "replace"), None, "artifact-name")
        reusable = artifact.hash_scope == "full" and artifact.kind != "sqlite"
        if reusable and cache_key in self.seen:
            artifact.duplicate_of = self.seen[cache_key]
            artifact.status = "duplicate"
            return
        artifact.status = "analyzing"
        whole = None
        if artifact.hash_scope == "full" and len(data) < artifact.size:
            try:
                with path.open("rb") as f:
                    whole = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            except (OSError, ValueError, OverflowError) as exc:
                self.warn(f"{artifact.id}: cannot map the whole file ({exc}). Archives and packets are checked in the first {len(data)} bytes.")
        try:
            self.inspect(ANALYZERS, artifact, data, whole)
        finally:
            if whole is not None:
                try:
                    whole.close()
                except BufferError:
                    pass    # An aborted parser still holds a view. It is released with that parser.
        if self.config.tools and not artifact.metadata.get("tool_output"):
            run_selected(self, artifact)
        if self.config.recover_deleted and artifact.parent is None:
            from .recovery import recover
            recover(self, artifact)
        if reusable:
            self.seen[cache_key] = artifact.id
        artifact.status = "analyzed" if artifact.hash_scope == "full" else "partial"

    def inspect(self, analyzers, artifact, buffered, whole):
        """Analyzers marked WHOLE_FILE read large files through a memory map instead of the buffered start."""
        for analyzer in analyzers:
            self.checkpoint()
            data = whole if whole is not None and getattr(analyzer, "WHOLE_FILE", False) else buffered
            if analyzer.NAME in self.config.disable:
                continue
            if artifact.hash_scope != "full" and self.config.prefix_only and analyzer.NAME in {"archives", "advanced-archives", "documents", "audio"}:
                continue
            if analyzer.supports(artifact, data):
                try:
                    analyzer.analyze(self, artifact, data)
                except BudgetExpired:
                    raise
                except Exception as exc:
                    self.warn(f"{artifact.id}/{analyzer.NAME}: {type(exc).__name__}: {str(exc)[:200]}")

    def run(self, paths):
        try:
            for path in paths:
                self.add_input(path)
            self.scale_limits()
            while self.queue:
                a = self.queue.popleft()
                try:
                    self.process(a)
                    self.checkpoint()
                except BudgetExpired:
                    a.status = "partial"
                    raise
                except (OSError, ValueError, OverflowError) as exc:
                    a.status = "error"
                    self.warn(f"{a.id}: {exc}")
        except BudgetExpired:
            self.status = "budget-exhausted"
            self.warn("Time budget exhausted; results are partial. Increase --budget to continue in a new case.")
        except KeyboardInterrupt:
            self.status = "interrupted"
            self.warn("Interrupted; partial results saved.")
        if self.warnings and self.status == "complete":
            self.status = "complete-with-warnings"
        return self.result()

    def result(self):
        from . import __version__
        config = asdict(self.config)
        config["password_supplied"] = config.pop("archive_password") is not None
        result = {"schema_version": 2, "forensick_version": __version__, "started_at": self.started_at,
                "elapsed_seconds": round(time.perf_counter()-self.started, 3), "status": self.status,
                "inputs": self.input_paths, "config": config, "warnings": self.warnings,
                "artifacts": [dict(asdict(a), case_relative_path=str(Path(a.path).relative_to(self.output)) if Path(a.path).is_relative_to(self.output) else None) for a in self.artifacts],
                "findings": [f.to_dict(self.config.redact) for f in self.findings],
                "tool_runs": self.tool_runs, "extracted_bytes": self.extracted_bytes,
                "notes": ["Flags are candidates, not platform-verified submissions.",
                          "Offsets are byte offsets within the identified artifact unless the method says otherwise.",
                          "Limits and parser failures are recorded; absence of a finding is not proof of absence."]}
        if self.config.redact:
            from .reports import redact_case
            redact_case(result)
        return result
