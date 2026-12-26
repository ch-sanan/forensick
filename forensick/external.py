"""Opt-in, shell-free local tool adapters. No dependency downloads or target connections."""
import importlib.util
import os
import re
import signal
import subprocess
import threading
import time
from pathlib import Path

TOOLS = {
    "exiftool": {"executables": ["exiftool"], "description": "Metadata for supported files"},
    "binwalk": {"executables": ["binwalk"], "description": "Embedded signature analysis (no automatic external extraction)"},
    "zsteg": {"executables": ["zsteg"], "description": "PNG/BMP steganography scan"},
    "tshark": {"executables": ["tshark"], "description": "PCAP/PCAPNG fields and bounded TCP follow"},
    "pdftotext": {"executables": ["pdftotext"], "description": "PDF text extraction"},
    "olevba": {"executables": ["olevba"], "description": "Static Office macro analysis"},
    "volatility-windows": {"executables": ["vol", "volatility3"], "description": "Offline Volatility 3 Windows info/processes/command lines"},
    "volatility-linux": {"executables": ["vol", "volatility3"], "description": "Offline Volatility 3 Linux processes/bash"},
    "mmls": {"executables": ["mmls"], "description": "Disk partition table"},
    "fls": {"executables": ["fls"], "description": "Recursive filesystem listing (supports --disk-offset sectors)"},
    "icat": {"executables": ["icat"], "description": "Deleted inode content recovery (used with --recover-deleted)"},
    "ffmpeg": {"executables": ["ffmpeg"], "description": "Local audio decoding: MP3/FLAC/OGG/M4A/AIFF and other supported media"},
}


def which(name):
    """Find a program in absolute PATH folders only.

    shutil.which() on Windows looks in the current directory first, so a program
    planted next to the evidence would run instead of the installed tool.
    """
    suffixes = [""]
    if os.name == "nt":
        suffixes = [x for x in os.environ.get("PATHEXT", "").split(os.pathsep) if x] or [".COM", ".EXE", ".BAT", ".CMD"]
    for folder in os.environ.get("PATH", os.defpath).split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):
            continue
        for suffix in suffixes:
            path = os.path.join(folder, name+suffix)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    return None


def harden_search():
    """Make Windows skip the current directory for programs started by bare name.

    This covers optional libraries (rarfile starts unrar) and .bat wrappers.
    """
    if os.name == "nt":
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"


def unsafe_for_batch(argv):
    """Batch files run through cmd.exe, which would execute parts of a crafted file name."""
    return argv[0].lower().endswith((".bat", ".cmd")) and any(re.search(r'[&|<>^%!"\r\n]', x) for x in argv[1:])


def executable(name):
    return next((path for path in map(which, TOOLS[name]["executables"]) if path), None)


def doctor():
    from .analyzers.vision import model_path
    return {"ocr_model_present": (model_path()/"eng.traineddata").is_file(), "tools": {name: {"available": bool(executable(name)), "path": executable(name), "description": spec["description"]}
                      for name, spec in TOOLS.items()},
            "python_extras": {name: importlib.util.find_spec(name) is not None for name in ("PIL", "zxingcpp", "tesserocr", "numpy", "matplotlib", "pypdf", "pyzipper", "py7zr", "rarfile", "jwt", "cryptography", "volatility3")}}


class UnsafeCommand(ValueError):
    pass


def stop_process(proc):
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        elif proc.poll() is None:
            proc.kill()
    except ProcessLookupError:
        pass
    proc.wait(timeout=5)


def bounded_command(argv, timeout, cap=4*1024*1024, cwd=None, binary=False, input_path=None):
    """Bound combined stdout/stderr in memory. Kill on timeout or output overflow."""
    if unsafe_for_batch(argv):
        raise UnsafeCommand("a path contains characters that a batch-file tool would run as commands")
    harden_search()
    source = open(input_path, "rb") if input_path else None
    try:
        proc = subprocess.Popen(argv, stdin=source if source else subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL if binary else subprocess.STDOUT, shell=False, cwd=cwd,
                                start_new_session=(os.name == "posix"))
    finally:
        if source:
            source.close()
    output = bytearray()
    overflow = threading.Event()

    def consume():
        try:
            while True:
                block = proc.stdout.read(65536)
                if not block:
                    break
                room = max(0, cap-len(output))
                output.extend(block[:room])
                if len(block) > room:
                    overflow.set()
                    break
        except (OSError, ValueError):
            pass

    thread = threading.Thread(target=consume, daemon=True)
    thread.start()
    start = time.perf_counter()
    status = "completed"
    try:
        while proc.poll() is None:
            if overflow.is_set():
                status = "output-limit"
                stop_process(proc)
                break
            if time.perf_counter()-start >= timeout:
                status = "timeout"
                stop_process(proc)
                break
            time.sleep(.02)
        thread.join(timeout=min(1, max(.01, timeout-(time.perf_counter()-start))))
        if thread.is_alive():
            status = "output-pipe-timeout"
            stop_process(proc)
            thread.join(timeout=1)
        if overflow.is_set():
            status = "output-limit"
        return {"argv": argv, "returncode": proc.returncode, "status": status,
                "elapsed_seconds": round(time.perf_counter()-start, 3), "output": bytes(output)}
    finally:
        stop_process(proc)
        proc.stdout.close()


def commands(name, exe, a, config):
    path = a.path
    if name == "exiftool":
        return [[exe, "-json", "-G", "-a", "-u", path]]
    if name == "binwalk" and a.kind not in {"text", "pcap", "pcapng"}:
        return [[exe, path]]
    if name == "zsteg" and a.kind in {"png", "bmp"}:
        return [[exe, "-a", path]]
    if name == "pdftotext" and a.kind == "pdf":
        return [[exe, "-layout", path, "-"]]
    if name == "olevba" and a.kind in {"ole", "zip"}:
        return [[exe, path]]
    if name == "tshark" and a.kind in {"pcap", "pcapng"}:
        base = [exe, "-n", "-r", path]
        fields = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
                  "dns.qry.name", "http.authorization", "ftp.request.command", "ftp.request.arg", "tcp.payload", "udp.payload"]
        cmd = base+["-T", "fields"]
        for field in fields:
            cmd += ["-e", field]
        return [cmd]+[base+["-q", "-z", f"follow,tcp,ascii,{i}"] for i in range(4 if config.mode == "deep" else 1)]
    if a.parent is None and name.startswith("volatility-"):
        plugins = ["windows.info", "windows.pslist", "windows.cmdline", "windows.netscan", "windows.filescan"] if name.endswith("windows") else ["linux.pslist", "linux.bash", "linux.sockstat"]
        symbols = ["-s", ";".join(config.symbol_dirs)] if config.symbol_dirs else []
        return [[exe, "--offline"]+symbols+["-f", path, plugin] for plugin in plugins]
    if a.parent is None and name == "mmls":
        return [[exe, path]]
    if a.parent is None and name == "fls":
        return [[exe, "-r", "-p", "-o", str(getattr(config, "disk_offset", 0)), path]]
    return []


def run_selected(ctx, a):
    for name in ctx.config.tools:
        ctx.checkpoint()
        exe = executable(name)
        if not exe:
            ctx.warn(f"Optional tool {name!r} missing; run forensick doctor.")
            continue
        for argv in commands(name, exe, a, ctx.config):
            ctx.checkpoint()
            remaining = ctx.config.budget-(time.perf_counter()-ctx.started)
            try:
                result = bounded_command(argv, min(ctx.config.tool_timeout, remaining), cwd=ctx.output)
            except UnsafeCommand as exc:
                ctx.warn(f"{a.id}/{name}: skipped, {exc}. Rename a copy of the file or folder and scan again.")
                break
            payload = result.pop("output")
            result.update({"artifact": a.id, "tool": name})
            ctx.tool_runs.append(result)
            if result["status"] != "completed" or result["returncode"] != 0:
                ctx.warn(f"{a.id}/{name}: {result['status']}, exit {result['returncode']}; inspect retained tool output.")
            ctx.derive(a, payload, f"{name}-{len(ctx.tool_runs)}.txt", f"external/{name}",
                       {"tool_output": True, "argv": argv, "note": "Offsets refer to analyzer output, not original evidence."})
