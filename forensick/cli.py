import argparse
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import __version__
from .models import Config
from .util import terminal


def positive(value):
    number = float(value)
    if not 0 < number < float("inf"):
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return number


def positive_int(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def build_parser():
    parser = argparse.ArgumentParser(prog="forensick", description="forensick — offline CTF forensics and DFIR evidence workbench",
                                     epilog="Try: forensick challenge.zip --deep --flags-only    |    forensick gui")
    parser.add_argument("--version", action="version", version=f"forensick {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Analyze local files/directories and save an evidence case")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("-o", "--output", type=Path, help="New case directory (must not already exist)")
    modes = scan.add_mutually_exclusive_group()
    modes.add_argument("--quick", action="store_true", help="Skip signal and pixel analysis, 30-second budget, more for large files")
    modes.add_argument("--deep", action="store_true", help="Add extra decoders and pixel/PCM bitplane checks; 300-second budget, more for large files")
    scan.add_argument("--budget", type=positive, help="Fixed scan budget in seconds. By default it grows with large files; native parser calls can overrun")
    scan.add_argument("--flag-prefix", action="append", default=[], help="Exact prefix before {, e.g. VANGUARD; repeatable")
    scan.add_argument("--password-file", type=Path, help="One known password for local archive/PDF opening")
    scan.add_argument("--flags-only", action="store_true", help="Show a compact summary of unique flag candidates after scanning")
    scan.add_argument("--prefix-only", action="store_true", help="Opt out of whole-file streamed hash/text scanning")
    scan.add_argument("--profile", choices=["auto","memory-windows","memory-linux","disk"], default="auto")
    scan.add_argument("--symbols", action="append", default=[], help="Local Volatility symbol directory; repeatable")
    scan.add_argument("--recover-deleted", action="store_true", help="Native FAT recovery, Sleuth Kit fallback for other filesystems")
    scan.add_argument("--max-recover", type=positive_int, default=100)
    scan.add_argument("--audio-seconds", type=positive, default=120)
    scan.add_argument("--max-sqlite-rows", type=positive_int, default=10000)
    from .crypto import JWT_ALGORITHMS
    scan.add_argument("--jwt-key-file", type=Path)
    scan.add_argument("--jwt-algorithm", choices=JWT_ALGORITHMS)
    scan.add_argument("--jwt-check-claims", action="store_true")
    scan.add_argument("--jwt-audience")
    scan.add_argument("--jwt-issuer")
    scan.add_argument("--key-password-file", type=Path, help="Single password for encrypted PEM/OpenSSH key validation")
    scan.add_argument("--tools", default="", help="Comma-separated opt-in tool adapters; see doctor")
    scan.add_argument("--tool-timeout", type=positive, default=20, help="Hard timeout per external command (seconds)")
    scan.add_argument("--max-file-mb", type=positive, default=64, help="Part of each file held in memory, MiB. Larger files are read from disk unless --prefix-only")
    scan.add_argument("--max-child-mb", type=positive, help="Hard limit for one unpacked file, MiB. By default only --max-extracted-mb applies")
    scan.add_argument("--max-extracted-mb", type=positive, help="Everything unpacked together, MiB. Default: 2048 or 20 times the input, at most half of the free disk")
    scan.add_argument("--max-files", type=positive_int, default=5000)
    scan.add_argument("--max-depth", type=positive_int, default=5)
    scan.add_argument("--max-findings", type=positive_int, default=10000)
    scan.add_argument("--max-decodes", type=positive_int, default=300)
    scan.add_argument("--disk-offset", type=int, default=0, help="Partition start sector for fls (default 0)")
    scan.add_argument("--disable", default="", help="Comma-separated built-in analyzer names")
    scan.add_argument("--focus", default="", help="Console filter only: flags,credentials,keys,tokens,hashes,iocs")
    scan.add_argument("--redact", action="store_true", help="Hide evidence text, labels and paths in reports and live findings. Extracted files remain raw")
    scan.add_argument("--quiet", action="store_true", help="Suppress live findings")
    doc = sub.add_parser("doctor", help="Check optional tools and Python extras; installs nothing")
    doc.add_argument("--json", action="store_true")
    sub.add_parser("plugins", help="List built-in analyzers and external adapters")
    flags = sub.add_parser("flags", help="List distinct flag candidates from an existing case")
    flags.add_argument("case", type=Path, help="Case directory or report.json")
    flags.add_argument("--json", action="store_true", help="Include every evidence reference")
    sub.add_parser("gui", help="Open the local desktop scanner (requires Tk)")
    exp = sub.add_parser("explain", help="Show the evidence chain for a finding/artifact")
    exp.add_argument("identifier")
    exp.add_argument("--case", required=True, type=Path)
    report = sub.add_parser("report", help="Export an existing case")
    report.add_argument("--case", required=True, type=Path)
    report.add_argument("--format", choices=["html", "json", "csv"], default="html")
    report.add_argument("-o", "--output", type=Path, required=True)
    decode = sub.add_parser("decode", help="Analyze an encoded string as a new case")
    decode.add_argument("text")
    decode.add_argument("-o", "--output", type=Path)
    decode.add_argument("--deep", action="store_true")
    decode.add_argument("--flag-prefix", action="append", default=[])
    hi = sub.add_parser("hashinfo", help="Identify structured formats or show ambiguous raw-digest candidates")
    hi.add_argument("digest")
    jv = sub.add_parser("jwtverify", help="Verify a JWT with a supplied key and explicitly selected algorithm")
    jv.add_argument("--token-file", type=Path, required=True)
    jv.add_argument("--key-file", type=Path, required=True)
    jv.add_argument("--algorithm", choices=JWT_ALGORITHMS, required=True)
    jv.add_argument("--check-claims", action="store_true")
    jv.add_argument("--audience")
    jv.add_argument("--issuer")
    kc = sub.add_parser("keycheck", help="Parse and validate PEM/OpenSSH private/public keys locally")
    kc.add_argument("path", type=Path)
    kc.add_argument("--password-file", type=Path)
    return parser


def new_output(path):
    return path or Path("forensick-case-"+datetime.now().strftime("%Y%m%d-%H%M%S-%f"))


def show_flags(result, as_json=False):
    from .reports import flag_index
    entries = flag_index(result)
    if as_json:
        print(json.dumps(entries, indent=2))
    elif result.get("config", {}).get("redact"):
        print("Redacted case. Candidate values are hidden.")
    elif not entries:
        print("No flag candidates recorded. Check coverage warnings and the evidence inventory.")
    else:
        for entry in entries:
            first = entry["references"][0]
            offset = first["offset"]
            where = first["artifact"] + (f" +{offset}" if offset is not None else "")
            print(f'{first["id"]}  {where}  {entry["confidence"]}  {terminal(entry["value"], 600)}')


def run_scan(args, inline=None):
    from .core import Context, is_link
    from .analyzers import ANALYZERS
    from .external import TOOLS
    from .reports import save
    tools = list(dict.fromkeys(x.strip() for x in args.tools.split(",") if x.strip()))
    if args.profile.startswith("memory-"):
        tools.append("volatility-"+args.profile.split("-",1)[1])
    elif args.profile == "disk":
        tools.append("mmls")
        args.recover_deleted = True
    tools = list(dict.fromkeys(tools))
    disabled = [x.strip() for x in args.disable.split(",") if x.strip()]
    unknown = set(tools)-TOOLS.keys()
    if unknown:
        raise ValueError("Unknown tool adapter(s): "+", ".join(sorted(unknown)))
    if set(disabled)-{a.NAME for a in ANALYZERS}:
        raise ValueError("Unknown analyzer in --disable; see plugins")
    if args.prefix_only and (tools or args.recover_deleted):
        raise ValueError("--prefix-only cannot be combined with full-file tools or disk recovery")
    if max(args.max_file_mb, args.max_child_mb or 0, args.max_extracted_mb or 0) > 2**30 or args.audio_seconds > 10**8 or args.disk_offset > 2**53-1:
        raise ValueError("Requested size, offset or audio duration is out of range")
    if args.disk_offset < 0:
        raise ValueError("--disk-offset must be nonnegative")
    if bool(args.jwt_key_file) != bool(args.jwt_algorithm):
        raise ValueError("Supply both --jwt-key-file and --jwt-algorithm")
    for path in [args.jwt_key_file,args.key_password_file]:
        if path and not path.is_file():
            raise ValueError(f"Key/password file does not exist: {path}")
    for directory in args.symbols:
        if not Path(directory).is_dir():
            raise ValueError(f"Symbol directory does not exist: {directory}")
    if len(args.flag_prefix) > 64:
        raise ValueError("Supply at most 64 prefixes")
    if any(not p or len(p) > 64 or "{" in p or "}" in p for p in args.flag_prefix):
        raise ValueError("Flag prefixes must be 1–64 characters and exclude braces")
    for path in ([] if inline is not None else args.paths):
        if not path.exists() or is_link(path) or not (path.is_file() or path.is_dir()):
            raise ValueError(f"Input must be an existing regular file/directory, not a symlink: {path}")
    password = None
    if args.password_file:
        from .crypto import read_small
        password = read_small(args.password_file, 1026).decode("utf-8-sig").removesuffix("\n").removesuffix("\r")
        if not password or "\n" in password or "\r" in password or len(password.encode()) > 1024:
            raise ValueError("Supply a single known password (up to 1024 UTF-8 bytes)")
    aliases = {"flags": "flag", "credentials": "credential", "keys": "key", "tokens": "token", "hashes": "hash", "iocs": "ioc"}
    focus = [aliases.get(x.strip(), x.strip()) for x in args.focus.split(",") if x.strip()]
    if set(focus)-{"flag", "credential", "key", "token", "hash", "ioc", "archive", "anomaly", "clue", "metadata", "next-step"}:
        raise ValueError("Unknown --focus category")
    mode = "deep" if args.deep else "quick" if args.quick else "standard"
    config = Config(mode=mode, budget=args.budget or {"quick": 30, "standard": 120, "deep": 300}[mode],
                    max_depth=args.max_depth, max_files=args.max_files,
                    max_file_bytes=max(1, int(args.max_file_mb*1024**2)), max_child_bytes=max(1, int((args.max_child_mb or 16)*1024**2)),
                    max_extracted_bytes=max(1, int((args.max_extracted_mb or 2048)*1024**2)), large_files=args.max_child_mb is None,
                    auto_limits=[name for name, given in (("budget", args.budget), ("extracted", args.max_extracted_mb)) if given is None], max_findings=args.max_findings,
                    max_decode_candidates=args.max_decodes, flag_prefixes=args.flag_prefix, archive_password=password,
                    tools=tools, tool_timeout=args.tool_timeout, focus=focus, redact=args.redact, quiet=args.quiet or args.flags_only,
                    disable=disabled, disk_offset=args.disk_offset, prefix_only=args.prefix_only,
                    jwt_key_file=str(args.jwt_key_file.resolve()) if args.jwt_key_file else None,
                    jwt_algorithm=args.jwt_algorithm, jwt_check_claims=args.jwt_check_claims,
                    jwt_audience=args.jwt_audience, jwt_issuer=args.jwt_issuer,
                    key_password_file=str(args.key_password_file.resolve()) if args.key_password_file else None,
                    audio_seconds=args.audio_seconds, recover_deleted=args.recover_deleted, max_recover=args.max_recover,
                    symbol_dirs=[str(Path(p).resolve()) for p in args.symbols], max_sqlite_rows=args.max_sqlite_rows)
    ctx = Context(config, new_output(args.output))
    if inline is not None:
        source = ctx.output / "input.txt"
        source.write_bytes(inline.encode("utf-8"))
        args.paths = [source]
    print(f"forensick {__version__} | {mode} | {config.budget:g}s budget{' (more for large files)' if args.budget is None else ''}", flush=True)
    result = ctx.run(args.paths)
    save(result, ctx.output)
    counts = Counter(f["category"] for f in result["findings"])
    print(f"\n{result['status']} | {len(result['artifacts'])} artifacts | {counts['flag']} flag hits | {counts['credential']} credential findings | {result['elapsed_seconds']}s")
    if args.flags_only and not args.quiet:
        show_flags(result)
    for warning in result["warnings"][:12]:
        print("WARNING: "+terminal(warning, 250), file=sys.stderr)
    if len(result["warnings"]) > 12:
        print(f"Additional warnings in report: {len(result['warnings'])-12}", file=sys.stderr)
    if config.redact:
        print("Redacted reports saved. Keep the raw evidence and extracted files private.")
    else:
        print("Report: " + terminal(ctx.output / "report.html", 2048))
        print("JSON:   " + terminal(ctx.output / "report.json", 2048))
    return 2 if result["status"] in {"budget-exhausted", "interrupted"} else 0


def main(argv=None):
    from .external import harden_search
    harden_search()
    parser = build_parser()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    argv = list(sys.argv[1:] if argv is None else argv)
    commands = {"scan", "flags", "gui", "report", "doctor", "plugins", "explain", "decode", "hashinfo", "keycheck", "jwtverify"}
    if not argv:
        parser.print_help()
        return 0
    if argv[0] not in commands and not argv[0].startswith("-"):
        argv.insert(0, "scan")
    args = parser.parse_args(argv)
    try:
        if args.command == "gui":
            from .desktop import launch
            return launch()
        if args.command == "flags":
            from .reports import load_case
            show_flags(load_case(args.case), args.json)
            return 0
        if args.command == "scan":
            return run_scan(args)
        if args.command in {"doctor", "plugins"}:
            from .external import doctor
            state = doctor()
            if getattr(args, "json", False):
                print(json.dumps(state, indent=2))
                return 0
            print("forensick core: Python standard library (no mandatory packages)")
            if args.command == "plugins":
                from .analyzers import ANALYZERS
                print("Built-ins: "+", ".join(x.NAME for x in ANALYZERS))
            for name, info in state["tools"].items():
                print(f"{'OK' if info['available'] else 'OPTIONAL':8} {name:22} {info['description']}")
            print(f"{'OK' if state['ocr_model_present'] else 'OPTIONAL':8} English OCR model")
            for name, installed in state["python_extras"].items():
                print(f"{'OK' if installed else 'OPTIONAL':8} Python {name}")
            return 0
        if args.command == "explain":
            from .reports import load_case, explain
            print(json.dumps(explain(load_case(args.case), args.identifier), indent=2, ensure_ascii=True))
            return 0
        if args.command == "report":
            from .reports import load_case, html_report, write_csv
            result = load_case(args.case)
            if args.output.exists() or args.output.is_symlink():
                raise ValueError("Export output already exists; choose a new path")
            if args.format == "csv":
                write_csv(result, args.output, exclusive=True)
            else:
                with args.output.open("x", encoding="utf-8") as dest:
                    dest.write(html_report(result) if args.format == "html" else json.dumps(result, indent=2))
            print(args.output.resolve())
            return 0
        if args.command == "decode":
            new_args = ["scan", "input.txt", "-o", str(new_output(args.output)), "--flags-only"]
            if args.deep:
                new_args.append("--deep")
            for prefix in args.flag_prefix:
                new_args += ["--flag-prefix", prefix]
            return run_scan(parser.parse_args(new_args), inline=args.text)
        if args.command == "hashinfo":
            from .hashes import identify
            print(json.dumps(identify(args.digest), indent=2))
            return 0
        if args.command == "jwtverify":
            from .crypto import read_small, verify_jwt
            result = verify_jwt(read_small(args.token_file).decode().strip(), read_small(args.key_file), args.algorithm,
                                args.check_claims, args.audience, args.issuer)
            print(json.dumps(result, indent=2, ensure_ascii=True))
            return 0 if result["signature_valid"] is True and result.get("claims_valid") is not False else 1
        if args.command == "keycheck":
            from .crypto import read_small, validate_key
            password = read_small(args.password_file,4096).rstrip(b"\r\n") if args.password_file else None
            result = validate_key(read_small(args.path),password)
            print(json.dumps(result,indent=2,ensure_ascii=True))
            return 0 if result["valid"] is True else 1
    except ImportError as exc:
        print("forensick: missing optional dependency. Install '.[all]' in a virtual environment. "+terminal(exc),file=sys.stderr)
        return 1
    except (ValueError, OSError, OverflowError, KeyError, TypeError, RecursionError) as exc:
        print("forensick: "+terminal(exc, 500), file=sys.stderr)
        return 1
    return 0
