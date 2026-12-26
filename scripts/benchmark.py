"""Replay public, digest-pinned challenge files. Only --download uses the network."""
import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def evidence(case, directory, download):
    name=case["file"]
    if (not re.fullmatch(r"[\w.-]+",name) or not re.fullmatch(r"[\w-]+",case["slug"])
            or name in (".","..")):
        raise ValueError("Unexpected file name")
    path=directory/case["slug"]/name
    if not path.exists() and download:
        if not case["url"].startswith("https://raw.githubusercontent.com/") or case["size"]>16_000_000:
            raise ValueError("Unexpected source")
        with urlopen(case["url"],timeout=45) as f:
            data=f.read(case["size"]+1)
        if digest(data)!=case["sha256"]:
            raise ValueError("Downloaded file checksum mismatch")
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as f:
            f.write(data)
    if path.is_symlink() or not path.is_file() or digest(path.read_bytes())!=case["sha256"]:
        raise ValueError("Input missing or changed. Use --download for a clean copy.")
    return path


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app",type=Path,default=ROOT/"forensick.pyz")
    parser.add_argument("--download",action="store_true",help="Fetch only the pinned handouts, about 14 MiB")
    parser.add_argument("--inputs",type=Path,default=Path("challenge-inputs"))
    parser.add_argument("-o","--output",type=Path,required=True,help="New directory")
    parser.add_argument("--stdlib",action="store_true",help="Run scanner with Python -S")
    parser.add_argument("--only",help="One challenge slug from docs/cases.json")
    args=parser.parse_args()
    cases=json.loads((ROOT/"docs/cases.json").read_text(encoding="utf-8"))
    if args.only:
        cases=[c for c in cases if c["slug"]==args.only]
    if not cases or not args.app.is_file():
        parser.error("Check app path and challenge slug")
    args.output.mkdir(parents=True,exist_ok=False)
    total=errors=0
    with (args.output/"scores.csv").open("x",encoding="utf-8",newline="") as stream:
        writer=csv.writer(stream)
        writer.writerow(["Challenge","Matched","Candidates","Status"])
        for c in cases:
            label=c["slug"]
            out=args.output/label
            try:
                path=evidence(c,args.inputs,args.download)
                command=[sys.executable]+(["-S"] if args.stdlib else [])+[str(args.app),str(path),"--deep","--budget","60","--flags-only","-o",str(out)]
                proc=subprocess.run(command,timeout=100,capture_output=True)
                if proc.returncode not in (0,2):
                    raise ValueError(f"Scan exited with code {proc.returncode}")
                if digest(path.read_bytes())!=c["sha256"]:
                    raise ValueError("Evidence changed")
                r=json.loads((out/"report.json").read_text(encoding="utf-8"))
                values={f["value"] for f in r["findings"] if f["category"]=="flag"}
                hit=any(digest(v.encode())==c["expected_sha256"] for v in values)
                total+=hit
                row=[label,int(hit),len(values),r["status"]]
            except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
                errors+=1
                row=[label,0,0,"Error "+type(exc).__name__]
                print(str(exc),file=sys.stderr)
            writer.writerow(row)
            stream.flush()
            print(*row,flush=True)
    print(f"{total}/{len(cases)} matched, {errors} run errors")
    return int(errors>0)


if __name__=="__main__":
    raise SystemExit(main())
