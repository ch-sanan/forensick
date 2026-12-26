import csv
import html
import json
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def redact_case(result):
    """Retain structure and counts. Do not try to blacklist every possible secret."""
    result["inputs"] = ["[REDACTED]"] * len(result["inputs"])
    result["config"] = {k: v for k, v in result["config"].items()
                        if isinstance(v, (bool, float, int)) or k == "mode"}
    result["warnings"] = [f"Warning {n}: details withheld in redacted mode."
                          for n in range(1, len(result["warnings"])+1)]
    for run in result["tool_runs"]:
        run.pop("argv", None)
    for a in result["artifacts"]:
        a.update(path="[REDACTED]", label=a["id"], case_relative_path=None, metadata={})
    for f in result["findings"]:
        f.update(value="[REDACTED]", details={"redacted": True}, title=f["category"].title())
    result["notes"].append("Redaction hides evidence text and paths. Raw files and previews remain private. Artifact digests and sizes are retained.")


def flag_index(result):
    if result.get("config", {}).get("redact"):
        return []
    entries = {}
    rank = {"high": 0, "medium": 1, "low": 2}
    for f in result["findings"]:
        if f["category"] != "flag":
            continue
        item = entries.setdefault(f["value"], {"value": f["value"], "confidence": f["confidence"], "references": []})
        if rank.get(f["confidence"], 3) < rank.get(item["confidence"], 3):
            item["confidence"] = f["confidence"]
        item["references"].append({k: f[k] for k in ("id", "artifact", "method", "offset")})
    return sorted(entries.values(), key=lambda item: rank.get(item["confidence"], 3))


def timeline(result):
    rows = []
    def add(epoch, source, event, detail):
        try:
            stamp = datetime.fromtimestamp(epoch, timezone.utc).isoformat()
        except (ValueError, TypeError, OSError, OverflowError):
            return
        rows.append({"timestamp_utc": stamp, "artifact": source, "event": event, "detail": str(detail)})
    for a in result["artifacts"]:
        meta = a["metadata"]
        # Only original files: extracted file mtimes represent this run, not evidence history.
        if a["parent"] is None:
            add(meta.get("filesystem_mtime_epoch"), a["id"], "source_filesystem_mtime", a["label"])
        if "mtime_epoch" in meta:
            add(meta["mtime_epoch"], a["id"], "tar_member_mtime", a["label"])
        for field in ("first_timestamp_epoch", "last_timestamp_epoch"):
            if meta.get("pcap", {}).get(field) is not None:
                add(meta["pcap"][field], a["id"], "pcap_"+field, a["label"])
    for f in result["findings"]:
        if "timestamp_epoch" in f["details"]:
            add(f["details"]["timestamp_epoch"], f["artifact"], f["title"], f["value"])
    return sorted(rows, key=lambda x: x["timestamp_utc"])


def html_report(result):
    e = lambda x: html.escape(str(x), quote=True)
    counts = Counter(f["category"] for f in result["findings"])
    cards = "".join(f'<div class="card"><strong>{v}</strong><span>{e(k)}</span></div>' for k,v in counts.most_common())
    picks = flag_index(result)
    shortlist = "".join(f'<li><code>{e(item["value"])}</code> <small>{e(item["confidence"])} · {len(item["references"])} hits</small> ' +
                        " ".join(f'<a href="#{e(ref["id"])}">{e(ref["id"])}</a>' for ref in item["references"][:12]) + '</li>' for item in picks)
    rows = "".join(f'<tr id="{e(f["id"])}"><td>{e(f["id"])}</td><td><span class="tag {e(f["category"])}">{e(f["category"])}</span></td>'
                   f'<td><b>{e(f["title"])}</b><pre>{e(f["value"])}</pre></td><td><a href="#{e(f["artifact"])}">{e(f["artifact"])}</a>'
                   f'<br>{e(f["method"])}<br>Offset: {e(f["offset"] if f["offset"] is not None else "n/a")}</td>'
                   f'<td>{e(f["confidence"])}</td></tr>' for f in result["findings"])
    artifacts = []
    for a in result["artifacts"]:
        parent = f'<a href="#{e(a["parent"])}">{e(a["parent"])}</a>' if a["parent"] else "Input"
        artifacts.append(f'<tr id="{e(a["id"])}"><td>{e(a["id"])}</td><td>{e(a["label"])}</td><td>{parent}<br>{e(a["method"])}</td>'
                         f'<td>{e(a["kind"])} / {e(a["status"])}</td><td>{e(a["inspected_bytes"])} / {e(a["size"])}<br>'
                         f'<small>{e(a["sha256"])}<br>Hash scope: {e(a["hash_scope"])}<br>Duplicate of: {e(a["duplicate_of"] or "—")}</small></td></tr>')
    warnings = "".join(f"<li>{e(w)}</li>" for w in result["warnings"])
    notes = "".join(f"<li>{e(n)}</li>" for n in result["notes"])
    previews = []
    for a in result["artifacts"]:
        for key in ("spectrogram", "lsb_preview"):
            if re.fullmatch(r"artifacts/A[0-9]+_(?:lsb-preview|spectrogram)\.png", str(a["metadata"].get(key, ""))):
                previews.append(f'<figure><img loading="lazy" src="{e(a["metadata"][key])}" alt="{e(key)}"><figcaption>{e(a["id"])} · {e(key)}</figcaption></figure>')
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'">
<title>forensick case report</title><style>
:root{{color-scheme:dark}}*{{box-sizing:border-box}}body{{margin:0;background:#0b1220;color:#dbe7f5;font:15px/1.55 system-ui,sans-serif}}
main{{max-width:1400px;margin:auto;padding:40px 28px}}header{{border-bottom:1px solid #28364c;padding-bottom:24px}}h1{{font-size:42px;margin:0;color:#76e0c1}}h2{{margin-top:36px}}
.muted,small{{color:#96a9bf}}.cards{{display:flex;flex-wrap:wrap;gap:12px;margin-top:24px}}.card{{min-width:110px;background:#142237;padding:16px 22px;border-radius:10px}}.card strong{{display:block;font-size:28px}}.card span{{color:#96a9bf}}
.table{{overflow:auto}}table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{padding:13px;text-align:left;border-bottom:1px solid #28364c;vertical-align:top;overflow-wrap:anywhere}}th{{background:#142237}}td small{{word-break:break-all}}pre{{white-space:pre-wrap;word-break:break-word;max-width:620px;font-size:13px}}a{{color:#76e0c1}}.tag{{padding:3px 8px;background:#253650;border-radius:5px}}.flag{{background:#155f50}}.credential{{background:#714321}}li{{margin:6px 0}}figure{{margin:16px 0}}img{{max-width:100%;max-height:500px}}.notice{{border-left:3px solid #e8b66b;padding:12px 20px;background:#192335}}
code{{font:600 15px/1.6 ui-monospace,monospace;color:#9cf2d1;overflow-wrap:anywhere}}tr:target{{background:#244542}}nav{{display:flex;gap:20px;flex-wrap:wrap}}a:hover{{color:white}}summary{{cursor:pointer}}
</style><main><header><div class="muted">CTF FORENSICS / DFIR</div><h1>forensick</h1><nav><a href="#flags">Flags</a><a href="#findings">Findings</a><a href="#inventory">Evidence</a><a href="#warnings">Warnings ({len(result['warnings'])})</a></nav>
<div class="muted">Version {e(result.get('forensick_version', 'legacy case'))} · {e(result['started_at'])} · {e(result['elapsed_seconds'])} seconds · {e(result['status'])}</div></header>
<div class="cards">{cards}</div><h2 id="flags">Unique flags · {len(picks) if not result.get("config", {}).get("redact") else "hidden"}</h2>
<ol>{shortlist or "<li>Check the findings and coverage warnings below.</li>"}</ol>
<details class="notice"><summary>Scope and privacy</summary><ul>{notes}</ul><p>Reports may contain recovered credentials. Redaction does not sanitize extracted evidence files.</p></details>
<h2 id="findings">Findings</h2><div class="table"><table><thead><tr><th>ID</th><th>Category</th><th>Finding</th><th>Evidence</th><th>Confidence</th></tr></thead><tbody>{rows}</tbody></table></div>
<h2 id="inventory">Evidence inventory</h2><div class="table"><table><thead><tr><th>ID</th><th>Artifact</th><th>Parent / method</th><th>Type / status</th><th>Inspected / total bytes</th></tr></thead><tbody>{''.join(artifacts)}</tbody></table></div>
{('<h2>Previews</h2>'+''.join(previews)) if previews else ''}<h2 id="warnings">Coverage warnings</h2><ul>{warnings or '<li>No warnings recorded.</li>'}</ul>
<footer class="muted">Generated locally. No remote assets or analytics.</footer></main></html>'''


def write_csv(result, path, exclusive=False):
    with Path(path).open("x" if exclusive else "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, ["timestamp_utc", "artifact", "event", "detail"])
        writer.writeheader()
        for row in timeline(result):
            # Prevent spreadsheet formula injection when opened in spreadsheet apps.
            writer.writerow({k: "'"+v if isinstance(v, str) and (v.lstrip().startswith(("=", "+", "-", "@")) or v.startswith(("\t", "\r", "\n"))) else v for k,v in row.items()})


def save(result, output):
    output = Path(output)
    (output/"report.json").write_text(json.dumps(result, indent=2, ensure_ascii=True), encoding="utf-8")
    (output/"report.html").write_text(html_report(result), encoding="utf-8")
    write_csv(result, output/"timeline.csv")
    conn = sqlite3.connect(output/"case.sqlite")
    try:
        conn.executescript("CREATE TABLE artifacts(id TEXT PRIMARY KEY, parent TEXT, label TEXT, kind TEXT, sha256 TEXT, data TEXT);"
                           "CREATE TABLE findings(id TEXT PRIMARY KEY, artifact TEXT REFERENCES artifacts(id), category TEXT, value TEXT, data TEXT);"
                           "CREATE TABLE case_info(key TEXT PRIMARY KEY, value TEXT);")
        conn.executemany("INSERT INTO artifacts VALUES (?,?,?,?,?,?)", [(a["id"], a["parent"], a["label"], a["kind"], a["sha256"], json.dumps(a)) for a in result["artifacts"]])
        conn.executemany("INSERT INTO findings VALUES (?,?,?,?,?)", [(f["id"], f["artifact"], f["category"], f["value"], json.dumps(f)) for f in result["findings"]])
        conn.execute("INSERT INTO case_info VALUES (?,?)", ("run", json.dumps({k:v for k,v in result.items() if k not in ("artifacts", "findings")})))
        conn.commit()
    finally:
        conn.close()


def load_case(path):
    path = Path(path)
    data = json.loads((path/"report.json" if path.is_dir() else path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("config"),dict) or not all(isinstance(data.get(k), list) for k in ("artifacts", "findings", "warnings", "notes")):
        raise ValueError("Expected a case directory or valid report.json")
    return data


def explain(result, identifier):
    artifacts = {a["id"]: a for a in result["artifacts"]}
    finding = next((f for f in result["findings"] if f["id"] == identifier), None)
    current = finding["artifact"] if finding else identifier
    if current not in artifacts:
        raise ValueError(f"Unknown finding/artifact ID: {identifier}")
    chain, seen = [], set()
    while current and current not in seen:
        seen.add(current)
        a = artifacts[current]
        chain.append({k: a[k] for k in ("id", "label", "method", "metadata", "duplicate_of")})
        current = a["parent"]
    return {"finding": finding, "evidence_chain": list(reversed(chain))}
