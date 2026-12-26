from ..util import entropy

NAME = "triage"


def supports(a, data):
    return True


def analyze(ctx, a, data):
    sample = data[:1024*1024]
    ent = entropy(sample)
    a.metadata["entropy_first_mib"] = ent
    ctx.add(a, "metadata", "File identification", a.kind, "high", "magic-signature",
            details={"size": a.size, "sha256": a.sha256, "hash_scope": a.hash_scope, "entropy_first_mib": ent})
    if ent > 7.8:
        ctx.add(a, "clue", "High entropy", str(ent), "low", "entropy",
                details={"interpretation": "May be compressed, encrypted, or ordinary media; not proof of encryption."})
    expected = {"png": (".png",), "jpeg": (".jpg", ".jpeg"), "pdf": (".pdf",),
                "pcap": (".pcap", ".cap"), "pcapng": (".pcapng", ".pcap", ".cap"), "zip": (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt")}
    from pathlib import Path
    ext = Path(a.label).suffix.lower()
    if ext and a.kind in expected and ext not in expected[a.kind]:
        ctx.add(a, "anomaly", "Extension does not match signature", f"{ext} contains {a.kind}", "high", "magic-signature")
    suggestions = {"registry": "Registry hive detected: use a dedicated hive parser for keys and deleted cells.",
                   "evtx": "Windows event log: use an EVTX parser for structured records and timelines.",
                   "elf": "Executable: inspect symbols and disassembly; forensick does not execute samples.",
                   "pe": "Executable: inspect imports, resources and disassembly; forensick does not execute samples."}
    if a.kind in suggestions:
        ctx.add(a, "next-step", "Suggested analysis", suggestions[a.kind], "high", "triage")
