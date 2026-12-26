"""Local desktop front end for the CLI scan command."""
import os
import sys
import subprocess
import webbrowser
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .reports import flag_index, load_case
from .util import terminal


def command(paths, output, mode, prefix, redact):
    archive = Path(sys.argv[0]).resolve()
    entry = [str(archive)] if archive.suffix.lower() == ".pyz" else ["-m", "forensick"]
    args = [sys.executable, *entry, "scan", "--quiet", "--output", str(output)]
    if mode != "standard":
        args.append("--" + mode)
    if prefix:
        args.append("--flag-prefix=" + prefix)
    if redact:
        args.append("--redact")
    return args + ["--", *map(str, paths)]


def run(args):
    # "python -m" imports from the current directory first. Start the worker in
    # the package's own folder so modules lying beside the evidence are not loaded.
    folder = Path(__file__).resolve().parents[1] if "-m" in args[:2] else None
    return subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace", cwd=folder,
                          env=dict(os.environ, PYTHONIOENCODING="utf-8"),
                          creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))


def launch():
    try:
        import tkinter as tk
        from tkinter import filedialog, ttk, messagebox
        from tkinter.scrolledtext import ScrolledText
    except ImportError:
        print("The desktop scanner needs Python with Tk. Use the scan command instead.", file=sys.stderr)
        return 1
    from .cli import new_output
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print("Cannot open a desktop window. " + str(exc), file=sys.stderr)
        return 1
    worker = ThreadPoolExecutor(max_workers=1)
    root.title(f"forensick   /   {__version__}")
    root.geometry("810x600")
    root.minsize(690, 510)
    frame = ttk.Frame(root, padding=22)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(8, weight=1)
    ttk.Label(frame, text="forensick", font=("Segoe UI", 23, "bold")).grid(row=0, column=0, sticky="w")
    ttk.Label(frame, text="Local CTF forensics   /   Evidence stays on this computer").grid(row=1,column=0,sticky="w",pady=(0,18))
    selected = []
    destination = tk.StringVar(value=str(Path.cwd()))
    evidence = tk.StringVar(value="Select challenge files or a folder")
    mode = tk.StringVar(value="standard")
    prefix = tk.StringVar()
    redacted = tk.BooleanVar()
    status = tk.StringVar(value="Ready")
    running = None
    report = None

    def choose(folder):
        answer = filedialog.askdirectory() if folder else filedialog.askopenfilenames()
        if answer:
            selected[:] = [answer] if folder else list(answer)
            evidence.set(selected[0] if len(selected)==1 else f"{len(selected)} files selected")

    def choose_output():
        answer = filedialog.askdirectory()
        if answer:
            destination.set(answer)

    def bar(row):
        box = ttk.Frame(frame)
        box.grid(row=row,column=0,sticky="ew",pady=5)
        return box

    files = bar(2)
    ttk.Button(files,text="Files…",command=lambda: choose(False)).pack(side="left")
    ttk.Button(files,text="Folder…",command=lambda: choose(True)).pack(side="left",padx=6)
    ttk.Entry(files,textvariable=evidence,state="readonly").pack(side="left",fill="x",expand=True)
    dest = bar(3)
    ttk.Button(dest,text="Save cases in…",command=choose_output).pack(side="left",padx=(0,6))
    ttk.Entry(dest,textvariable=destination,state="readonly").pack(side="left",fill="x",expand=True)
    opts = bar(4)
    ttk.Label(opts,text="Mode").pack(side="left")
    ttk.Combobox(opts,values=("quick","standard","deep"),textvariable=mode,state="readonly",width=12).pack(side="left",padx=(6,18))
    ttk.Label(opts,text="Flag prefix (optional)").pack(side="left")
    ttk.Entry(opts,textvariable=prefix,width=16).pack(side="left",padx=6)
    ttk.Checkbutton(opts,text="Redact reports",variable=redacted).pack(side="left",padx=8)
    ttk.Label(frame,text="Each scan creates a new case. Extracted files stay raw, even with redaction.").grid(row=5,column=0,sticky="w",pady=5)
    actions = bar(6)
    progress = ttk.Progressbar(frame,mode="indeterminate")
    progress.grid(row=7,column=0,sticky="ew",pady=6)
    log = ScrolledText(frame,wrap="word",height=10,font=("Consolas",10),background="#101b29",foreground="#e3f4ef",padx=12,pady=10)
    log.grid(row=8,column=0,sticky="nsew")

    def display(text):
        log.config(state="normal")
        log.delete("1.0","end")
        log.insert("end",text)
        log.config(state="disabled")
    display("Quick checks file structure and text. Deep adds PNG bit checks. Optional libraries expand image and audio support.\n\nTry examples/demo-data first. Use a prefix such as picoCTF without braces to narrow results.")

    def poll():
        nonlocal running
        if not running.done():
            root.after(200,poll)
            return
        progress.stop()
        start.config(state="normal")
        completed, running = running, None
        try:
            proc = completed.result()
            if not report.is_file():
                raise ValueError(proc.stderr.strip() or f"Scan exited with code {proc.returncode}.")
            result = load_case(report.parent)
            items = flag_index(result)
            status.set(result["status"] + f"   /   {len(result['artifacts'])} artifacts")
            lines = ["Redaction enabled. Candidate values hidden."] if result["config"]["redact"] else [
                f"{len(items)} unique candidates", *[i["references"][0]["id"]+"   "+terminal(i["value"],600) for i in items]]
            if result["warnings"]:
                lines.extend(["", "Coverage warnings", *[terminal(w,300) for w in result["warnings"][:12]]])
            display("\n".join(lines+["",str(report)]))
            open_report.config(state="normal")
        except (ValueError, OSError, KeyError) as exc:
            status.set("Scan failed")
            display(str(exc))

    def scan():
        nonlocal running, report
        if not selected:
            messagebox.showinfo("Choose evidence", "Select one or more files or a folder first.")
            return
        output = Path(destination.get()) / new_output(None)
        report = output / "report.html"
        running = worker.submit(run,command(selected,output,mode.get(),prefix.get().strip(),redacted.get()))
        status.set("Scanning…")
        display("Reading evidence and building a new case…")
        for b in (start,open_report):
            b.config(state="disabled")
        progress.start()
        root.after(200,poll)

    start = ttk.Button(actions,text="Run scan",command=scan)
    start.pack(side="left")
    open_report = ttk.Button(actions,text="Open HTML report",command=lambda: webbrowser.open(report.as_uri()),state="disabled")
    open_report.pack(side="left",padx=10)
    ttk.Label(actions,textvariable=status).pack(side="right")

    def close():
        if running is None or messagebox.askyesno("Scan in progress","Close the window? The scan will continue in the background."):
            root.destroy()
    root.protocol("WM_DELETE_WINDOW", close)
    root.mainloop()
    worker.shutdown(wait=False)
    return 0
