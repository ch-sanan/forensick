"""Build a portable Python zipapp with explicit CLI exit codes."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

root = Path(__file__).resolve().parents[1]
out = root/"forensick.pyz"
with out.open("wb") as stream:
    stream.write(b"#!/usr/bin/env python3\n")
    with ZipFile(stream, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("__main__.py", "from forensick.cli import main\nraise SystemExit(main())\n")
        for path in sorted((root/"forensick").rglob("*.py")):
            archive.write(path, path.relative_to(root).as_posix())
        archive.write(root/"LICENSE","LICENSE")
out.chmod(0o755)
print(out)
