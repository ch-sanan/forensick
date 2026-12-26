"""Run a deterministic smoke test on small malformed files, never real evidence."""
import hashlib
import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from forensick.core import Context
from forensick.models import Config
from forensick.reports import save, load_case


def test(root):
    rng = random.Random(314)
    magic = [b"PK\x03\x04",b"\x89PNG\r\n\x1a\n",b"\xff\xd8\xff",b"GIF89a",b"BZh",
             b"\x1f\x8b",b"\xd4\xc3\xb2\xa1",b"\x0a\x0d\x0d\x0a",b"RIFF1234WAVE",
             b"SQLite format 3\x00",b"\xfd7zXZ\x00",b"\x00"]
    inputs = root/"inputs"
    inputs.mkdir()
    expected = []
    for i in range(240):
        data = magic[i%len(magic)]+rng.randbytes(rng.randrange(2049))
        path = inputs/f"test-{i:03d}"
        path.write_bytes(data)
        expected.append(hashlib.sha256(data).hexdigest())
    output = root/"case"
    ctx = Context(Config(mode="quick",quiet=True,budget=60,max_child_bytes=65536,max_extracted_bytes=2**21),output)
    result = ctx.run([inputs])
    save(result,output)
    loaded = load_case(output)
    assert loaded["status"] in ("complete","complete-with-warnings")
    assert [a["sha256"] for a in loaded["artifacts"] if a["parent"] is None] == expected
    assert [hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(inputs.iterdir())] == expected
    assert all(a["status"] in ("analyzed","duplicate") for a in loaded["artifacts"])
    assert loaded["extracted_bytes"] <= 2**21
    print(f'{len(expected)} synthetic malformed inputs, all source hashes verified, {len(loaded["warnings"])} warnings, {loaded["elapsed_seconds"]}s')


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        test(Path(folder))
