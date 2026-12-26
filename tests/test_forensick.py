import base64
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from forensick.core import Context
from forensick.models import Config
from forensick.reports import save, explain, html_report
from forensick.external import bounded_command
from forensick.analyzers.network import reassemble, dns_name
from examples.generate_demo import png, pcap, dtmf


class ForensickTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.inputs = self.root/"input"
        self.inputs.mkdir()
        self.counter = 0

    def tearDown(self):
        self.temp.cleanup()

    def scan(self, name, payload, **kwargs):
        path = self.inputs/name
        path.write_bytes(payload)
        return self.scan_paths([path], **kwargs)

    def scan_paths(self, paths, **kwargs):
        self.counter += 1
        kwargs.setdefault("budget", 30)
        config = Config(quiet=True, **kwargs)
        ctx = Context(config, self.root/f"case-{self.counter}")
        result = ctx.run(paths)
        return ctx, result

    def flags(self, result):
        return {f["value"] for f in result["findings"] if f["category"] == "flag"}

    def test_plaintext_flags_credentials_and_basic(self):
        _, r = self.scan("config.txt", b"CTF{plain}\nuser_password=needle42\nAuthorization: Basic dXNlcjpwYXNz\n")
        self.assertIn("CTF{plain}", self.flags(r))
        creds = {f["value"] for f in r["findings"] if f["category"] == "credential"}
        self.assertIn("user:pass", creds)
        self.assertIn("user_password=needle42", creds)

    def test_nested_decoding_and_explain(self):
        ctx, r = self.scan("encoded", base64.b64encode(base64.b64encode(b"CTF{layers}")))
        self.assertIn("CTF{layers}", self.flags(r))
        f = next(f for f in r["findings"] if f["value"] == "CTF{layers}")
        self.assertGreaterEqual(len(explain(r, f["id"])["evidence_chain"]), 3)

    def test_utf16_both_endians(self):
        for encoding in ("utf-16-le", "utf-16-be"):
            _, r = self.scan(encoding, "CTF{unicode}".encode(encoding))
            self.assertIn("CTF{unicode}", self.flags(r))

    def test_custom_prefix_is_literal(self):
        _, r = self.scan("prefix", b"AB.C{yes}\nABXC{no}\nCTF{excluded}", flag_prefixes=["AB.C"])
        self.assertEqual(self.flags(r), {"AB.C{yes}"})

    def test_archive_chains(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("note.txt", base64.b64encode(b"CTF{zip_then_decode}"))
        _, r = self.scan("photo.png", png()+stream.getvalue())
        self.assertIn("CTF{zip_then_decode}", self.flags(r))
        self.assertTrue(any(f["title"] == "Data after PNG IEND" for f in r["findings"]))

    def test_zip_traversal_and_symlinks_rejected(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as z:
            for name in ("../escape.txt", "/abs.txt", "C:\\evil.txt", "..\\evil"):
                z.writestr(name, "x")
            symlink = zipfile.ZipInfo("link")
            symlink.create_system = 3
            symlink.external_attr = (0o120777 << 16)
            z.writestr(symlink, "/etc/passwd")
        _, r = self.scan("bad.zip", stream.getvalue())
        self.assertEqual(sum("unsafe ZIP" in w for w in r["warnings"]), 5)
        self.assertFalse((self.root/"escape.txt").exists())

    def test_tar_symlink_rejected_regular_file_scanned(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as tar:
            member = tarfile.TarInfo("note")
            data = b"CTF{tar_member}"
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
            link = tarfile.TarInfo("link")
            link.type = tarfile.SYMTYPE
            link.linkname = "../../x"
            tar.addfile(link)
        _, r = self.scan("test.tar", stream.getvalue())
        self.assertIn("CTF{tar_member}", self.flags(r))
        self.assertTrue(any("nonregular TAR" in w for w in r["warnings"]))

    def test_expansion_limit(self):
        import gzip
        _, r = self.scan("bomb.gz", gzip.compress(b"a"*100000), max_child_bytes=1000)
        self.assertTrue(any("per-child limit" in w for w in r["warnings"]))
        self.assertLessEqual(r["extracted_bytes"], 1000)

    def test_inspection_limit_and_prefix_hash(self):
        _, r = self.scan("large", b"x"*100+b"CTF{outside}", max_file_bytes=100, prefix_only=True)
        self.assertEqual(r["artifacts"][0]["hash_scope"], "inspected-prefix")
        self.assertNotIn("CTF{outside}", self.flags(r))
        self.assertEqual(r["artifacts"][0]["sha256"], hashlib.sha256(b"x"*100).hexdigest())

    def test_duplicates_preserve_aliases(self):
        (self.inputs/"a").write_bytes(b"CTF{duplicate}")
        (self.inputs/"b").write_bytes(b"CTF{duplicate}")
        _, r = self.scan_paths([self.inputs])
        self.assertEqual(r["artifacts"][1]["duplicate_of"], r["artifacts"][0]["id"])

    def test_depth_and_file_limits(self):
        _, r = self.scan("encoded", base64.b64encode(base64.b64encode(b"CTF{deep}")), max_depth=1)
        self.assertNotIn("CTF{deep}", self.flags(r))
        self.assertTrue(any("depth limit" in w for w in r["warnings"]))
        _, r = self.scan_paths([self.inputs], max_files=1)
        self.assertEqual(len(r["artifacts"]), 1)

    def test_chunk_boundary(self):
        _, r = self.scan("boundary", b"\x00"*(1024*1024-6)+b"CTF{cross_chunk}")
        self.assertIn("CTF{cross_chunk}", self.flags(r))

    def test_tcp_reassembly_out_of_order_and_retransmission(self):
        first, last = b"CTF{split_", b"stream}"
        _, r = self.scan("traffic.pcap", pcap([(100+len(first), last), (100, first), (100, first)]))
        self.assertIn("CTF{split_stream}", self.flags(r))
        self.assertEqual(list(reassemble([(10, b"AB"), (15, b"CD")])), [(10,b"AB"), (15,b"CD")])

    def test_dns_pointer_loop_rejected(self):
        with self.assertRaises(ValueError):
            dns_name(b"\xc0\x00", 0)

    def test_sqlite_table_extraction(self):
        path = self.inputs/"state.db"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE accounts(username TEXT, password TEXT, note TEXT)")
        conn.execute("INSERT INTO accounts VALUES (?,?,?)", ("analyst", "demo-secret", "CTF{database}"))
        conn.commit()
        conn.close()
        before = path.read_bytes()
        _, r = self.scan_paths([path])
        self.assertIn("CTF{database}", self.flags(r))
        self.assertTrue(any(a["method"] == "sqlite-table" for a in r["artifacts"]))
        self.assertEqual(before, path.read_bytes())

    def test_reports_escape_and_sqlite(self):
        ctx, r = self.scan("x", b'CTF{<script>alert(1)</script>}\npassword=demo')
        report = html_report(r)
        self.assertNotIn("<script>alert", report)
        self.assertIn("&lt;script&gt;", report)
        save(r, ctx.output)
        conn = sqlite3.connect(ctx.output/"case.sqlite")
        self.assertEqual(conn.execute("SELECT count(*) FROM findings").fetchone()[0], len(r["findings"]))
        conn.close()

    def test_redaction(self):
        _, r = self.scan("x", b"password=demo\nCTF{redacted}", redact=True)
        sensitive = [f for f in r["findings"] if f["category"] in ("credential", "flag")]
        self.assertTrue(sensitive)
        self.assertTrue(all(f["value"] == "[REDACTED]" for f in sensitive))

    def test_external_output_and_timeout(self):
        output = bounded_command([sys.executable, "-c", "print('x'*100000)"], 5, cap=1000)
        self.assertEqual(len(output["output"]), 1000)
        self.assertEqual(output["status"], "output-limit")
        output = bounded_command([sys.executable, "-c", "import time; time.sleep(5)"], .1)
        self.assertEqual(output["status"], "timeout")
        self.assertLess(output["elapsed_seconds"], 2)

    def test_png_lsb(self):
        try:
            import PIL
        except ImportError:
            self.skipTest("Pillow unavailable")
        _, r = self.scan("lsb.png", png(b"CTF{pixels}"), mode="deep")
        self.assertIn("CTF{pixels}", self.flags(r))

    def test_dtmf(self):
        try:
            import numpy
        except ImportError:
            self.skipTest("NumPy unavailable")
        _, r = self.scan("tones.wav", dtmf("12#A"))
        self.assertTrue(any(f["method"] == "dtmf-spectral-peaks" and f["value"] == "12#A" for f in r["findings"]))

    def test_pdf_text(self):
        try:
            import pypdf
        except ImportError:
            self.skipTest("pypdf unavailable")
        # Hand-built minimal PDF, no optional fixture-generation libraries.
        text = b"BT /F1 12 Tf 10 100 Td (CTF{pdf_text}) Tj ET"
        objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                   b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                   b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", b"<< /Length "+str(len(text)).encode()+b" >>\nstream\n"+text+b"\nendstream"]
        data = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for i, obj in enumerate(objects, 1):
            offsets.append(len(data))
            data.extend(str(i).encode()+b" 0 obj\n"+obj+b"\nendobj\n")
        xref = len(data)
        data.extend(b"xref\n0 6\n0000000000 65535 f \n")
        for offset in offsets[1:]:
            data.extend(f"{offset:010} 00000 n \n".encode())
        data.extend(f"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
        _, r = self.scan("file.pdf", bytes(data), tools=["pdftotext"] if shutil.which("pdftotext") else [])
        self.assertTrue(any(a["method"] == "pdf-text" for a in r["artifacts"]), r["warnings"])
        if shutil.which("pdftotext"):
            self.assertTrue(any(t["tool"] == "pdftotext" and t["returncode"] == 0 for t in r["tool_runs"]))

    def test_negative_plaintext_has_no_flag(self):
        _, r = self.scan("ordinary.txt", b"An ordinary meeting note with no special syntax.\n")
        self.assertFalse(self.flags(r))

    def test_budget_marks_partial(self):
        _, r = self.scan("large", b"CTF{not_scanned}", budget=1e-9)
        self.assertEqual(r["status"], "budget-exhausted")
        self.assertTrue(r["warnings"])

    def test_corrupt_png_crc_detected(self):
        data = bytearray(png())
        data[29] ^= 1
        _, r = self.scan("corrupt.png", bytes(data))
        self.assertTrue(any(f["title"] == "PNG chunk CRC mismatch" for f in r["findings"]))

    def test_complete_pem_is_extracted(self):
        pem = b"-----BEGIN PRIVATE KEY-----\nZmFrZWtleW1hdGVyaWFs\n-----END PRIVATE KEY-----"
        _, r = self.scan("mixed.txt", b"prefix\n"+pem+b"\nsuffix")
        self.assertTrue(any(a["method"] == "pem-extract" for a in r["artifacts"]))

    def test_stdlib_only_cli(self):
        path = self.inputs/"simple"
        path.write_bytes(base64.b64encode(b"CTF{no_dependencies}"))
        output = self.root/"stdlib-case"
        p = subprocess.run([sys.executable, "-S", "-m", "forensick", "scan", str(path), "-o", str(output)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("CTF{no_dependencies}", self.flags(json.loads((output/"report.json").read_text())))

    def test_input_symlink_rejected(self):
        if os.name != "posix":
            self.skipTest("POSIX symlink test")
        target = self.root/"outside"
        target.write_text("CTF{outside}")
        (self.inputs/"link").symlink_to(target)
        _, r = self.scan_paths([self.inputs])
        self.assertFalse(self.flags(r))
        self.assertTrue(any("symlink" in w for w in r["warnings"]))


if __name__ == "__main__":
    unittest.main()
