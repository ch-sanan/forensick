"""Regression tests for 0.4.1. Each one fails on 0.4.0, except the guards marked as such."""
import base64
import bz2
import gzip
import io
import lzma
import os
import random
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

from examples.generate_demo import chunk, png, tcp_packet
from forensick.core import Context
from forensick.models import Config
from forensick.reports import flag_index

RNG = random.Random(41)
WORDS = ["".join(RNG.choice("abcdefghijklmnop") for _ in range(6)) for _ in range(40)]


def text(flag):
    """Varied text, so that a deflated copy does not show the flag in its raw bytes."""
    return (" ".join(RNG.choice(WORDS) for _ in range(300))+f" flag{{{flag}}} "+" ".join(RNG.choice(WORDS) for _ in range(300))).encode()


def archive(*entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return out.getvalue()


def picture(flag):
    """A valid PNG that carries the flag in a compressed text chunk."""
    return png()[:-12]+chunk(b"zTXt", b"k\0\0"+zlib.compress(text(flag)))+png()[-12:]


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.count = 0

    def scan(self, data, name="sample.bin", **options):
        self.count += 1
        folder = self.root/f"in{self.count}"
        folder.mkdir()
        (folder/name).write_bytes(data)
        options.setdefault("mode", "deep")
        self.case = self.root/f"case{self.count}"
        self.result = Context(Config(quiet=True, budget=60, **options), self.case).run([folder/name])
        self.assertEqual((folder/name).read_bytes(), data)
        return {f["value"] for f in flag_index(self.result)}

    def warned(self, words):
        return any(words in w for w in self.result["warnings"])

    def titled(self, words):
        return [f for f in self.result["findings"] if words in f["title"]]


class Launching(Base):
    def test_program_beside_the_evidence_is_ignored(self):
        from forensick.external import executable
        name = "exiftool.exe" if os.name == "nt" else "exiftool"
        installed, evidence = self.root/"installed", self.root/"evidence"
        for folder in (installed, evidence):
            folder.mkdir()
            (folder/name).write_bytes(b"")
            (folder/name).chmod(0o755)
        before = Path.cwd()
        self.addCleanup(os.chdir, before)
        os.chdir(evidence)
        environment = {k: v for k, v in os.environ.items() if k.lower() != "nodefaultcurrentdirectoryinexepath"}
        with patch.dict(os.environ, environment, clear=True):
            with patch.dict(os.environ, {"PATH": os.pathsep.join([".", ""])}):
                self.assertIsNone(executable("exiftool"))
            with patch.dict(os.environ, {"PATH": os.pathsep.join([".", str(installed)])}):
                self.assertEqual(Path(executable("exiftool")).parent, installed)
        os.chdir(before)

    @unittest.skipUnless(os.name == "nt", "Batch files are specific to Windows")
    def test_file_name_cannot_inject_batch_commands(self):
        tools = self.root/"tools"
        tools.mkdir()
        (tools/"zsteg.bat").write_text("@echo off\necho normal output\n")
        with patch.dict(os.environ, {"PATH": str(tools)+os.pathsep+os.environ["PATH"]}):
            self.scan(png(), "ok.png", tools=["zsteg"])
            self.assertEqual([r["status"] for r in self.result["tool_runs"]], ["completed"])
            self.scan(png(), "a&ver&b.png", tools=["zsteg"])
        self.assertFalse(self.result["tool_runs"])
        self.assertTrue(self.warned("batch-file tool"))


class Archives(Base):
    def test_joined_zips(self):
        first = archive(("a.txt", text("first")))
        self.assertEqual(self.scan(first+archive(("b.txt", text("second")))), {"flag{first}", "flag{second}"})
        self.assertTrue(self.titled("missing from the directory"))

    def test_ordinary_zip_has_no_unlisted_members(self):    # Guard
        inner = archive(("deep.txt", text("inner")))
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("stored.zip", inner)
            z.writestr("note", b"x")
        self.assertEqual(self.scan(out.getvalue()), {"flag{inner}"})
        self.assertFalse(self.titled("missing from the directory"))
        self.assertEqual([a["label"] for a in self.result["artifacts"]][1:], ["stored.zip", "note", "deep.txt"])

    def test_zip_without_directory(self):
        data = archive(("a.txt", text("cut")), ("b.txt", text("cut2")))
        self.assertEqual(self.scan(data[:data.find(b"PK\1\2")]), {"flag{cut}", "flag{cut2}"})
        self.assertTrue(self.warned("central directory"))

    def test_size_beyond_the_file_does_not_hang(self):
        from forensick.analyzers.carving import zip_member
        data = bytearray(archive(("a.txt", text("size"))))
        data[18:22] = b"\xff\xff\xff\xff"
        self.assertEqual(zip_member(bytes(data), 0, 10**6).name, "a.txt")
        self.assertIsNone(zip_member(bytes(data[:200]), 0, 10**6))
        self.assertEqual(self.scan(bytes(data[:data.find(b"PK\1\2")])), {"flag{size}"})

    def test_false_encryption_flag(self):
        data = bytearray(archive(("a.txt", text("open"))))
        directory = data.find(b"PK\1\2")
        data[6] |= 1
        data[directory+8] |= 1
        self.assertEqual(self.scan(bytes(data)), {"flag{open}"})
        self.assertTrue(self.titled("marked encrypted but is not"))
        # Guard: content that fails its checksum stays locked.
        data[14] ^= 1
        data[directory+16] ^= 1
        self.assertFalse(self.scan(bytes(data)))
        self.assertTrue(self.titled("remains locked"))

    def test_unsafe_names_are_read_but_never_followed(self):
        self.assertEqual(self.scan(archive(("../../escape.txt", text("slip")))), {"flag{slip}"})
        self.assertTrue(self.warned("unsafe ZIP member name"))
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            info, data = tarfile.TarInfo("/../escape.txt"), text("tarslip")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        self.assertEqual(self.scan(out.getvalue()), {"flag{tarslip}"})
        self.assertFalse([p for p in self.root.rglob("*escape*") if p.parent.name != "artifacts"])
        self.assertFalse(list(self.root.parent.glob("escape.txt")))

    def test_tar_that_ends_with_a_zip(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            for name, data in (("photo.png", picture("tar_first")), ("last.zip", archive(("a", text("tar_last"))))):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        self.scan(out.getvalue(), "x.tar")
        self.assertIn("photo.png", [a["label"] for a in self.result["artifacts"] if a["method"] == "tar-extract"])


class Streams(Base):
    def test_bytes_after_a_stream(self):
        for name, pack in (("gzip", gzip.compress), ("bzip2", bz2.compress), ("xz", lzma.compress)):
            with self.subTest(name):
                self.assertEqual(self.scan(pack(text("body"))+gzip.compress(text("tail"))), {"flag{body}", "flag{tail}"})

    def test_cut_streams_keep_the_readable_part(self):
        for name, data in (("gzip", gzip.compress(text("cut"))[:-12]), ("bzip2", bz2.compress(text("cut"))[:-4]), ("xz", lzma.compress(text("cut"))[:-8])):
            with self.subTest(name):
                self.assertEqual(self.scan(data), {"flag{cut}"})
                self.assertTrue(self.warned("cut short"))

    def test_damage_late_in_a_gzip(self):
        data = bytearray(gzip.compress(text("early")+RNG.randbytes(5000)))
        data[-8] ^= 255     # Checksum
        self.assertEqual(self.scan(bytes(data)), {"flag{early}"})
        self.assertTrue(self.warned("damaged data"))

    def test_expand_matches_the_standard_library(self):     # Guard
        from forensick.analyzers.carving import expand
        for size in (0, 1, 65535, 65536, 200000):
            parts = [RNG.randbytes(size//2)+bytes(size//2), text("x")]
            for kind, pack in (("gzip", gzip.compress), ("bzip2", bz2.compress), ("xz", lzma.compress)):
                packed = b"".join(map(pack, parts))
                got = expand(packed, kind, 10**6)
                self.assertEqual((got.data, got.end, got.problem), (b"".join(parts), len(packed), ""))
                self.assertEqual(len(expand(packed, kind, 50).data), 51)

    def test_http_reply_followed_by_another(self):
        body = gzip.compress(text("web"))
        reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(body)+body
        stream = reply+b"HTTP/1.1 204 No Content\r\n\r\n"
        out = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        for at in range(0, len(stream), 900):
            packet = tcp_packet(1000+at, stream[at:at+900])
            out += struct.pack("<IIII", at, 0, len(packet), len(packet))+packet
        self.assertEqual(self.scan(out), {"flag{web}"})


class Carving(Base):
    def test_many_members_do_not_hide_later_files(self):
        members = archive(*((f"m{i}", b"nothing here"*9) for i in range(20)))
        self.assertEqual(self.scan(bytes(300)+members+bytes(70000)+picture("later")+bytes(70000)), {"flag{later}"})
        self.assertEqual([f["value"].split()[0] for f in self.titled("Embedded signature")], ["zip", "png"])

    def test_zip_far_from_the_end(self):
        self.assertEqual(self.scan(bytes(5000)+archive(("a", text("middle")))+bytes(100000)), {"flag{middle}"})

    def test_small_file_inside_a_large_one(self):
        self.assertEqual(self.scan(bytes(900)+picture("small")+bytes(300000), max_child_bytes=100000), {"flag{small}"})
        self.assertFalse(self.warned("per-child limit"))

    def test_limit_is_reported(self):
        self.scan(bytes(9)+png()*20)
        self.assertTrue(self.warned("more than 16 embedded png"))

    def test_jpeg_end_skips_thumbnail(self):
        from forensick.analyzers.carving import jpeg_end
        thumbnail = b"\xff\xd8\xff\xdb\0\x04ab\xff\xd9"
        photo = (b"\xff\xd8\xff\xe1"+struct.pack(">H", len(thumbnail)+2)+thumbnail
                 +b"\xff\xda\0\x04abscan\xff\0data\xff\xd0more\xff\xd9")
        self.assertEqual(jpeg_end(b"xx"+photo+b"after\xff\xd9", 2), len(photo)+2)
        self.assertIsNone(jpeg_end(photo[:-2], 0))


class Encodings(Base):
    def test_wrapped_text(self):
        plain = b"some notes come first, then flag{split_over_lines} and after that a few more words to fill the lines"
        lines = lambda token, width, end=b"\n": end.join(token[i:i+width] for i in range(0, len(token), width))
        for name, data in (("base64 76", base64.encodebytes(plain*3)), ("base64 64 crlf", lines(base64.b64encode(plain), 64, b"\r\n")),
                           ("odd width", lines(base64.b64encode(plain), 35)), ("xxd", lines(plain.hex().encode(), 60)),
                           ("base32", lines(base64.b32encode(plain), 76)),
                           ("pem", b"-----BEGIN DATA BLOCK-----\n"+lines(base64.b64encode(plain), 64)+b"\n-----END DATA BLOCK-----\n")):
            with self.subTest(name):
                self.assertIn("flag{split_over_lines}", self.scan(data, "note.txt", mode="standard"))

    def test_wrapped_file(self):
        self.assertEqual(self.scan(base64.encodebytes(picture("in_a_picture"))), {"flag{in_a_picture}"})

    def test_long_single_line(self):
        for encode in (base64.b64encode, lambda data: data.hex().encode()):
            self.assertEqual(self.scan(encode(b"filler words "*5000+b" flag{one_long_line} "), mode="standard"), {"flag{one_long_line}"})

    def test_number_lists(self):
        for separator in (" ", ", ", ":", "\n"):
            self.assertEqual(self.scan(separator.join(f"{c:02x}" for c in b"flag{hex}").encode(), mode="standard"), {"flag{hex}"})
        self.assertEqual(self.scan(", ".join(f"0x{c:02x}" for c in b"flag{hex}").encode(), mode="standard"), {"flag{hex}"})
        self.assertEqual(self.scan(str(list(b"flag{decimal}")).encode(), mode="standard"), {"flag{decimal}"})

    def test_number_tables_add_nothing(self):       # Guard
        table = "\n".join(",".join(str(RNG.randrange(10, 99)) for _ in range(9)) for _ in range(400))
        self.assertFalse(self.scan(table.encode()))
        self.assertEqual(len(self.result["artifacts"]), 1)

    def test_base85(self):
        self.assertEqual(self.scan(b"see: "+base64.b85encode(b"flag{eighty_five}")), {"flag{eighty_five}"})
        self.assertEqual(self.scan(base64.a85encode(b"flag{eighty_five}", adobe=True)), {"flag{eighty_five}"})


class Pictures(Base):
    def bits(self, message, order, channels, width, height, padding=0, bottom_up=False):
        """Write the message into the low bits of random pixels, in the given channel order."""
        stride = width*channels+padding
        pixels = bytearray(RNG.randbytes(stride*height))
        values = iter([c >> (7-i) & 1 for c in message for i in range(8)])
        for y in (reversed(range(height)) if bottom_up else range(height)):
            for x in range(width):
                for c in order:
                    bit = next(values, None)
                    if bit is None:
                        return bytes(pixels)
                    at = y*stride+x*channels+c
                    pixels[at] = pixels[at] & 254 | bit
        raise AssertionError("message too long")

    def test_blue_first_and_alpha_orders(self):
        for order, color in (((2, 1, 0), 2), ((0, 1, 2, 3), 6), ((2, 1, 0, 3), 6)):
            n = 3 if color == 2 else 4
            pixels = self.bits(b"flag{order}", order, n, 40, 30)
            rows = b"".join(b"\0"+pixels[y*40*n:(y+1)*40*n] for y in range(30))
            data = (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR", struct.pack(">IIBBBBB", 40, 30, 8, color, 0, 0, 0))
                    +chunk(b"IDAT", zlib.compress(rows))+chunk(b"IEND", b""))
            with self.subTest(order=order):
                self.assertIn("flag{order}", self.scan(data))

    def test_bmp_written_in_file_order(self):
        for width in (40, 41):
            padding = -width*3 % 4
            header = b"BM"+struct.pack("<IIIIiiHHIIiiII", 54, 0, 54, 40, width, 30, 1, 24, 0, 0, 0, 0, 0, 0)
            as_bytes = self.bits(b"flag{bmp}", (0,), 1, (width*3+padding)*30, 1)
            by_row = self.bits(b"flag{bmp_long_enough_for_two_rows}", (0, 1, 2), 3, width, 30, padding)
            with self.subTest(width=width):
                self.assertIn("flag{bmp}", self.scan(header+as_bytes))
                self.assertIn("flag{bmp_long_enough_for_two_rows}", self.scan(header+by_row))

    def test_damaged_png_signature(self):
        data = picture("signature")
        for start in (b"\0\0\0\0"+data[4:8], b"", b"\xff\xd8\xff\xe0\0\0\0\0"):
            with self.subTest(start=start):
                self.assertEqual(self.scan(start+data[8:]), {"flag{signature}"})
        self.scan(b"junk"+data)     # Guard: an intact signature needs no repair.
        self.assertFalse(self.titled("PNG signature"))


class FalseAlarms(Base):
    CODE = (b"body{color:red}\nnav{display:flex}\n.x{--gap:1px}\nif(a){b()}else{c()}\nstruct Foo{int a;}\n"
            b"\\documentclass{article}\n\\begin{document}\\textbf{hello}\\end{document}\n")

    def test_code_is_not_a_flag(self):
        self.assertFalse(self.scan(self.CODE, "page.txt"))
        self.assertGreater(len(self.titled("Code or markup")), 6)

    def test_real_flags_survive(self):              # Guard
        flags = {"picoCTF{color:red}", "HTB{a;b;}", "flag{display:x}", "grey{plain_text}", "crew{what: this}"}
        self.assertEqual(self.scan(self.CODE+b"\n".join(f.encode() for f in flags)), flags)
        self.assertEqual(self.scan(b"C:\\files\\grey{in_a_path}"), {"grey{in_a_path}"})
        self.assertEqual(self.scan(b"body{color:red}", flag_prefixes=["body"]), {"body{color:red}"})
        self.assertEqual(self.scan(b"grey{backwards}"[::-1]), {"grey{backwards}"})


if __name__ == "__main__":
    unittest.main()
