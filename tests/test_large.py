"""Large files: everything here must work without extra options. Buffers are shrunk so that small inputs behave like large ones."""
import base64
import bz2
import contextlib
import gzip
import io
import lzma
import random
import struct
import tarfile
import unittest
import zipfile
from unittest.mock import patch

from examples.generate_demo import tcp_packet
from forensick import core
from forensick.analyzers import carving
from forensick.cli import main
from tests.test_fixes import Base, archive, picture, text

RNG = random.Random(77)
SMALL = {"large_files": True, "max_file_bytes": 70000, "max_child_bytes": 50000}
NOISE = RNG.randbytes(300000)


class Large(Base):
    def large(self, data, **options):
        with patch.object(core.Context, "memory_limit", 50000):
            return self.scan(data, **{**SMALL, **options})

    def methods(self):
        return [a["method"] for a in self.result["artifacts"]]

    def test_files_embedded_beyond_the_buffer(self):
        data = NOISE+archive(("a", text("far_zip")))+NOISE+picture("far_png")+NOISE
        self.assertEqual(self.large(data), {"flag{far_zip}", "flag{far_png}"})

    def test_more_files_are_carved_from_larger_evidence(self):
        from forensick.analyzers.archives import carve_limit
        self.assertEqual([carve_limit(n << 20) for n in (0, 300, 9000)], [16, 316, 1500])

    def test_large_members_are_unpacked_to_disk(self):
        big = NOISE+text("in_large_member")+NOISE
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            info = tarfile.TarInfo("disk.img")
            info.size = len(big)
            tar.addfile(info, io.BytesIO(big))
        for name, data in (("zip", archive(("disk.img", big))), ("tar", out.getvalue()), ("gzip", gzip.compress(big)),
                           ("bzip2", bz2.compress(big)), ("xz", lzma.compress(big)), ("nested", archive(("x.gz", gzip.compress(big))))):
            with self.subTest(name):
                self.assertEqual(self.large(data), {"flag{in_large_member}"})
                self.assertEqual(max(a["size"] for a in self.result["artifacts"][1:]), len(big) if name != "nested" else max(len(big), len(gzip.compress(big))))
                self.assertTrue(all(a["hash_scope"] == "full" for a in self.result["artifacts"]))

    def test_highly_compressible_image(self):
        image = bytes(3*1024*1024)+b"flag{mostly_empty}"+bytes(1024*1024)
        self.assertEqual(self.large(archive(("disk.img", image))), {"flag{mostly_empty}"})

    def test_damaged_large_stream_keeps_the_start(self):
        packed = gzip.compress(text("before_damage")+NOISE)
        self.assertEqual(self.large(packed[:-90000]), {"flag{before_damage}"})
        self.assertTrue(self.warned("cut short"))

    def test_data_after_a_large_stream(self):
        self.assertEqual(self.large(gzip.compress(NOISE)+NOISE+b" flag{after} "), {"flag{after}"})

    def test_total_limit_still_holds(self):
        for data in (gzip.compress(bytes(5*1024*1024)), archive(("zeros", bytes(5*1024*1024)))):
            self.large(data, max_extracted_bytes=400000)
            self.assertLessEqual(self.result["extracted_bytes"], 400000)
            self.assertLessEqual(sum(p.stat().st_size for p in (self.case/"artifacts").iterdir()), 400000)
            self.assertTrue(self.warned("limit"))

    def test_explicit_child_limit_is_obeyed(self):
        self.assertFalse(self.scan(archive(("a", text("too_big")+NOISE)), max_child_bytes=50000))
        self.assertTrue(self.warned("member size limit"))

    def test_full_disk_stops_the_copy(self):
        usage = type("Usage", (), {"free": 1000})
        with patch.object(core.shutil, "disk_usage", return_value=usage):
            self.large(archive(("a", NOISE)))
        self.assertTrue(self.warned("disk is almost full"))
        self.assertFalse(list((self.case/"artifacts").iterdir()))

    def test_deep_checks_reach_the_whole_file(self):
        filler = (" ".join("abcdef ghijk" for _ in range(20000))+"\n").encode()
        hidden = {"flag{decimal}": " ".join(map(str, b"flag{decimal}")).encode(),
                  "flag{eighty_five}": base64.b85encode(b"flag{eighty_five}"), "flag{backwards}": b"flag{backwards}"[::-1],
                  "flag{escaped}": b"".join(b"\\u%04x" % c for c in b"flag{escaped}")}
        data = filler*10+b"\n".join(hidden.values())+b"\n"+filler
        for options in (SMALL, {"large_files": True}):      # From disk, and from memory after the first 2 MiB
            self.assertEqual(self.scan(data, **options), set(hidden))

    def test_harmless_pieces_do_not_use_up_the_decoders(self):
        junk = b"\n".join(base64.b64encode(f"harmless piece of text {i}".encode())+b" ." for i in range(700))
        data = junk+b"\n. "+base64.b64encode(b"here: flag{after_the_junk}")+b" .\n. "+base64.b64encode(picture("encoded_picture"))+b" .\n"
        self.assertEqual(self.scan(data), {"flag{after_the_junk}", "flag{encoded_picture}"})
        self.assertTrue(self.warned("decode candidate limit"))

    def test_findings_limit_does_not_drop_flags(self):
        data = b"".join(b"http://host%d.example/ " % i for i in range(300))+b" "*1200000+b" flag{last} "
        self.assertEqual(self.scan(data, max_findings=50), {"flag{last}"})
        self.assertLess(len(self.result["findings"]), 60)

    def test_large_capture(self):
        out = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        body = NOISE[:90000]+gzip.compress(text("late_packet"))
        for at in range(0, len(body), 1000):
            packet = tcp_packet(5+at, body[at:at+1000])
            out += struct.pack("<IIII", at, 0, len(packet), len(packet))+packet
        late = gzip.compress(text("second"))
        packet = tcp_packet(900000, late)
        out += struct.pack("<IIII", 1, 0, len(packet), len(packet))+packet
        self.large(out, max_child_bytes=200000)
        self.assertEqual(self.result["artifacts"][0]["metadata"]["pcap"]["packets"], len(range(0, len(body), 1000))+1)
        self.assertIn("flag{second}", {f["value"] for f in self.result["findings"]})

    def test_time_and_space_grow_with_the_input(self):
        with patch.object(core, "MIB", 1000):
            self.scan(NOISE+bytes(700000), auto_limits=["budget"])
            self.assertEqual(round(self.result["config"]["budget"]), round(60+(1000000-16000)/1000*2))
        self.scan(b"x"*50, auto_limits=["extracted"])
        self.assertGreater(self.result["config"]["max_extracted_bytes"], 0)

    def test_command_line_defaults(self):
        path = self.root/"big.zip"
        path.write_bytes(archive(("disk.img", bytes(17*1024*1024)+b"flag{default_options}")))
        for extra, found in (([], True), (["--max-child-mb", "16"], False)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(path), "--flags-only", "-o", str(self.root/f"cli{found}"), *extra]), 0)
            self.assertEqual("flag{default_options}" in out.getvalue(), found)

    def test_random_bytes_near_text_are_not_a_flag(self):
        filler = b"plain words here "*100
        self.assertFalse(self.scan(filler+NOISE[:5000]+b"\x80\x91Cf{K?}\x99\xf3"+NOISE[:5000], mode="standard"))
        self.assertEqual(self.scan(filler+b" ab{real} "+filler, mode="standard"), {"ab{real}"})

    def test_pieces_match_the_standard_library(self):
        for kind, pack in (("gzip", gzip.compress), ("bzip2", bz2.compress), ("xz", lzma.compress)):
            packed = pack(bytes(3000000))+pack(NOISE)
            state = carving.Stream(b"", 0, "")
            blocks = list(carving.pieces(packed+b"tail", kind, state, size=65536))
            self.assertLessEqual(max(map(len, blocks)), 65536)
            self.assertTrue(b"".join(blocks) == bytes(3000000)+NOISE)
            self.assertEqual((state.end, state.problem), (len(packed), ""))


if __name__ == "__main__":
    unittest.main()
