"""Synthetic, local regression cases for the 0.3 release."""
import base64
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

from examples.generate_demo import chunk, png, tcp_packet
from forensick.core import Context
from forensick.models import Config
from forensick.desktop import command, run
from forensick.reports import flag_index, html_report, load_case, save


def capture(endian="<", packets=((106,b"ng}"),(100,b"CTF{pc")), simple=False):
    def pack(fmt,*args):
        return struct.pack(endian+fmt,*args)
    def block(t, data):
        data += bytes(-len(data)%4)
        return pack("II",t,len(data)+12)+data+pack("I",len(data)+12)
    output = block(0x0a0d0d0a,pack("IHHq",0x1a2b3c4d,1,0,-1))
    output += block(1,pack("HHI",1,0,65535)+pack("HHB3x",9,1,9)+pack("HHq",14,8,42))
    for seq, body in packets:
        packet = tcp_packet(seq,body)
        output += (block(3,pack("I",len(packet))+packet) if simple else
                   block(6,pack("IIIII",0,0,500000000,len(packet),len(packet))+packet))
    return output


def archive(entries):
    dest = io.BytesIO()
    with zipfile.ZipFile(dest,"w",zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name,data)
    return dest.getvalue()


class Release(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.input = self.root / "evidence with spaces"
        self.input.mkdir()
        self.case = self.root / "out"
        self.count = 0

    def scan(self,data,**options):
        if isinstance(data,bytes):
            data = {"test.bin":data}
        for name, content in data.items():
            (self.input/name).write_bytes(content)
        self.count += 1
        self.case = self.root / str(self.count)
        options.setdefault("mode","quick")
        result = Context(Config(quiet=True,**options), self.case).run([self.input])
        self.assertIn(result["status"], ("complete","complete-with-warnings"))
        self.flags = [f["value"] for f in flag_index(result)]
        return result

    def cli(self,*args):
        return subprocess.run([sys.executable,"-m","forensick",*map(str,args)],capture_output=True,text=True)

    def test_no_prefix_dedup(self):
        r = self.scan({"a":b"same1","b":b"same2"},max_file_bytes=4,prefix_only=True)
        self.assertEqual([a["status"] for a in r["artifacts"]],["partial","partial"])

    def test_prefix_only_does_not_open_whole_zip(self):
        r = self.scan(archive([("secret",b"CTF{tail}")]),max_file_bytes=8,prefix_only=True)
        self.assertFalse(self.flags)
        self.assertEqual(len(r["artifacts"]),1)

    def test_duplicate_name_clue(self):
        r = self.scan({"a":b"x","z CTF{alias}":b"x"})
        self.assertEqual(self.flags,["CTF{alias}"])
        self.assertEqual(r["artifacts"][1]["duplicate_of"],"A00001")

    def test_zip_duplicate_and_empty_entries(self):
        r = self.scan(archive([("a",b"x"),("b",b"x"),("c",b"")]))
        self.assertEqual([(a["label"],a["size"]) for a in r["artifacts"][1:]],[("a",1),("b",1),("c",0)])

    def test_distinct_offsets_and_overlap(self):
        r = self.scan(b"CTF{again} CTF{again} "+bytes(150),max_file_bytes=24)
        refs = flag_index(r)[0]["references"]
        self.assertEqual([h["offset"] for h in refs],[0,11])
        self.assertIn('href="#'+refs[0]["id"]+'"',html_report(r))

    def test_exact_prefix_boundary(self):
        self.scan(b"NOTCTF{wrong} CTF{right}",flag_prefixes=["CTF"])
        self.assertEqual(self.flags,["CTF{right}"])

    def test_b64_assignment(self):
        self.scan(b"data="+base64.b64encode(b"CTF{assignment}"))
        self.assertEqual(self.flags,["CTF{assignment}"])

    def test_no_shifted_unicode_alias(self):
        for codec in ("utf-16-le","utf-16-be"):
            self.scan("CTF{unicode}".encode(codec))
            self.assertEqual(self.flags,["CTF{unicode}"])

    def test_itxt_and_malformed_chunk(self):
        data = png()[:-12]+chunk(b"zTXt",b"a\0\0invalid")
        data += chunk(b"iTXt",b"Note\0\1\0\0\0"+zlib.compress(b"CTF{compressed}"))+png()[-12:]
        r = self.scan(data)
        self.assertIn("CTF{compressed}",self.flags)
        self.assertTrue(any("zTXt" in w for w in r["warnings"]))

    def test_compressed_png_limit(self):
        data = png()[:-12]+chunk(b"iTXt",b"Note\0\1\0\0\0"+zlib.compress(b"z"*20000))+png()[-12:]
        r = self.scan(data,max_child_bytes=100)
        self.assertTrue(any("size limit" in w for w in r["warnings"]))

    def test_redaction_all_exports(self):
        secret = "Canary88"
        data = archive([("CTF{Canary88}",b"https://foo:Canary88@demo.invalid/a"),("../Canary88",b"x")])
        r = self.scan({"Canary88.zip":data},redact=True,archive_password=secret)
        self.assertFalse(flag_index(r))
        save(r,self.case)
        for name in ("report.html","report.json","timeline.csv","case.sqlite"):
            self.assertNotIn(secret.encode(),(self.case/name).read_bytes())

    def test_no_password_in_report(self):
        r = self.scan(b"ordinary text",archive_password="private-string")
        self.assertNotIn("private-string",json.dumps(r))

    def test_bad_zip_warning(self):
        r = self.scan(b"PK\x03\x04garbage")
        self.assertTrue(any("central directory" in w for w in r["warnings"]))

    def test_new_deep_transforms(self):
        self.scan({"a":b"CTF{reverse}"[::-1],"b":b"".join(b"\\u%04x"%b for b in b"CTF{escape}")},mode="deep")
        self.assertEqual(set(self.flags),{"CTF{reverse}","CTF{escape}"})

    def test_pcapng_both_byte_orders(self):
        for order in ("<",">"):
            r = self.scan(capture(order))
            self.assertEqual(self.flags,["CTF{pcng}"])
            meta = r["artifacts"][0]["metadata"]["pcap"]
            self.assertEqual(meta["packets"],2)
            self.assertEqual(meta["first_timestamp_epoch"],42.5)

    def test_simple_packet_no_invented_timestamp(self):
        r = self.scan(capture(simple=True))
        self.assertEqual(self.flags,["CTF{pcng}"])
        self.assertIsNone(r["artifacts"][0]["metadata"]["pcap"]["first_timestamp_epoch"])

    def test_no_cross_section_merge(self):
        data = capture("<",[(100,b"CTF{pc")])+capture(">",[(106,b"ng}")])
        r = self.scan(data)
        self.assertFalse(self.flags)
        self.assertEqual(r["artifacts"][0]["metadata"]["pcap"]["tcp_directions"],2)

    def test_bad_block_preserves_prior_packets(self):
        r = self.scan(capture()+bytes(12))
        self.assertIn("CTF{pcng}",self.flags)
        self.assertTrue(any("block length" in w for w in r["warnings"]))

    def test_cli_shorthand_and_listing(self):
        (self.input/"note").write_bytes(b"CTF{fast} CTF{fast}")
        proc = self.cli(self.input,"--flags-only","-o",self.case)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(proc.stdout.count("CTF{fast}"),1)
        entries = json.loads(self.cli("flags",self.case,"--json").stdout)
        self.assertEqual(len(entries[0]["references"]),2)

    def test_cli_validation(self):
        for args in (["--budget","nan"],["--max-files","0"],["--max-file-mb","1e300"],
                     ["--prefix-only","--tools","tshark"],["--disable","typo"]):
            proc = self.cli("scan",self.input,"-o",self.case,*args)
            self.assertNotEqual(proc.returncode,0)
            self.assertNotIn("Traceback",proc.stderr)
            self.assertFalse(self.case.exists())

    def test_decode_case_retains_source(self):
        proc = self.cli("decode","Q1RGe2RlY29kZX0=","-o",self.case)
        self.assertEqual(proc.returncode,0,proc.stderr)
        r = load_case(self.case)
        self.assertEqual(r["artifacts"][0]["case_relative_path"],"input.txt")
        self.assertEqual(flag_index(r)[0]["value"],"CTF{decode}")

    def test_gui_worker(self):
        (self.input/"note").write_bytes(b"CTF{desk} OTHER{ignored}")
        proc = run(command([self.input],self.case,"quick","CTF",False))
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual([f["value"] for f in flag_index(load_case(self.case))],["CTF{desk}"])

    def test_ffmpeg_opt_in(self):
        with patch("forensick.external.bounded_command") as cmd:
            self.scan(b"ID3"+bytes(30),mode="standard")
            cmd.assert_not_called()

    def test_cli_bad_report(self):
        target = self.input / "bad.json"
        target.write_text("[]")
        proc = self.cli("flags",target)
        self.assertEqual(proc.returncode,1)
        self.assertNotIn("Traceback",proc.stderr)

    def test_portable_png(self):
        source = self.input / "image.png"
        source.write_bytes(png(b"CTF{no_pillow}"))
        proc = subprocess.run([sys.executable,"-S","-m","forensick",str(source),"--deep","-o",str(self.case)],capture_output=True)
        self.assertEqual(proc.returncode,0,proc.stderr)
        result = load_case(self.case)
        self.assertEqual(result["artifacts"][0]["metadata"]["pixel_backend"],"stdlib-png")
        self.assertEqual(flag_index(result)[0]["value"],"CTF{no_pillow}")

    def test_alpha_and_filters(self):
        # Construct a 16x16 RGBA image with all five filter types and a message in alpha.
        from forensick.analyzers.images import native_pixels
        message = b"CTF{alpha_channel}"
        bits = "".join(f"{b:08b}" for b in message).ljust(256,"0")
        rows = bytearray()
        prev = bytes(64)
        for y in range(16):
            row = b"".join(bytes([6,11,y,240+int(b)]) for b in bits[y*16:(y+1)*16])
            rows.append(y%5)
            for i, value in enumerate(row):
                left = row[i-4] if i>=4 else 0
                up = prev[i]
                corner = prev[i-4] if i>=4 else 0
                pa, pb, pc = abs(up-corner), abs(left-corner), abs(left+up-2*corner)
                paeth = left if pa<=pb and pa<=pc else (up if pb<=pc else corner)
                rows.append((value-[0,left,up,(left+up)//2,paeth][y%5])%256)
            prev = row
        data = png()[:8]+chunk(b"IHDR",struct.pack(">IIBBBBB",16,16,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(rows))+png()[-12:]
        ctx = Context(Config(quiet=True),self.case)
        parent = ctx.enqueue(self.input/"image")
        native_pixels(ctx,parent,data)
        self.assertTrue(any("alpha" in a.method and Path(a.path).read_bytes().startswith(message) for a in ctx.artifacts))
