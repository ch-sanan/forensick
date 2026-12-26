"""Regression tests using synthetic evidence unrelated to the benchmark flags."""
import gzip
import io
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

from forensick.core import Context
from forensick.models import Config
from forensick.reports import flag_index
from examples.generate_demo import chunk


def udp(packets):
    out = struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,101)
    for port,dest,body in packets:
        segment = struct.pack(">HHHH",port,dest,len(body)+8,0)+body
        frame = struct.pack(">BBHHHBBHII",69,0,20+len(segment),0,0,64,17,0,1,2)+segment
        out += struct.pack("<IIII",1000,0,len(frame),len(frame))+frame
    return out


class FieldTests(unittest.TestCase):
    def scan(self,content,**options):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        path=self.root/"sample"
        path.write_bytes(content)
        ctx=Context(Config(mode="deep",quiet=True,**options),self.root/"case")
        self.r=ctx.run([path])
        self.assertEqual(content,path.read_bytes())
        return {entry["value"] for entry in flag_index(self.r)}

    def test_malformed_text(self):
        flags=self.scan(b"ABC{\xff}\x00$6$stuff\xfe\xfe\x00 flag{clean}")
        self.assertEqual(flags,{"flag{clean}"})
        self.assertFalse(any("UnicodeDecodeError" in w for w in self.r["warnings"]))

    def test_short_custom_prefix_binary(self):
        self.assertEqual(self.scan(bytes(2000)+b"ZQ{valid}",flag_prefixes=["ZQ"]),{"ZQ{valid}"})

    def test_whitespace(self):
        for symbols in ["\t ","\u2003 ","\u200b\u200c"]:
            text="".join(symbols[int(bit)] for b in b"demoCTF{ghost}" for bit in f"{b:08b}")
            self.assertIn("demoCTF{ghost}",self.scan(text.encode()))

    def test_udp_order_and_isolation(self):
        src=[(55,45,b"demoCTF{"),(55,46,b"ignored"),(55,45,b"payload}")]
        self.assertEqual(self.scan(udp(src)),{"demoCTF{payload}"})
        self.assertFalse(self.scan(udp([(55,45,b"demoCTF{"),(56,45,b"other}")])))

    def test_udp_port_bytes(self):
        data=udp([(8000+b,2101,b"x") for b in b"demoCTF{digits}"])
        self.assertIn("demoCTF{digits}",self.scan(data))
        self.assertTrue(any(a["method"]=="udp-source-port-bytes" for a in self.r["artifacts"]))

    def test_zip_directory_payload(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as z:
            z.writestr("odd/",b"demoCTF{folder}")
            z.writestr("../unsafe/",b"demoCTF{reject}")
        self.assertEqual(self.scan(buf.getvalue()),{"demoCTF{folder}","demoCTF{reject}"})
        self.assertFalse((self.root.parent/"unsafe").exists())
        self.assertTrue(any("unsafe ZIP" in w for w in self.r["warnings"]))

    def test_oversize_stream_boundary(self):
        data=gzip.compress(bytes(1024*1024-4)+b"flag{edge}"+bytes(100))
        self.assertEqual(self.scan(data,max_child_bytes=100),{"flag{edge}"})
        self.assertLess(self.r["extracted_bytes"],100)
        self.assertFalse(self.scan(data,max_child_bytes=100,max_extracted_bytes=1024))

    def test_oversize_repeated_noise(self):
        data=gzip.compress(100*b"demo{noise} "+b"flag{later}")
        self.assertIn("flag{later}",self.scan(data,max_child_bytes=32))

    def test_jpeg_fields(self):
        def app(tag,body):
            return b"\xff"+bytes([tag])+struct.pack(">H",len(body)+2)+body
        raw=b"\xff\xd8"+app(225,b"Exif\0\0demoCTF{hello_\0")+app(254,b"world}")+b"\xff\xd9"
        self.assertIn("demoCTF{hello_world}",self.scan(raw))

    def test_extra_png_rows(self):
        hdr=struct.pack(">IIBBBBB",12,10,8,2,0,0,0)
        raw=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",hdr)+chunk(b"IDAT",zlib.compress(bytes(37*13)))+chunk(b"IEND",b"")
        self.scan(raw)
        recovered=next(a for a in self.r["artifacts"] if a["method"]=="png-recovered")
        self.assertEqual(recovered["metadata"]["row_count"],13)

    def test_unsafe_row_repair_skipped(self):
        hdr=struct.pack(">IIBBBBB",12,10,8,2,0,0,0)
        raw=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",hdr)+chunk(b"IDAT",zlib.compress(b"\xff"*(37*13)))+chunk(b"IEND",b"")
        self.scan(raw)
        self.assertFalse(any(a["method"]=="png-recovered" for a in self.r["artifacts"]))

    def test_coordinates_are_clues(self):
        self.assertFalse(self.scan(b"(11.000,3.1415) (22.111,33.444) (-23.123,44.000)"))
        self.assertTrue(any(a["method"]=="coordinate-list" for a in self.r["artifacts"]))

    def test_grid(self):
        try:
            import PIL
        except ImportError:
            self.skipTest("Pillow missing")
        with patch("forensick.analyzers.vision.qr",return_value=[b"demoCTF{matrix}"]):
            self.assertIn("demoCTF{matrix}",self.scan(b"0"*440+b"1"))
