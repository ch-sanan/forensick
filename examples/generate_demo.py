"""Generate synthetic CTF evidence. Contains no real credentials or user data."""
import argparse
import base64
import io
import math
import struct
import wave
import zipfile
import zlib
from pathlib import Path


def chunk(tag, data):
    return struct.pack(">I", len(data))+tag+data+struct.pack(">I", zlib.crc32(tag+data)&0xffffffff)


def png(payload=b"", width=32, height=32):
    pixels = bytearray([128]*(width*height*3))
    for i, bit in enumerate(bit for b in payload for bit in [(b >> shift)&1 for shift in range(7, -1, -1)]):
        if i < len(pixels):
            pixels[i] |= bit
    rows = b"".join(b"\x00"+pixels[y*width*3:(y+1)*width*3] for y in range(height))
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))+chunk(b"IDAT", zlib.compress(rows))+chunk(b"IEND", b"")


def tcp_packet(seq, payload):
    tcp = struct.pack("!HHIIBBHHH", 12345, 80, seq, 0, 0x50, 0x18, 65535, 0, 0)+payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(tcp), 1, 0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")+tcp
    return b"\x00"*12+b"\x08\x00"+ip


def pcap(segments):
    output = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for i, (seq, body) in enumerate(segments):
        packet = tcp_packet(seq, body)
        output += struct.pack("<IIII", 1700000000+i, 0, len(packet), len(packet))+packet
    return output


def dtmf(symbols="12#A", rate=8000):
    rows, cols = [697, 770, 852, 941], [1209, 1336, 1477, 1633]
    keypad = ["123A", "456B", "789C", "*0#D"]
    output = []
    for symbol in symbols:
        row = next(i for i, text in enumerate(keypad) if symbol in text)
        col = keypad[row].index(symbol)
        for i in range(int(rate*.20)):
            output.append(int(10000*(math.sin(2*math.pi*rows[row]*i/rate)+math.sin(2*math.pi*cols[col]*i/rate))))
        output += [0]*int(rate*.12)
    stream = io.BytesIO()
    with wave.open(stream, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(rate)
        wav.writeframes(struct.pack("<"+"h"*len(output), *output))
    return stream.getvalue()


def generate(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("message.txt", base64.b64encode(base64.b64encode(b"CTF{follow_the_evidence}")))
        archive.writestr("config.env", "username=analyst\nbackup_password=Orbit!42\n")
    (directory/"holiday.png").write_bytes(png()+nested.getvalue())
    (directory/"pixels.png").write_bytes(png(b"CTF{pixel_bitplanes}"))
    (directory/"unicode.bin").write_bytes("CTF{utf16_recovered}".encode("utf-16-le"))
    (directory/"reverse.txt").write_bytes(b"CTF{backwards}"[::-1])
    (directory/"note.txt").write_bytes(b"data="+base64.b64encode(b"CTF{assigned_base64}"))
    first = b"GET / HTTP/1.1\r\nAuthorization: Basic YW5hbHlzdDpPcmJpdCE0Mg==\r\nX-Clue: CTF{tcp_"
    second = b"reassembled}\r\n\r\n"
    (directory/"traffic.pcap").write_bytes(pcap([(1000+len(first), second), (1000, first), (1000, first)]))
    (directory/"tones.wav").write_bytes(dtmf())
    return directory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default="demo-data")
    args = parser.parse_args()
    print(generate(args.directory))
