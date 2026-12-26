import io
import struct
import zlib

NAME = "images"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_HEADER = b"\x00\x00\x00\x0dIHDR"


def supports(a, data):
    return a.kind in {"png", "jpeg", "gif", "bmp"} or PNG_HEADER in data[:64]


def repair_signature(ctx, a, data):
    """A PNG whose first bytes were altered still has a valid header chunk close to the start."""
    pos = data.find(PNG_HEADER, 0, 64)
    if pos < 0 or data[max(0, pos-8):pos] == PNG_SIGNATURE:
        return
    ctx.add(a, "anomaly", "PNG signature is missing or damaged", data[:pos].hex(" ") or "no bytes before IHDR", "high", "png-chunks", 0)
    ctx.derive(a, PNG_SIGNATURE+data[pos:], "repaired.png", "png-signature-repair", {"source_offset": pos, "hypothesis": True})


def png(ctx, a, data):
    pos = 8
    n = 0
    idat = []
    header = None
    while pos+12 <= len(data) and n < 10000:
        ctx.checkpoint()
        size = int.from_bytes(data[pos:pos+4], "big")
        tag = data[pos+4:pos+8]
        if pos+12+size > len(data):
            ctx.warn(f"{a.id}: truncated or invalid PNG chunk at {pos}.")
            break
        content = data[pos+8:pos+8+size]
        stored = int.from_bytes(data[pos+8+size:pos+12+size], "big")
        if zlib.crc32(tag+content) & 0xffffffff != stored:
            ctx.add(a, "anomaly", "PNG chunk CRC mismatch", tag.decode("ascii", "replace"), "high", "png-chunks", pos)
        if tag == b"IHDR" and len(content) == 13:
            header = content
            w, h, bits, color, _, _, interlace = struct.unpack(">IIBBBBB", content)
            a.metadata["image"] = {"width": w, "height": h, "bit_depth": bits, "color_type": color, "interlace": interlace}
        if tag == b"IDAT" and ctx.config.mode == "deep":
            idat.append(content)
        if tag in (b"tEXt", b"iTXt", b"eXIf"):
            ctx.derive(a, content, tag.decode()+".bin", "png-metadata", {"source_offset": pos+8})
        if tag == b"iTXt":
            try:
                key, rest = content.split(b"\0", 1)
                if len(rest) < 4 or rest[:2] not in (b"\1\0", b"\0\0"):
                    raise ValueError("invalid compression fields")
                language, translated, payload = rest[2:].split(b"\0", 2)
                if rest[0]:
                    decoder = zlib.decompressobj()
                    payload = decoder.decompress(payload, ctx.config.max_child_bytes+1)
                    if not decoder.eof:
                        raise ValueError("incomplete stream or size limit")
                ctx.derive(a, payload, "png-itxt.txt", "png-iTXt", {"source_offset": pos+8, "keyword": key.decode("latin1"), "language": language.decode("ascii","replace")})
            except (ValueError, zlib.error) as exc:
                ctx.warn(f"{a.id}: invalid PNG iTXt at {pos}: {exc}")
        if tag == b"zTXt" and b"\x00" in content:
            keyword, rest = content.split(b"\x00", 1)
            if rest[:1] == b"\x00":
                decoder = zlib.decompressobj()
                try:
                    decoded = decoder.decompress(rest[1:], ctx.config.max_child_bytes+1)
                    if not decoder.eof:
                        raise ValueError("incomplete stream or size limit")
                except (ValueError, zlib.error) as exc:
                    ctx.warn(f"{a.id}: invalid PNG zTXt at {pos}: {exc}")
                    decoded = b""
                ctx.derive(a, decoded, "png-ztxt.txt", "png-zTXt", {"keyword": keyword.decode("latin1"), "source_offset": pos+8})
        pos += size+12
        n += 1
        if tag == b"IEND":
            if pos < len(data):
                ctx.add(a, "anomaly", "Data after PNG IEND", f"{len(data)-pos} bytes", "high", "png-chunks", pos)
                ctx.derive(a, data[pos:], "png-appended.bin", "png-after-IEND", {"source_offset": pos})
            if header and idat and a.method != "png-recovered":
                recover_png(ctx,a,header,b"".join(idat))
            return
    ctx.warn(f"{a.id}: PNG IEND not found within inspected chunks.")


def analyze(ctx, a, data):
    if a.kind != "png":
        repair_signature(ctx, a, data)
    if a.kind not in {"png", "jpeg", "gif", "bmp"}:
        return
    if a.kind == "bmp" and ctx.config.mode == "deep":
        bmp_file_bits(ctx, a, data)
    if a.kind == "png":
        png(ctx, a, data)
        if a.metadata.get("recovered_nonstandard_png"):
            return
    if a.kind == "jpeg":
        if ctx.config.mode == "deep":
            jpeg_fragments(ctx,a,data)
        end = data.rfind(b"\xff\xd9")
        if end >= 0 and end+2 < len(data):
            ctx.add(a, "anomaly", "Bytes after final JPEG EOI marker", str(len(data)-end-2), "medium", "jpeg-marker", end+2)
            ctx.derive(a, data[end+2:], "jpeg-appended.bin", "jpeg-after-final-EOI", {"source_offset": end+2})
    if ctx.config.mode == "quick":
        return
    try:
        from PIL import Image
    except ImportError:
        ctx.warn("Pillow missing. EXIF and previews unavailable. Deep mode can still check small 8-bit RGB/RGBA PNGs.")
        if a.kind == "png" and ctx.config.mode == "deep":
            native_pixels(ctx, a, data)
        return
    with Image.open(io.BytesIO(data)) as image:
        a.metadata["pillow"] = {"format": image.format, "width": image.width, "height": image.height, "mode": image.mode}
        for key, value in image.getexif().items():
            ctx.add(a, "metadata", f"EXIF tag {key}", str(value)[:1000], "high", "pillow-exif")
        if image.width*image.height > 4_000_000:
            ctx.warn(f"{a.id}: pixel analysis skipped above 4 million pixels.")
            return
        if ctx.config.mode == "deep" and a.method not in {"signature-carve", "pixel-preview"}:
            from .vision import inspect_image
            from ..core import BudgetExpired
            try:
                inspect_image(ctx, a, image)
            except BudgetExpired:
                raise
            except Exception as exc:
                ctx.warn(f"{a.id}: optional visual analysis failed ({type(exc).__name__}).")
        if a.kind not in ("png", "bmp") or ctx.config.mode != "deep":
            return
        rgb = image.convert("RGB")
        raw = rgb.tobytes()
        alpha = image.getchannel("A").tobytes() if "A" in image.getbands() else None
        bitplanes(ctx, a, raw, alpha)
        # Visualization is an output artifact, but is not recursively analyzed.
        preview = rgb.point(lambda x: 255*(x & 1))
        path = ctx.output / "artifacts" / f"{a.id}_lsb-preview.png"
        preview.save(path)
        a.metadata["lsb_preview"] = path.relative_to(ctx.output).as_posix()


def native_pixels(ctx, a, data):
    """Bounded fallback for small, non-interlaced 8-bit truecolor PNG files."""
    if data[12:16] != b"IHDR" or len(data) < 33:
        return
    w, h, bits, color, compression, filtering, interlace = struct.unpack_from(">IIBBBBB", data, 16)
    if not w or not h or w*h > 1_000_000 or bits != 8 or color not in (2, 6) or compression or filtering or interlace:
        ctx.warn(f"{a.id}: native PNG pixel check skipped for this layout or size.")
        return
    stride = 3 if color == 2 else 4
    width = w*stride
    limit = (width+1)*h
    stream, buf, pos = zlib.decompressobj(), bytearray(), 8
    for _ in range(10000):
        ctx.checkpoint()
        if pos+12 > len(data):
            break
        n, tag = struct.unpack_from(">I4s",data,pos)
        if pos+12+n > len(data) or tag == b"IEND":
            break
        if tag == b"IDAT":
            buf.extend(stream.decompress(data[pos+8:pos+8+n],limit+1-len(buf)))
            if len(buf) > limit:
                raise ValueError("PNG image data exceeds declared dimensions")
        pos += 12+n
    if len(buf) != limit or not stream.eof:
        raise ValueError("incomplete PNG pixel data")
    pixels = bytearray()
    prev = bytearray(width)
    for off in range(0,limit,width+1):
        ctx.checkpoint()
        flag = buf[off]
        row = buf[off+1:off+1+width]
        if flag > 4:
            raise ValueError("invalid PNG filter")
        if flag:
            for i, value in enumerate(row):
                if i % 65536 == 0:
                    ctx.checkpoint()
                left = row[i-stride] if i >= stride else 0
                up = prev[i]
                if flag == 1:
                    prediction = left
                elif flag == 2:
                    prediction = up
                elif flag == 3:
                    prediction = (left+up)//2
                else:
                    corner = prev[i-stride] if i >= stride else 0
                    p = left+up-corner
                    prediction = min((left,up,corner), key=lambda v: abs(v-p))
                row[i] = (prediction+value) & 255
        pixels.extend(row)
        prev = row
    alpha = None
    if stride == 4:
        alpha = bytes(pixels[3::4])
        del pixels[3::4]
    a.metadata["pixel_backend"] = "stdlib-png"
    bitplanes(ctx, a, bytes(pixels), alpha)


def bmp_file_bits(ctx, a, data):
    """BMP stores rows bottom-up as blue, green, red. Simple tools write to these bytes in file order."""
    if len(data) < 54:
        return
    start, header = int.from_bytes(data[10:14], "little"), int.from_bytes(data[14:18], "little")
    if not 26 <= start < len(data):
        return
    pixels = data[start:start+12_000_000]
    if start+len(pixels) < len(data):
        ctx.warn(f"{a.id}: BMP file-order bit check limited to {len(pixels)} bytes.")
    channels = [("bmp-file-order", pixels)]
    if header >= 40:
        width, height, _, depth, compression = struct.unpack_from("<iiHHI", data, 18)
        used, stride = width*depth//8, (width*depth+31)//32*4
        if depth in (24, 32) and not compression and width > 0 and used != stride:
            # Other tools skip the padding bytes at the end of each row.
            rows = min(abs(height), len(pixels)//stride)
            channels.append(("bmp-rows", b"".join(pixels[y*stride:y*stride+used] for y in range(rows))))
    scan_bits(ctx, a, channels, strict=True)


def bitplanes(ctx, a, raw, alpha):
    try:
        import numpy as np
    except ImportError:
        np = None
    channels = [("rgb", raw), ("r", raw[0::3]), ("g", raw[1::3]), ("b", raw[2::3])]
    if alpha is not None:
        channels.append(("alpha", alpha))
    width = a.metadata.get("pillow",{}).get("width")
    if np is not None and width and width*3<=len(raw) and len(raw)%(width*3)==0:
        pixels=np.frombuffer(raw,dtype=np.uint8).reshape(-1,width,3)
        for index,channel in enumerate("rgb"):
            channels.append((channel+"-columns",pixels[:,:,index].T.tobytes()))
    scan_bits(ctx, a, channels)
    swapped = bytearray(raw)
    swapped[0::3], swapped[2::3] = raw[2::3], raw[0::3]
    extra = [("bgr", bytes(swapped))]
    if alpha is not None:
        for name, source in (("rgba", raw), ("bgra", swapped)):
            mixed = bytearray(len(alpha)*4)
            for i in range(3):
                mixed[i::4] = source[i::3]
            mixed[3::4] = alpha
            extra.append((name, bytes(mixed)))
    scan_bits(ctx, a, extra, strict=True)


def scan_bits(ctx, a, channels, strict=False):
    """Pack low bits in both directions and keep streams that hold recognizable content.

    strict asks for a known or supplied flag prefix. Each extra byte order is another
    chance for random bits to look like a flag, so these orders need better evidence.
    """
    from .text import matches, familiar, CREDENTIAL
    from ..util import textlike, kind
    try:
        import numpy as np
    except ImportError:
        np = None

    def flagged(payload):
        return any(not strict or ctx.config.flag_prefixes or familiar(m.group().split(b"{",1)[0]) for m, _ in matches(ctx,payload))
    reverse = bytes(int(f"{n:08b}"[::-1], 2) for n in range(256))
    for channel, values in channels:
        length = len(values)//8
        if not length:
            continue
        for bit in (0, 1):
            ctx.checkpoint()
            if np is not None:
                arr = np.frombuffer(values, dtype=np.uint8, count=8*length)
                packed = np.packbits((arr >> bit) & 1).tobytes()
            else:
                bits = values.translate(bytes((v >> bit) & 1 for v in range(256)))
                out = bytearray(length)
                for i in range(length):
                    if i % 8192 == 0:
                        ctx.checkpoint()
                    # Gather one low bit from each byte, most significant first.
                    word = int.from_bytes(bits[i*8:i*8+8], "big")
                    out[i] = ((word*0x0102040810204080) >> 56) & 255
                packed = bytes(out)
            for order, payload in (("msb",packed),("lsb",packed.translate(reverse))):
                if (flagged(payload) or (not strict and CREDENTIAL.search(payload))
                        or kind(payload) not in ("unknown","text","mp3") or payload.startswith(b"ID3")
                        or (textlike(payload[:256]) and len(set(payload[:256])) >= 4)):
                    ctx.derive(a, payload, f"lsb-{channel}-b{bit}-{order}.bin", f"pixel-bitplane/{channel}/bit{bit}/{order}")


def jpeg_fragments(ctx,a,data):
    """Combine short flag fragments from separate JPEG application and comment fields."""
    import re
    from .text import matches
    starts, ends = [], []
    pos = 2
    for _ in range(256):
        if pos+4>len(data) or data[pos]!=255 or data[pos+1] in (0xda,0xd9):
            break
        tag = data[pos+1]
        n = int.from_bytes(data[pos+2:pos+4],"big")
        if n<2 or pos+2+n>len(data):
            break
        if 0xe0<=tag<=0xef or tag==0xfe:
            payload = data[pos+4:pos+2+n]
            for m in re.finditer(rb"[\x20-\x7e]{3,256}",payload):
                text = m.group()
                if re.fullmatch(rb"[A-Za-z][\w]{1,31}\{[^{}]+",text) and len(starts)<16:
                    starts.append((text,pos+4+m.start()))
                if (re.fullmatch(rb"[^{}]+\}",text) and len(ends)<16
                        and (m.end()==len(payload) or payload[m.end()]==0)):
                    ends.append((text,pos+4+m.start()))
        pos += 2+n
    for start,i in starts:
        for end,j in ends:
            if next(matches(ctx,start+end),None):
                ctx.derive(a,start+end,"jpeg-fields.txt","jpeg-metadata-join",
                           {"source_offsets":[i,j],"hypothesis":True})


def recover_png(ctx,a,header,compressed):
    """Recover intact scanlines from inconsistent headers, without editing evidence."""
    width,height,bits,color,method,filtering,interlace = struct.unpack(">IIBBBBB",header)
    if not width or not height or bits!=8 or color not in (0,2,4,6) or filtering or interlace:
        return
    row = width*{0:1,2:3,4:2,6:4}[color]+1
    limit = min(16*1024*1024,ctx.config.max_child_bytes)
    if row>limit or width*height>4_000_000:
        return
    ctx.checkpoint()
    if method==0:
        decoder = zlib.decompressobj()
        try:
            raw = decoder.decompress(compressed,limit+1)
        except zlib.error:
            ctx.warn(f"{a.id}: invalid PNG deflate stream.")
            return
    elif compressed.startswith(b"\x28\xb5\x2f\xfd"):
        ctx.add(a,"anomaly","Nonstandard PNG compression","Zstandard frame in IDAT","high","png-chunks")
        try:
            from compression import zstd
        except ImportError:
            ctx.warn(f"{a.id}: Zstandard PNG reconstruction requires Python 3.14+.")
            return
        decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max:24})
        raw = decoder.decompress(compressed,limit+1)
    else:
        ctx.warn(f"{a.id}: unsupported PNG compression method {method}.")
        return
    if len(raw)>limit or not decoder.eof or decoder.unused_data:
        ctx.warn(f"{a.id}: PNG row validation limited or stream incomplete.")
        return
    rows,remainder = divmod(len(raw),row)
    if not method and rows==height and not remainder:
        return
    if remainder or not rows or rows*width>4_000_000 or max(raw[::row])>4:
        ctx.warn(f"{a.id}: unexpected PNG row structure. Reconstruction skipped.")
        return
    def chunk(tag,payload):
        return struct.pack(">I",len(payload))+tag+payload+struct.pack(">I",zlib.crc32(tag+payload))
    hdr = struct.pack(">IIBBBBB",width,rows,bits,color,0,0,0)
    recovered = b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",hdr)+chunk(b"IDAT",zlib.compress(raw))+chunk(b"IEND",b"")
    ctx.add(a,"anomaly","Reconstructed PNG from scanlines",f"{width} x {rows} pixels, declared height {height}","high","png-rows")
    child = ctx.derive(a,recovered,"recovered.png","png-recovered",
                       {"original_height":height,"row_count":rows,"original_compression":method,"hypothesis":True})
    if child and method:
        a.metadata["recovered_nonstandard_png"] = child.id
    if child and rows>height:
        try:
            from PIL import Image
        except ImportError:
            return
        from .vision import save_image
        with Image.open(io.BytesIO(recovered)) as im:
            save_image(ctx,child,im.crop((0,height,width,rows)),"extra-rows.png","png-extra-rows",{"first_row":height})
