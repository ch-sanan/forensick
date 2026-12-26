"""Optional offline QR and OCR checks. Decoded URLs remain inert evidence."""
import base64
import io
import math
import os
from pathlib import Path
import re
import sys

from .text import matches


def model_path():
    override = os.environ.get("FORENSICK_TESSDATA")
    if override:
        return Path(override).resolve()
    entry = Path(sys.argv[0]).resolve()
    if entry.suffix.lower()==".pyz":
        return entry.parent/"tessdata"
    return Path(sys.prefix)/"share"/"forensick"/"tessdata"


def qr(ctx, image):
    try:
        import zxingcpp
    except ImportError:
        ctx.warn("QR checks unavailable. Install the vision extra.")
        return []
    ctx.checkpoint()
    return [r.bytes for r in zxingcpp.read_barcodes(image, formats=zxingcpp.BarcodeFormat.QRCode)
            if r.valid and 0<len(r.bytes)<=4096][:16]


def binary_grid(ctx, a, bits):
    side = math.isqrt(len(bits))
    if not 21 <= side <= 256 or side*side != len(bits):
        return
    ctx.add(a,"clue","Square bit matrix",f"{side} by {side} binary grid","medium","binary-grid")
    try:
        from PIL import Image, ImageOps
    except ImportError:
        ctx.warn("Binary grid preview requires Pillow.")
        return
    grid = Image.frombytes("L",(side,side),bits.translate(bytes.maketrans(b"01",b"\xff\x00")))
    grid = ImageOps.expand(grid,4,255)
    scale = max(2,512//grid.width)
    grid = grid.resize((grid.width*scale,grid.height*scale),Image.Resampling.NEAREST)
    save_image(ctx,a,grid,"grid.png","binary-grid",{"side":side,"one":"black"})


def save_image(ctx,a,image,name,method,details):
    buf = io.BytesIO()
    image.save(buf,"PNG")
    return ctx.derive(a,buf.getvalue(),name,method,details)


def gif_strips(ctx, a, image):
    from PIL import Image
    w, h = image.size
    if w < 3*h or h < 2:
        return
    frames = []
    for i in range(min(241,4_000_000//(w*h)+1)):
        ctx.checkpoint()
        try:
            image.seek(i)
        except EOFError:
            break
        if i>=240 or (i+1)*w*h>4_000_000 or image.size!=(w,h):
            ctx.warn(f"{a.id}: GIF frame analysis limit reached.")
            return
        frames.append(image.convert("L"))
    n = len(frames)
    if n < 3:
        return
    # Each interleaved sub-sequence should form a roughly square symbol.
    strides = [s for s in range(1, min(24,n)+1) if n%s==0 and .60*w<=h*(n//s)<=1.4*w]
    for stride in sorted(strides,key=lambda s:abs(h*(n//s)-w)):
        for overlap in range(min(3,h//3+1)):
            step = h-overlap
            hits = []
            for phase in range(stride):
                ctx.checkpoint()
                canvas = Image.new("L",(w,step*(n//stride)),255)
                for j,frame in enumerate(frames[phase::stride]):
                    canvas.paste(frame.crop((0,0,w,step)),(0,j*step))
                for raw in qr(ctx,canvas):
                    hits.append((phase,raw))
            if not hits:
                continue
            info = {"stride":stride,"overlap":overlap,"frame_count":n}
            for phase, raw in hits:
                ctx.derive(a,raw,f"strip-{phase}.bin","gif-stripe-qr",dict(info,phase=phase))
            fragments = [(idx,b.strip()) for idx,b in hits if re.fullmatch(rb"[A-Za-z0-9+/]{4,512}={0,2}",b.strip())]
            for j,(left,head) in enumerate(fragments[:16]):
                for right,tail in fragments[j+1:16]:
                    try:
                        text = base64.b64decode(head+tail,validate=True)
                    except ValueError:
                        continue
                    if next(matches(ctx,text),None):
                        ctx.derive(a,text,"joined-qr.txt","gif-qr-base64-pair",dict(info,phases=[left,right]))
            return


def align_rows(ctx, a, rgb):
    """Estimate linear scanline drift using adjacent rows, without a known shift."""
    if rgb.width < 128 or rgb.height < 24 or rgb.width < rgb.height*2:
        return
    try:
        import numpy as np
    except ImportError:
        return
    gray = np.asarray(rgb.convert("L"),dtype=np.int16)
    step = max(1,len(gray)//80)
    prev, following = gray[:-1:step], gray[1::step]
    scores = {}
    for k in range(-24,25):
        ctx.checkpoint()
        scores[k] = float(np.mean(np.abs(np.roll(following,k,axis=1)-prev)))
    best = min(scores,key=scores.get)
    if not best or scores[0] < 1 or scores[best] > .55*scores[0]:
        return
    from PIL import Image
    raw = np.asarray(rgb)
    result = Image.fromarray(np.stack([np.roll(row,best*y,axis=0) for y,row in enumerate(raw)]))
    save_image(ctx,a,result,"aligned.png","row-alignment",{"pixels_per_row":best,"hypothesis":True})


def color_lines(rgb):
    """Isolate strongly colored text from a similarly colored background or dark clutter."""
    try:
        import numpy as np
    except ImportError:
        return
    from PIL import Image,ImageOps
    arr = np.asarray(rgb)
    for channel in range(3):
        primary = arr[:,:,channel].astype("int16")
        other = np.maximum(arr[:,:,(channel+1)%3],arr[:,:,(channel+2)%3])
        mask = primary-other>80
        if not .0003 < mask.mean() < .35:
            continue
        ink = Image.fromarray(mask)
        box = ink.getbbox()
        if not box or box[2]-box[0] < 3*(box[3]-box[1]):
            continue
        yield "rgb"[channel],ImageOps.expand(ImageOps.invert(ink.crop(box).convert("L")),16,255)


def read_text(ctx,a,rgb):
    if rgb.width < 80 or rgb.height < 12 or a.method in {"binary-grid","pixel-bitplane"}:
        return
    try:
        import tesserocr
    except ImportError:
        ctx.warn("OCR unavailable. Install the vision extra and English model.")
        return
    model = model_path()
    if not (model/"eng.traineddata").is_file():
        ctx.warn("OCR model missing. See scripts/setup_ocr.py or set FORENSICK_TESSDATA.")
        return
    if getattr(ctx,"ocr_count",0)>=24:
        ctx.warn("OCR image limit reached.")
        return
    ctx.ocr_count = getattr(ctx,"ocr_count",0)+1
    with tesserocr.PyTessBaseAPI(path=str(model),lang="eng") as api:
        def recognize(name,img):
            ctx.checkpoint()
            api.SetPageSegMode(7 if img.width>img.height*4 else 6)
            api.SetImage(img)
            text = api.GetUTF8Text().strip()[:8192]
            if not text:
                return
            raw = text.encode()
            info={"view":name,"confidence":api.MeanTextConf(),"note":"OCR hypothesis. Check the source image."}
            if next(matches(ctx,raw),None):
                ctx.derive(a,raw,f"ocr-{name}.txt","image-ocr",info)
                # Preserve the raw recognition. Offer an alternate compact reading
                # only for identifiers with underscores and isolated whitespace.
                cleaned = re.sub(rb"\{\s+",b"{",raw)
                cleaned = re.sub(rb"\s+\}",b"}",cleaned)
                if cleaned != raw:
                    ctx.derive(a,cleaned,f"ocr-{name}-trimmed.txt","ocr-trim-braces",info)
                if b"_" in raw and b" " in raw and img.width>=240 and img.width>4*img.height:
                    from PIL import Image
                    small = img.convert("L").resize((int(img.width*.75),int(img.height*.60)),Image.Resampling.BICUBIC)
                    api.SetImage(small)
                    alternate = api.GetUTF8Text().strip().encode()
                    compact = alternate.replace(b" ",b"")
                    if next(matches(ctx,compact),None) and compact not in (raw,cleaned):
                        ctx.derive(a,compact,"ocr-resampled.txt","ocr-resampled",
                                   dict(info,raw_ocr=alternate.decode(),width_scale=.75,height_scale=.60,spaces_removed=True))
            elif 4 <= len(text) <= 512 and (api.MeanTextConf()>=40 or "_" in text):
                ctx.add(a,"clue","Image text hypothesis",text,"low","image-ocr",details=info)
        recognize("original",rgb)
        for channel,mask in color_lines(rgb):
            recognize(channel,mask)


def inspect_image(ctx,a,image):
    rgb = image.convert("RGB")
    if image.format=="GIF":
        try:
            import zxingcpp
        except ImportError:
            pass
        else:
            gif_strips(ctx,a,image)
    if image.format=="PNG" and a.method not in ("row-alignment","binary-grid"):
        align_rows(ctx,a,rgb)
    for i,raw in enumerate(qr(ctx,rgb)):
        ctx.derive(a,raw,f"qr-{i}.bin","qr-code",{"index":i})
    # Skip OCR on very low-contrast images, e.g. an LSB carrier.
    if max(hi-lo for lo,hi in rgb.getextrema()) >= 40:
        read_text(ctx,a,rgb)
