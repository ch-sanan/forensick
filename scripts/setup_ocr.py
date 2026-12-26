"""Optional one-time installation of a hash-pinned Tesseract English model."""
import argparse
import hashlib
from pathlib import Path
import sys
from urllib.request import urlopen

URL = "https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/main/eng.traineddata"
DIGEST = "7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed",action="store_true",help="Install for a wheel in the active environment")
    args = parser.parse_args()
    base = Path(sys.prefix)/"share"/"forensick" if args.installed else Path(__file__).resolve().parents[1]
    model = base/"tessdata"/"eng.traineddata"
    if model.exists():
        if hashlib.sha256(model.read_bytes()).hexdigest()!=DIGEST:
            raise SystemExit("A different model exists. No files changed.")
        print("English model already present.")
        return
    with urlopen(URL,timeout=60) as response:
        data=response.read(5_000_000)
    if hashlib.sha256(data).hexdigest()!=DIGEST:
        raise SystemExit("Model hash mismatch. No files changed.")
    model.parent.mkdir(parents=True,exist_ok=True)
    with model.open("xb") as f:
        f.write(data)
    print("Verified English OCR model saved to",model)


if __name__=="__main__":
    main()
