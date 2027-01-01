# Installation guide

[README](../README.md) · [Manual](MANUAL.md)

- [Requirements](#requirements)
- [Choose a method](#choose-a-method)
- [Linux and macOS](#linux-and-macos)
- [Windows](#windows)
- [Optional extras](#optional-extras)
- [Outside tools](#outside-tools)
- [Check the installation](#check-the-installation)
- [Update](#update)
- [Remove](#remove)
- [Problems](#problems)

## Requirements

| Item | Needed |
|---|---|
| Python | 3.11 or later. 3.14 is best with the extras, because PNGs with Zstandard compression need it |
| Python packages | None for the core scanner |
| Window mode | Python with Tk. The Windows installer includes it |
| Internet | Only to download forensick and its extras. Scans are offline |

Version 0.5.0 was tested on Windows 11 with Python 3.14. The Linux and macOS steps below haven't been tested with this version.

## Choose a method

| Method | Best for |
|---|---|
| **Single file:** [forensick.pyz](https://github.com/ch-sanan/forensick/raw/main/forensick.pyz) | Getting started in seconds. Run it with Python from any folder |
| **Clone or ZIP** | The demo files, tests and documents |
| **Package in a virtual environment** | A `forensick` command, and the optional extras |

## Linux and macOS

Kali, Ubuntu and Debian may need these first. `python3-tk` is only for the window.

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-tk
```

Get forensick and run the demo:

```bash
git clone https://github.com/ch-sanan/forensick.git
cd forensick
python3 forensick.pyz examples/demo-data --deep --flags-only -o first-case
```

You should see six flags.

**To get a `forensick` command,** install the package in a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ./dist/forensick_ctf-0.5.0-py3-none-any.whl
forensick --version
```

Run `source .venv/bin/activate` again in each new terminal.

## Windows

Install [Python](https://www.python.org/downloads/) and, if you want to clone, [Git](https://git-scm.com/downloads). Then, in PowerShell:

```powershell
git clone https://github.com/ch-sanan/forensick.git
cd forensick
py -3 forensick.pyz examples/demo-data --deep --flags-only -o first-case
```

You should see six flags. To open the window instead, double-click `forensick.cmd`.

**To get a `forensick` command:**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .\dist\forensick_ctf-0.5.0-py3-none-any.whl
.\.venv\Scripts\forensick.exe --version
```

## Optional extras

| Extra | Adds |
|---|---|
| `vision` | QR codes, OCR, rebuilt GIF strips and image rows |
| `media` | Image metadata and previews, audio analysis, spectrograms |
| `documents` | PDF text, images and attachments |
| `archives` | AES-encrypted ZIP, 7z and RAR |
| `crypto` | JWT and key checks |
| `dfir` | Volatility 3 for memory images |

**Windows, the short way.** Run `setup-vision.cmd` once. It creates `.venv` in the `forensick` folder, and downloads the vision, media and PDF packages and an English OCR model. `forensick.cmd` then uses them by itself. In PowerShell, use:

```powershell
.\.venv\Scripts\python.exe forensick.pyz challenge.png --deep
```

**Linux and macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "./dist/forensick_ctf-0.5.0-py3-none-any.whl[vision,media,documents,archives,crypto]"
python scripts/setup_ocr.py --installed
```

**Windows, the full set:**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".\dist\forensick_ctf-0.5.0-py3-none-any.whl[vision,media,documents,archives,crypto]"
.\.venv\Scripts\python.exe scripts\setup_ocr.py --installed
```

- Add `dfir` to the list for memory images. It is a large download.
- `setup_ocr.py` downloads the English [Tesseract model](https://github.com/tesseract-ocr/tessdata_fast) and checks it before saving it.
- If you run `forensick.pyz` instead of the installed command, leave out `--installed`.
- To use a model you already have, set `FORENSICK_TESSDATA` to its folder.
- If one package isn't available for your system, install the other extras without it.

## Outside tools

These are optional, and run only when you name them with `--tools` or use a disk or memory option.

| Tool | Use | Kali and Debian |
|---|---|---|
| ExifTool | Metadata | `sudo apt install libimage-exiftool-perl` |
| binwalk | Embedded files | `sudo apt install binwalk` |
| zsteg | PNG and BMP steganography | `sudo gem install zsteg` |
| TShark | Network captures | `sudo apt install tshark` |
| pdftotext | PDF text | `sudo apt install poppler-utils` |
| FFmpeg | MP3, FLAC, OGG and M4A | `sudo apt install ffmpeg` |
| The Sleuth Kit | Disk images | `sudo apt install sleuthkit` |
| olevba | Office macros | `python -m pip install oletools`, in the virtual environment |
| Volatility 3 | Memory images | The `dfir` extra |

forensick looks for tools in your system's PATH only. For olevba and Volatility 3, activate the virtual environment first, so that they are on it.

## Check the installation

```bash
python3 forensick.pyz doctor
```

`OK` means found. `OPTIONAL` means not installed, which is fine if you don't need it.

To check that your download is complete, on Linux:

```bash
sha256sum -c SHA256SUMS.txt
```

## Update

```bash
git pull
```

If you installed the package, install the new file in `dist` again. If you use the single file, download it again.

## Remove

Delete the `forensick` folder. The virtual environment and OCR model are inside it. Your result folders stay where you saved them.

## Problems

| Problem | Solution |
|---|---|
| `python3` or `py` isn't found | Install Python, then open a new terminal |
| `externally-managed-environment` | Your system protects its own Python. Use a virtual environment as shown above |
| `No module named venv`, or `ensurepip is not available` | `sudo apt install python3-venv` |
| The window doesn't open on Linux | `sudo apt install python3-tk` |
| PowerShell won't run `Activate.ps1` | You don't need it. Call `.\.venv\Scripts\python.exe` directly, as shown above |
| `QR checks unavailable`, or another missing extra | Install that [extra](#optional-extras). Everything else still works |
