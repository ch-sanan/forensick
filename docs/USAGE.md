# Usage guide

[Back to the README](../README.md)

- [Starting it](#starting-it)
- [Scanning](#scanning)
- [Reading the results](#reading-the-results)
- [The report files](#the-report-files)
- [Tracing a flag](#tracing-a-flag)
- [The window](#the-window)
- [Other commands](#other-commands)
- [Optional extras](#optional-extras)
- [Outside tools](#outside-tools)
- [Limits you can change](#limits-you-can-change)
- [Privacy and safety](#privacy-and-safety)
- [Exit codes](#exit-codes)
- [Common messages](#common-messages)
- [For developers](#for-developers)

## Starting it

You need Python 3.11 or later. Open PowerShell in the `forensick` folder and check that it runs:

```powershell
py -3 forensick.pyz --version
```

On Linux and macOS, type `python3` instead of `py -3` everywhere in this guide.

## Scanning

```powershell
py -3 forensick.pyz challenge.zip
```

You can give one file, several files or a whole folder. The word `scan` is optional, unless your file has the same name as a command. If a file name starts with a dash, use `scan -- -filename`.

| Option | What it does |
|---|---|
| `--quick` | Fast first look, up to 30 seconds |
| `--deep` | Tries everything, up to 300 seconds |
| `--budget 600` | Your own time limit, in seconds |
| `--flag-prefix picoCTF` | Only accept flags that start with this. Write it without brackets, with the right capitals. Can be repeated |
| `--flags-only` | Print just the flags |
| `--focus flags,credentials` | Print only these kinds of findings. The report still has everything |
| `-o my-case` | Name of the results folder. It must not exist yet |
| `--password-file pw.txt` | One known password for a ZIP or PDF, saved in a text file |
| `--recover-deleted` | Look for deleted files in a disk image |
| `--redact` | Hide flags, passwords and file names in the reports |

Without `-o`, each scan gets a new folder named `forensick-case-` plus the date and time. Keep these folders outside the folder you are scanning, or the next scan will read them too.

**Tip:** if you know the event's prefix, always give it. It cuts false flags, and some deep checks only accept a prefix that is well known or that you supplied.

## Reading the results

```text
complete-with-warnings | 22 artifacts | 6 flag hits | 5 credential findings | 0.691s
F00029  A00016 +71  high  CTF{tcp_reassembled}
```

| Part | Meaning |
|---|---|
| `complete-with-warnings` | The scan finished, but something couldn't be checked. The warnings say what |
| `22 artifacts` | Files looked at, including everything unpacked or decoded on the way |
| `F00029` | Number of this finding |
| `A00016` | The file it was found in |
| `+71` | How many bytes into that file |
| `high` | How sure forensick is. This is an estimate |

## The report files

| File | What it is for |
|---|---|
| `report.html` | Open this one first. Findings link to the file they came from |
| `report.json` | The same data for scripts |
| `case.sqlite` | The same data as a database |
| `timeline.csv` | Events with a time, in UTC |
| `artifacts/` | Every file that was unpacked, decoded or rebuilt |

To list the flags again later, or export another copy:

```powershell
py -3 forensick.pyz flags first-case
py -3 forensick.pyz flags first-case --json
py -3 forensick.pyz report --case first-case --format csv -o events.csv
```

## Tracing a flag

`explain` shows each step from your file to the finding. Use a number from your own scan:

```powershell
py -3 forensick.pyz explain F00025 --case first-case
```

In the demo, `F00025` is `CTF{backwards}`. The answer shows that it was read in `reversed.bin`, which forensick made by reversing `reverse.txt`.

## The window

Double-click `forensick.cmd` on Windows, or run:

```powershell
py -3 forensick.pyz gui
```

Choose a file or folder, pick a mode, and run the scan. It needs Python with Tk, which the normal Windows installer includes.

## Other commands

| Command | What it does |
|---|---|
| `decode "Q1RGe2RlY29kZX0=" --deep` | Decodes a piece of text instead of a file |
| `hashinfo <hash>` | Lists the hash types it could be. It doesn't crack it |
| `jwtverify --token-file t.txt --key-file k.txt --algorithm HS256` | Checks a JWT with a key you have. Needs the `crypto` extra |
| `keycheck id_rsa` | Checks whether a private or public key is valid. Needs the `crypto` extra |
| `plugins` or `doctor` | Lists the built-in analyzers, and which extras and tools were found |

Add `--help` to any command to see all its options.

## Optional extras

The basic scanner works without these.

| Extra | Adds |
|---|---|
| `vision` | QR codes, text in pictures (OCR), rebuilt GIF strips and image rows |
| `media` | Picture metadata and previews, sound analysis, spectrograms |
| `documents` | PDF text, details and attachments |
| `archives` | AES-encrypted ZIP, 7z and RAR. Some RAR files also need a RAR program |
| `crypto` | JWT and key checks |
| `dfir` | Volatility 3 for memory images |

**On Windows, the short way:** run `setup-vision.cmd` once. It makes a private Python environment in the `forensick` folder, and downloads the vision, media and PDF packages and an English OCR model. `forensick.cmd` then uses them by itself.

**By hand, with 7z, RAR and key checks too:**

```powershell
py -3 -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install ".[media,documents,archives,crypto,vision]"
```

```powershell
.\.venv\Scripts\python.exe scripts\setup_ocr.py --installed
```

After that, use `.\.venv\Scripts\forensick.exe` in place of `py -3 forensick.pyz`. For memory images, add `dfir` to the list in the brackets.

Python 3.14 is the best choice, because PNGs with Zstandard compression need it. To use an OCR model you already have, set `FORENSICK_TESSDATA` to its folder. If a package isn't available for your system, the rest still works.

## Outside tools

forensick can also run some well-known tools. Name the ones you want with `--tools`:

```powershell
py -3 forensick.pyz scan capture.pcapng --deep --tools tshark
```

It knows ExifTool, binwalk, zsteg, TShark, pdftotext, olevba, FFmpeg, Volatility 3 and The Sleuth Kit. `doctor` shows which are installed. For MP3, FLAC, OGG and M4A files, use `--tools ffmpeg` in standard or deep mode.

Three other things can start an installed tool: `--recover-deleted`, `--profile` (disk and memory images), and the RAR package.

Tools are only taken from your system's PATH, never from the folder you are scanning, so a program planted next to the evidence isn't started.

## Limits you can change

| Option | Default | Limits |
|---|---:|---|
| `--max-files` | 1,000 | Files looked at, including unpacked ones |
| `--max-depth` | 5 | Levels of files inside files |
| `--max-file-mb` | 64 | How much of each file is held in memory. The rest is still searched for text |
| `--max-child-mb` | 16 | Size of one unpacked file |
| `--max-extracted-mb` | 256 | Everything unpacked, together |
| `--max-findings` | 10,000 | Findings saved |

For a very large file, `--max-file-mb 8 --prefix-only` checks only its first 8 MiB. Time limits are checked between steps, so a slow package can run a little over.

A few limits are fixed:

- **Flags:** a prefix of 2 to 32 letters, digits or underscores, then 1 to 256 characters in curly brackets.
- **Pictures:** up to 4 million pixels with Pillow. Without it, only 8-bit RGB and RGBA PNGs up to 1 million pixels.
- **Decimal codes, Base85 and other deep text checks:** the first 2 MiB of a file.
- **Very large gzip, bzip2 and xz files:** `--deep` also searches them for flags as a stream, up to the `--max-extracted-mb` limit.

## Privacy and safety

- **Scans stay offline.** Links found in QR codes or text are never opened.
- **`--redact` only covers the reports.** Files in `artifacts` still hold the real data, so don't share that folder. Sizes and checksums stay visible too.
- **Passwords typed in a command stay in your shell history.** Use `--password-file` instead.
- **Unpacked files may be harmful.** forensick never runs them. Don't open them outside a virtual machine.

## Exit codes

For use in scripts:

| Code | Meaning |
|---:|---|
| 0 | The scan finished. It may have warnings, and it may have found nothing |
| 1 | Something was wrong with a command or file, for example a missing file |
| 2 | Wrong options, a stopped scan, or the time ran out. Partial results are saved |

## Common messages

| Message | What to do |
|---|---|
| `No flag candidates recorded` | Try `--deep`, and read the warnings in the report |
| `QR checks unavailable. Install the vision extra.` | Fine if you don't need QR codes. See [Optional extras](#optional-extras) |
| `Time budget exhausted; results are partial` | Scan again with a larger `--budget` |
| `Input must be an existing regular file/directory` | Check the path. Put it in quotes if it has spaces |

## For developers

```powershell
py -3 -m unittest discover -s tests -v
```

```powershell
py -3 scripts/check_malformed.py
```

```powershell
py -3 scripts/build_release.py
```

These run the tests, scan deliberately damaged files, and rebuild `forensick.pyz`.

**Repeating the benchmark** downloads 33 public challenge files, about 14 MB. Run it in a folder you can throw away, and never open the downloaded files:

```powershell
.\.venv\Scripts\python.exe scripts\benchmark.py --download -o run-full
```

Add `--stdlib` to test without the extras, or `--only pages` for a single challenge. The scanner is given one file at a time and never sees the answers.
