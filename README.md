<div align="center">
<pre>
              _.-""""""-._                
            .'            '.              
           /                \             
          |      CTF{?}      |            
           \                /             
            '._          _.'              
               '-......-' \\\             
                           \\\            
                            \\\           
  __                          _      _    
 / _| ___  _ __ ___ _ __  ___(_) ___| | __
| |_ / _ \| '__/ _ \ '_ \/ __| |/ __| |/ /
|  _| (_) | | |  __/ | | \__ \ | (__|   &lt; 
|_|  \___/|_|  \___|_| |_|___/_|\___|_|\_\
</pre>

**Offline forensics scanner for CTF players**

Unpack, decode and search any challenge file for flags, and trace every result back to its source.

![Version 0.5.0](https://img.shields.io/badge/version-0.5.0-2ea44f)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![Required packages: none](https://img.shields.io/badge/required_packages-none-555)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Installation](#installation) · [Quick start](#quick-start) · [CTF workflow](#ctf-workflow) · [Playbook](#playbook) · [Commands](#commands) · [Manual](docs/MANUAL.md)

</div>

---

```text
$ python3 forensick.pyz examples/demo-data --deep --flags-only -o first-case

complete-with-warnings | 22 artifacts | 6 flag hits | 5 credential findings | 0.691s
F00021  A00011 +0  high  CTF{assigned_base64}
F00023  A00012 +0  high  CTF{pixel_bitplanes}
F00025  A00013 +0  high  CTF{backwards}
F00029  A00016 +71  high  CTF{tcp_reassembled}
F00032  A00017 +0  high  CTF{utf16_recovered}
F00035  A00022 +0  high  CTF{follow_the_evidence}
```

## Features

- **Recursive.** Everything found inside a file is scanned too, such as a ZIP behind a picture or Base64 inside Base64.
- **Traceable.** Each flag comes with its file, byte offset and every decoding step.
- **Offline.** Scans never use the internet and never open links found in the evidence.
- **Portable.** One small file that runs on plain Python.
- **Ready for heavy files.** Disk images, memory dumps and big captures are read from disk, so they need little memory and no extra options.
- **Made for damaged files.** Reads joined, cut-off and falsely locked archives, and repairs broken PNG signatures.

| Evidence | Coverage |
|---|---|
| **Encodings** | Base64, Base32, Base85, hex, decimal codes, UTF-16, reversed text, whitespace messages |
| **Archives** | ZIP, TAR, gzip, bzip2, xz. With extras: 7z, RAR, AES-encrypted ZIP |
| **Images** | Metadata, data after the end of the file, lowest-bit messages (RGB, BGR, RGBA, single colours). With extras: QR codes, OCR |
| **Network** | PCAP and PCAPNG, TCP stream reassembly, DNS questions, UDP clues |
| **Audio** | DTMF tones, Morse code and WAV sample bits, with extras |
| **Documents** | SQLite. With extras: PDF text, images and attachments |
| **Disk and memory** | Deleted files on FAT images. Other disks and memory images through The Sleuth Kit and Volatility 3 |
| **Secrets** | Passwords, private keys, JWTs, API keys and hashes |

## Installation

**Requirement:** [Python](https://www.python.org/downloads/) 3.11 or later. Nothing else is needed for the core scanner.

**Linux (Kali, Ubuntu, Debian) and macOS**

```bash
git clone https://github.com/ch-sanan/forensick.git
cd forensick
python3 forensick.pyz --version
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/ch-sanan/forensick.git
cd forensick
py -3 forensick.pyz --version
```

**Without Git:** download [forensick.pyz](https://github.com/ch-sanan/forensick/raw/main/forensick.pyz) and run it from any folder, or get the [full ZIP](https://github.com/ch-sanan/forensick/archive/refs/heads/main.zip).

**Recommended for CTFs:** add the optional packages for QR codes, OCR, audio, PDF, 7z and RAR. On Windows, run `setup-vision.cmd` for QR, OCR, audio and PDF. For Linux and the full set, follow the [installation guide](docs/INSTALL.md#optional-extras).

Check what is available at any time:

```bash
python3 forensick.pyz doctor
```

> The examples below use `python3 forensick.pyz`. On Windows, type `py -3 forensick.pyz`.

## Quick start

```bash
# Try the demo: seven files, six flags
python3 forensick.pyz examples/demo-data --deep --flags-only -o first-case

# Scan a challenge
python3 forensick.pyz challenge.zip --deep --flag-prefix picoCTF

# Prefer a window?
python3 forensick.pyz gui
```

Then open `report.html` in the results folder:

![forensick HTML report showing counts for each kind of finding, six flags and a table of findings](docs/report.png)

## CTF workflow

**1. Take a quick look.** This takes seconds and catches the easy flags.

```bash
python3 forensick.pyz challenge.bin --quick --flags-only
```

**2. Go deep with the event's prefix.** Leave out the brackets. The prefix removes false flags and lets the deep checks try more.

```bash
python3 forensick.pyz challenge.bin --deep --flag-prefix picoCTF -o case1
```

**3. Check where the flag came from.** Events plant decoys, so look before you submit.

```bash
python3 forensick.pyz explain F00025 --case case1
```

**4. No flag? Use the clues.**

- Read the warnings in `report.html`. They show what couldn't be opened, and why.
- Look at the passwords, comments and odd strings it listed. One of them may open the next layer.
- Look through `case1/artifacts/` for pictures and files that need a human eye.
- Scan again with a password you found: `--password-file pw.txt`.
- Try ROT13, XOR and classic ciphers by hand. forensick leaves them out on purpose.

## Playbook

Put `python3 forensick.pyz` before each command.

| Challenge | Command | Notes |
|---|---|---|
| Unknown file | `mystery.bin --deep` | The type is read from the contents, not the name |
| Image steganography | `image.png --deep --tools zsteg,exiftool` | Works without the outside tools too |
| QR code or text in an image | `image.png --deep` | Needs the `vision` extra |
| Network capture | `capture.pcapng --deep` | Add `--tools tshark` for more detail |
| Audio, WAV | `sound.wav --deep` | Needs the `media` extra |
| Audio, MP3 or FLAC | `sound.mp3 --deep --tools ffmpeg` | Needs FFmpeg and the `media` extra |
| Locked ZIP or PDF | `locked.zip --password-file pw.txt` | For a password you know. It doesn't crack |
| PDF | `file.pdf --deep` | Needs the `documents` extra |
| Office document with macros | `file.doc --deep --tools olevba` | Needs olevba |
| Disk image | `disk.img --deep --recover-deleted` | Built in for FAT. Others need The Sleuth Kit |
| Memory image | `memory.raw --profile memory-windows --budget 900` | Needs Volatility 3 and local symbols |
| Encoded text | `decode "Q1RGe2RlY29kZX0=" --deep` | Quotes keep the shell from changing it |
| A whole folder | `evidence/ --deep --focus flags,credentials` | Keep result folders outside it |

## Commands

| Command | Purpose |
|---|---|
| `scan PATH...` | Scan files or folders. The word `scan` is optional |
| `decode TEXT` | Decode a piece of text |
| `flags CASE` | List the flags of a saved scan |
| `explain ID --case CASE` | Show every step that led to a finding |
| `report --case CASE -o FILE` | Export a saved scan as HTML, JSON or CSV |
| `hashinfo HASH` | Suggest the type of a hash |
| `jwtverify` | Check a JWT with a key you have |
| `keycheck FILE` | Check a private or public key |
| `doctor` | Show which extras and tools are installed |
| `gui` | Open the window |

The options you will use most:

| Option | Purpose |
|---|---|
| `--quick`, `--deep` | Fast look (30 s), or every check (300 s). The default is in between (120 s). Large files get more time |
| `--flag-prefix NAME` | Accept only flags that start with this. Can be repeated |
| `--flags-only` | Print just the flags |
| `-o FOLDER` | Name the results folder |
| `--budget SECONDS` | Set your own time limit |
| `--tools LIST` | Also run installed outside tools |
| `--redact` | Hide flags, passwords and paths in the reports |

Every command, option, limit and exit code is in the **[manual](docs/MANUAL.md)**.

## Results on real challenges

Version **0.4.0** was run on 33 public challenges from picoCTF, UTCTF, DownUnderCTF and TJCTF. The benchmark hasn't been repeated since.

| Setup | Exact flags |
|---|---:|
| With optional extras | 21 of 33 |
| Plain Python | 12 of 33 |

25 of those challenges were used to improve the tool. On the 8 kept aside as a fair test, it found **2**. Use it to clear the routine checks quickly, not as a solver for everything. [Full results](docs/RESULTS.md)

## Limitations

- A listed flag is a candidate. It can be a decoy or a wrong guess.
- Finding nothing doesn't prove there is nothing. Read the warnings.
- Passwords and hashes aren't cracked. ROT and XOR aren't tried.
- Version 0.5.0 was tested on Windows 11 with Python 3.14. Linux and macOS haven't been tested with this version.
- forensick never runs the files it scans, but it isn't a sandbox. Use a virtual machine for files you don't trust.

Only examine files you have permission to examine.

## Documentation

| Document | Contents |
|---|---|
| [Installation guide](docs/INSTALL.md) | Every platform, optional extras, outside tools, updating and removing |
| [Manual](docs/MANUAL.md) | All commands and options, reports, limits, safety and troubleshooting |
| [Results](docs/RESULTS.md) | Every benchmark challenge and the test record |
| [Changes in 0.5.0](docs/changes-0.5.0.md) | Large files |
| [Changes in 0.4.1](docs/changes-0.4.1.md) | Security fixes and new checks |

## Author

**Sanan Chaudhary** · [@ch-sanan](https://github.com/ch-sanan)

## License

Released under the [MIT License](LICENSE).
