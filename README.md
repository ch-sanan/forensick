# forensick

**An offline forensics scanner for CTF challenges.** Point it at a file or folder you know nothing about. It unpacks, decodes and searches everything inside, lists the flags it finds, and shows exactly where each one came from.

It is written in Python. The basic scans need no extra packages, and nothing you scan leaves your computer.

**Author:** Sanan Chaudhary ([@ch-sanan](https://github.com/ch-sanan))

```text
$ py -3 forensick.pyz examples/demo-data --deep --flags-only -o first-case

complete-with-warnings | 22 artifacts | 6 flag hits | 5 credential findings | 0.691s
F00021  A00011 +0  high  CTF{assigned_base64}
F00023  A00012 +0  high  CTF{pixel_bitplanes}
F00025  A00013 +0  high  CTF{backwards}
F00029  A00016 +71  high  CTF{tcp_reassembled}
F00032  A00017 +0  high  CTF{utf16_recovered}
F00035  A00022 +0  high  CTF{follow_the_evidence}
```

Every scan also saves a report you can click through:

![The HTML report: a count of each kind of finding, the six flags found in the demo, and a table of findings](docs/report.png)

## Contents

- [Download](#download)
- [Quick start](#quick-start)
- [Commands](#commands)
- [What it finds](#what-it-finds)
- [How it works](#how-it-works)
- [Specs](#specs)
- [Results](#results)
- [Limits](#limits)
- [Repository layout](#repository-layout)
- [License](#license)

More detail: [Usage guide](docs/USAGE.md) · [How it works, with diagrams](docs/HOW-IT-WORKS.md) · [Benchmark results](docs/RESULTS.md) · [What changed in 0.4.1](docs/changes-0.4.1.md)

## Download

You need [Python](https://www.python.org/downloads/) 3.11 or later.

**With Git:**

```powershell
git clone https://github.com/ch-sanan/forensick.git
cd forensick
```

**Without Git:** [download the ZIP](https://github.com/ch-sanan/forensick/archive/refs/heads/main.zip) and extract it.

**Only the program:** [forensick.pyz](https://github.com/ch-sanan/forensick/raw/main/forensick.pyz) is the whole scanner in one file (68 KB). It runs from any folder.

## Quick start

Run these in the `forensick` folder. On Linux and macOS, type `python3` instead of `py -3`.

**1. Try the demo.** It has seven small files with six hidden flags.

```powershell
py -3 forensick.pyz examples/demo-data --deep --flags-only -o first-case
```

**2. Open the report.** It is `first-case/report.html`. Click a finding, then follow the links back to the file it came from.

**3. Scan a real challenge.** Give the event's flag prefix, without the brackets.

```powershell
py -3 forensick.pyz challenge.zip --deep --flag-prefix picoCTF
```

If you prefer a window to typing commands, double-click `forensick.cmd` on Windows, or run `py -3 forensick.pyz gui`.

**Optional extras.** QR codes, text in pictures (OCR), PDF, 7z and RAR need extra packages. On Windows, run `setup-vision.cmd` once for the QR, OCR and PDF part. The [usage guide](docs/USAGE.md#optional-extras) covers the rest.

## Commands

Put `py -3 forensick.pyz` before each of these.

| Goal | Command |
|---|---|
| Quick first look | `scan challenge.zip --quick --flags-only` |
| Look for one event's flags | `scan evidence --deep --flag-prefix picoCTF --focus flags` |
| Scan several files | `scan "holiday photo.png" capture.pcapng --deep` |
| Decode a piece of text | `decode Q1RGe2RlY29kZX0= --deep` |
| Recover deleted files from a disk copy | `scan disk.img --recover-deleted --budget 300` |
| List the flags of an old scan again | `flags first-case` |
| Show where a finding came from | `explain F00025 --case first-case` |
| Export a report | `report --case first-case --format csv -o events.csv` |
| Guess the type of a hash | `hashinfo 5f4dcc3b5aa765d61d8327deb882cf99` |
| See which extras are installed | `doctor` |
| Open the window | `gui` |

There are three scan modes:

| Mode | Time limit | Use it for |
|---|---:|---|
| `--quick` | 30 s | A first look: text, common encodings, archives, network captures |
| standard | 120 s | Also picture details and sound |
| `--deep` | 300 s | Everything, including hidden pixel bits, reversed data, Base85 and Morse code |

## What it finds

| Kind of evidence | What forensick does with it |
|---|---|
| **Text and encodings** | Flags, passwords, keys, tokens and hashes. Decodes Base64, Base32, Base85, hex, decimal codes, UTF-16, reversed data and whitespace messages |
| **Archives** | Opens ZIP, TAR, gzip, bzip2 and xz, including damaged or joined ones. 7z, RAR and AES-encrypted ZIP with extras |
| **Files inside files** | Data added after the end of a picture, and files buried in bigger ones |
| **Pictures** | Metadata, lowest-bit messages in several colour orders, damaged PNGs. QR codes and OCR with extras |
| **Network captures** | PCAP and PCAPNG: puts TCP streams back in order, reads DNS questions and UDP clues |
| **Sound** | Phone tones (DTMF) and Morse code, with NumPy |
| **Documents and databases** | SQLite, and PDF with extras |
| **Disk images** | Deleted files on FAT disks. Other disk types with The Sleuth Kit |

## How it works

```mermaid
flowchart TB
    I["Your file or folder"] --> Q["Waiting list"]
    Q --> T["Work out the real file type"]
    T --> A["Run every analyzer that fits"]
    A -->|"new data found inside"| Q
    A -->|"flag, password, clue"| F["Finding, with its source"]
    F --> R["Report: HTML, JSON, CSV, SQLite"]
```

Whatever comes out of a file goes back on the waiting list and is scanned too. That is how forensick follows a flag through a ZIP hidden behind a picture, then through two layers of Base64. Each piece remembers its parent, so every flag can be traced back.

More diagrams: [How it works](docs/HOW-IT-WORKS.md).

## Specs

| Item | Details |
|---|---|
| Version | 0.4.1 |
| Language | Python 3.11 or later |
| Required packages | None. Extras are optional |
| Runs on | Tested on Windows 11 with Python 3.14. Made for Linux and macOS too, but 0.4.1 hasn't been tested there |
| Internet | Never used while scanning. Only the optional setup and the benchmark script download anything |
| Your evidence | Opened for reading only. Files that come out of it are saved in the case folder, never run |
| Output | `report.html`, `report.json`, `case.sqlite`, `timeline.csv` and an `artifacts` folder |
| Default limits | 1,000 files, 5 levels deep, 64 MiB of each file in memory, 256 MiB extracted in total |
| Tests | 109 automatic tests |

## Results

Version **0.4.0** was tested on 33 public challenges from picoCTF, UTCTF, DownUnderCTF and TJCTF. **This wasn't repeated for 0.4.1.**

| Setup | Exact flags found |
|---|---:|
| With the optional extras | 21 of 33 |
| Plain Python only | 12 of 33 |

The first 25 challenges were used to improve the tool, so its score on those is flattering. On the last 8, kept aside for a fair test, it found **2 of 8**. Expect it to speed up the routine part of a challenge, not to solve every one. [See every challenge](docs/RESULTS.md).

## Limits

- **A flag it lists is a candidate.** It can be a decoy or a wrong guess, so check where it came from before you submit it.
- **Finding nothing isn't proof.** The report lists warnings about anything it couldn't read.
- **It doesn't crack passwords.** You can give it one known password with `--password-file`.
- **ROT13 and XOR aren't tried.** This is on purpose, because they produce too many false flags.
- **It is not a sandbox.** Scan files you don't trust in a virtual machine.

Only scan files you are allowed to examine.

## Repository layout

```text
forensick/
├── forensick.pyz       The whole program in one file, ready to run
├── forensick.cmd       Opens the window (Windows)
├── setup-vision.cmd    Installs the optional extras (Windows)
├── START_HERE.txt      Short offline instructions
├── forensick/          Source code
│   └── analyzers/      One file for each kind of evidence
├── examples/           Demo files and the script that makes them
├── tests/              109 automatic tests
├── scripts/            Build, benchmark and OCR setup
├── dist/               Installable package (wheel)
├── docs/               Guides, diagrams, results and test logs
├── SHA256SUMS.txt      Checksums of every file
└── LICENSE             MIT license
```

## License

forensick is released under the [MIT License](LICENSE). You may use, change and share it, as long as you keep the copyright notice. It comes without any warranty.
