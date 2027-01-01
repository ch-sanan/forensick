# forensick manual

Version 0.5.0 · [README](../README.md) · [Installation](INSTALL.md)

- [Synopsis](#synopsis)
- [Description](#description)
- [Commands](#commands)
- [Scan options](#scan-options)
- [Scan modes](#scan-modes)
- [Reading the output](#reading-the-output)
- [Results folder](#results-folder)
- [Analyzers](#analyzers)
- [Outside tools](#outside-tools)
- [Flag matching](#flag-matching)
- [Examples](#examples)
- [Exit status](#exit-status)
- [Limits](#limits)
- [Safety and privacy](#safety-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## Synopsis

```text
forensick [scan] PATH... [options]
forensick decode TEXT [--deep] [--flag-prefix NAME] [-o FOLDER]
forensick flags CASE [--json]
forensick explain ID --case CASE
forensick report --case CASE [--format html|json|csv] -o FILE
forensick hashinfo HASH
forensick jwtverify --token-file FILE --key-file FILE --algorithm NAME [options]
forensick keycheck FILE [--password-file FILE]
forensick doctor [--json]
forensick plugins
forensick gui
```

In this manual, `forensick` stands for the way you run it:

| Setup | Type this |
|---|---|
| Single file on Linux or macOS | `python3 forensick.pyz` |
| Single file on Windows | `py -3 forensick.pyz` |
| Installed package | `forensick`, with the virtual environment active |

## Description

forensick examines files and folders for CTF flags and other evidence. It identifies each file by its contents, runs every analyzer that fits, and saves anything it unpacks, decodes or rebuilds as a new **artifact**. Artifacts are scanned in the same way, so hidden layers are followed until nothing is left or a limit is reached.

Every result is a **finding**. A finding records its artifact, byte offset, method and confidence, and can be traced back to the original file.

Original files are only read, never changed. A scan doesn't use the internet.

## Commands

### scan

Scans one or more files or folders. The word `scan` can be left out, unless a file has the same name as a command. For a file name that starts with a dash, use `scan -- -name`.

### decode

Treats a piece of text as evidence and decodes it. Put the text in quotes. It stays in your shell history, so don't use it for secrets.

### flags

Lists the distinct flags of a saved scan. `--json` adds every place where each flag appeared.

### explain

Shows a finding or artifact and the steps back to the original file. Use a finding number such as `F00025` or an artifact number such as `A00016`.

### report

Exports a saved scan to a new file. The default format is HTML.

### hashinfo

Lists the hash types that a value could be, judged by its form. It doesn't crack hashes.

### jwtverify

Checks the signature of a JWT with a key and algorithm that you supply. `--check-claims`, `--audience` and `--issuer` also check its contents. Needs the `crypto` extra.

### keycheck

Checks whether a PEM or OpenSSH key is valid. For an encrypted key, give its password with `--password-file`. Needs the `crypto` extra.

### doctor and plugins

Both list the outside tools and Python packages that were found. `plugins` also lists the built-in analyzers. Neither installs anything.

### gui

Opens a window for choosing a file or folder, a mode and a results folder. Needs Python with Tk.

## Scan options

**Search**

| Option | Default | Purpose |
|---|---|---|
| `--quick` | off | Fast first look |
| `--deep` | off | Every check |
| `--budget SECONDS` | by mode | Fixed time limit. Without it, large files get more time |
| `--flag-prefix NAME` | any | Accept only flags with this exact prefix. Can be repeated |
| `--password-file FILE` | none | One known password for a ZIP or PDF, in a UTF-8 text file |
| `--disable LIST` | none | Skip these [analyzers](#analyzers) |

**Output**

| Option | Default | Purpose |
|---|---|---|
| `-o`, `--output FOLDER` | automatic | Results folder. It must not exist yet |
| `--flags-only` | off | Print only the list of flags |
| `--focus LIST` | all | Print only these kinds: `flags`, `credentials`, `keys`, `tokens`, `hashes`, `iocs`. The report still has everything |
| `--quiet` | off | Print only the summary, without findings or flags |
| `--redact` | off | Hide evidence text, names and paths in the reports |

**Outside tools, disks and memory**

| Option | Default | Purpose |
|---|---|---|
| `--tools LIST` | none | Also run these [tools](#outside-tools), separated by commas |
| `--tool-timeout SECONDS` | 20 | Time limit for each tool command |
| `--recover-deleted` | off | Recover deleted files from a disk image |
| `--max-recover NUMBER` | 100 | Most files to recover |
| `--disk-offset SECTOR` | 0 | Where the partition starts, for The Sleuth Kit |
| `--profile disk` | off | Turns on disk listing and `--recover-deleted` |
| `--profile memory-windows`, `memory-linux` | off | Examine a memory image with Volatility 3 |
| `--symbols FOLDER` | none | Local Volatility symbols. Can be repeated |

**Keys and tokens**

| Option | Purpose |
|---|---|
| `--jwt-key-file FILE`, `--jwt-algorithm NAME` | Check every JWT that is found. Give both |
| `--jwt-check-claims`, `--jwt-audience TEXT`, `--jwt-issuer TEXT` | Also check the contents of the JWTs |
| `--key-password-file FILE` | Password for encrypted private keys |

**Limits**

| Option | Default | Purpose |
|---|---:|---|
| `--max-files NUMBER` | 5,000 | Artifacts, including unpacked files |
| `--max-depth NUMBER` | 5 | Levels of files inside files |
| `--max-file-mb SIZE` | 64 | Part of each file held in memory. The rest is read from disk |
| `--max-child-mb SIZE` | none | Hard limit for one unpacked file |
| `--max-extracted-mb SIZE` | 2,048 or more | Everything unpacked, together. Grows to 20 times the input, up to 16,384, and never more than half of the free disk space |
| `--max-findings NUMBER` | 10,000 | Findings saved |
| `--max-decodes NUMBER` | 300 | Encoded pieces tried |
| `--max-sqlite-rows NUMBER` | 10,000 | Database rows read |
| `--audio-seconds SECONDS` | 120 | Length of audio examined |
| `--prefix-only` | off | Look only at the first `--max-file-mb` of each file. Can't be combined with `--tools` or disk recovery |

## Scan modes

| Mode | Time limit | Checks |
|---|---:|---|
| `--quick` | 30 s | File types, text, common encodings, archives, network captures, file structure |
| standard | 120 s | Adds image metadata and previews, and audio signals |
| `--deep` | 300 s | Adds pixel and audio sample bits, reversed data, escaped text, Base85, UDP clues, Morse code, damaged PNG rows, images inside PDFs, QR codes and OCR |

## Reading the output

```text
complete-with-warnings | 22 artifacts | 6 flag hits | 5 credential findings | 0.691s
F00029  A00016 +71  high  CTF{tcp_reassembled}
```

| Part | Meaning |
|---|---|
| `complete-with-warnings` | The scan finished, but something couldn't be checked. The report says what |
| `22 artifacts` | Files examined, including everything unpacked or decoded |
| `F00029` | Number of the finding |
| `A00016` | Artifact that holds it |
| `+71` | Byte offset in that artifact |
| `high` | Confidence. This is an estimate, not proof |

## Results folder

Without `-o`, the folder is named `forensick-case-` plus the date and time. Keep it outside the folder you scan, or the next scan will read it too.

| File | Contents |
|---|---|
| `report.html` | The report to open first. Findings link to their artifacts and parents |
| `report.json` | The full data, for scripts |
| `case.sqlite` | The same data as a database |
| `timeline.csv` | Events with a time, in UTC |
| `artifacts/` | Every file that was unpacked, decoded or rebuilt |

## Analyzers

Use these names with `--disable`.

| Name | Examines |
|---|---|
| `triage` | File type, randomness, and names that don't match the contents |
| `text` | Flags, passwords, keys, tokens, hashes, links and addresses |
| `decode` | Base64, Base32, Base85, hex, decimal codes, reversed data, whitespace messages |
| `archives` | ZIP, TAR, gzip, bzip2, xz, and files buried in other files |
| `advanced-archives` | 7z and RAR, with the `archives` extra |
| `images` | Image structure, metadata, lowest bits, damaged PNGs, QR codes and OCR |
| `network` | PCAP and PCAPNG packets, TCP streams, DNS and UDP |
| `documents` | PDF, SQLite and Office files |
| `audio` | DTMF, Morse code, spectrograms and sample bits |

If an analyzer fails on a damaged file, the error becomes a warning and the scan goes on.

## Outside tools

Names for `--tools`:

| Name | Used for |
|---|---|
| `exiftool` | Metadata |
| `binwalk` | Embedded files. It lists them and doesn't extract |
| `zsteg` | PNG and BMP steganography |
| `tshark` | PCAP and PCAPNG fields and TCP streams |
| `pdftotext` | PDF text |
| `olevba` | Office macros, without running them |
| `ffmpeg` | MP3, FLAC, OGG, M4A and other audio. Not in `--quick` mode |
| `mmls`, `fls`, `icat` | Disk images, from The Sleuth Kit |
| `volatility-windows`, `volatility-linux` | Memory images |

A tool that isn't installed gives a warning, and the scan goes on. See [how to install them](INSTALL.md#outside-tools).

Apart from `--tools`, only `--recover-deleted`, `--profile` and the RAR package can start an installed program.

## Flag matching

- A flag is a name, then text in curly brackets: `name{text}`.
- The name has 2 to 32 letters, digits or underscores and starts with a letter. The text has 1 to 256 characters.
- `--flag-prefix` is exact, including capitals. Leave out the bracket: `--flag-prefix picoCTF`.
- Without a prefix, CSS, LaTeX and program code that look like flags are listed as weak clues instead.
- Short unknown names in long binary files are ignored, because random data often matches them.
- Some pixel orders accept only a well-known prefix or one that you gave.

If you know the event's prefix, always give it.

## Examples

```bash
# Quick look, flags only
forensick challenge.zip --quick --flags-only

# Deep scan for two accepted prefixes
forensick evidence/ --deep --flag-prefix picoCTF --flag-prefix flag

# Image steganography with extra tools
forensick image.png --deep --tools zsteg,exiftool

# Network capture, showing only flags and passwords
forensick capture.pcapng --deep --focus flags,credentials

# Locked archive with a known password
forensick locked.zip --password-file pw.txt

# Deleted files on a disk image
forensick disk.img --deep --recover-deleted

# Windows memory image
forensick memory.raw --profile memory-windows --symbols symbols/ --budget 900

# First 8 MiB of a very large file
forensick large.bin --max-file-mb 8 --prefix-only

# Work with a saved scan
forensick flags case1 --json
forensick explain F00025 --case case1
forensick report --case case1 --format csv -o events.csv
```

## Exit status

| Code | Meaning |
|---:|---|
| 0 | The scan finished. It may have warnings, and it may have found nothing |
| 1 | A command or file error, such as a missing file |
| 2 | Wrong options, a stopped scan, or the time ran out. Partial results are saved |

## Limits

- **Time** is checked between steps, so a slow package can run a little over.
- **Images** are checked up to 4 million pixels with Pillow. Without it, only 8-bit RGB and RGBA PNGs up to 1 million pixels.
- **Large files** get 0.5, 1 or 2 more seconds per MiB in quick, standard and deep mode, up to 4 hours. Press Ctrl+C to stop early and keep the results so far.
- **Past the first 64 MiB** of a file, encoded text longer than 64 KiB on one line may be read only in part. Pictures, audio and documents are parsed in the first 64 MiB or by their own package.
- **After 300 encoded pieces** in one file, later ones are kept only if they hold a flag or a known file type.
- **Embedded files** are saved up to 16 per type, plus one for every MiB of the file, up to 1,500.
- **Packet captures** are read up to 2 million packets, 2,000 TCP directions and 128 MiB of TCP data.
- **7z and RAR** members over 16 MiB are skipped.
- **Not attempted:** password cracking, ROT, XOR, and running any file.

## Safety and privacy

| Risk | What forensick does |
|---|---|
| An archive that unpacks to a huge size | Stops at the size, file, depth and time limits, and uses at most half of the free disk space by default |
| Archive names such as `../../x` | Reads the contents, but saves them under its own name |
| Links that lead outside the folder | Doesn't follow them |
| A program planted next to the evidence | Starts tools only from the system's PATH, never from the current folder |
| File names written to act as commands | Uses no shell, and skips such names for `.bat` tools |
| Harmful text in a report | Escapes it in the HTML and CSV |
| Web links in the evidence | Never opens them |

- forensick isn't a sandbox. Use a virtual machine for files you don't trust, and don't open unpacked files outside it.
- `--redact` covers the reports only. The `artifacts` folder still holds the real data. Sizes and checksums stay visible.
- Before sharing a results folder, check every file in it.

## Troubleshooting

| Message or problem | Solution |
|---|---|
| `No flag candidates recorded` | Try `--deep` and read the warnings in the report |
| `Time budget exhausted; results are partial` | Scan again with a larger `--budget` |
| `Input must be an existing regular file/directory` | Check the path. Use quotes if it has spaces |
| `Cannot create a file when that file already exists`, or `File exists` | The results folder exists. Choose another name for `-o` |
| `Unknown tool adapter(s)` | Check the name in [Outside tools](#outside-tools) |
| `QR checks unavailable`, or a missing package | Install that [extra](INSTALL.md#optional-extras) |
| Too many false flags | Give the event's prefix with `--flag-prefix` |

The environment variable `FORENSICK_TESSDATA` sets the folder of an OCR model you already have.

## Development

Run the tests, scan deliberately damaged files, and rebuild `forensick.pyz`:

```bash
python3 -m unittest discover -s tests -v
python3 scripts/check_malformed.py
python3 scripts/build_release.py
```

Repeat the benchmark. This downloads 33 public challenge files, about 14 MB. Use a folder you can throw away, and never open the downloaded files:

```bash
python scripts/benchmark.py --download -o run-full
```

Add `--stdlib` to test without the extras, or `--only pages` for a single challenge. The scanner gets one file at a time and never sees the answers.
