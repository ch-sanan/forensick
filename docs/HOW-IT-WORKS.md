# How forensick works

[Back to the README](../README.md)

1. [The main idea](#1-the-main-idea)
2. [Following one flag](#2-following-one-flag)
3. [What happens to each file](#3-what-happens-to-each-file)
4. [The analyzers](#4-the-analyzers)
5. [Keeping false flags out](#5-keeping-false-flags-out)
6. [Staying safe](#6-staying-safe)
7. [The code](#7-the-code)

## 1. The main idea

CTF flags are often hidden in layers: a ZIP behind a picture, with encoded text inside. forensick treats every layer as a new file. It calls each one an **artifact**.

```mermaid
flowchart TB
    I["Your file or folder"] --> Q["Waiting list"]
    Q --> P["Take the next artifact"]
    P --> A["Analyze it"]
    A --> N{"New data inside?"}
    N -->|"yes"| S["Save it as a new artifact<br/>and remember its parent"]
    S --> Q
    N -->|"no"| M{"Anything left<br/>on the list?"}
    M -->|"yes"| P
    M -->|"no, or time is up"| R["Write the report"]
```

The oldest artifact always goes first, so your own files are checked before anything that came out of them.

## 2. Following one flag

This is a real trail from the demo. The flag `CTF{follow_the_evidence}` is hidden under three layers in `holiday.png`:

```mermaid
flowchart TB
    A["holiday.png<br/>an ordinary picture"] -->|"a ZIP follows the end of the picture"| B["message.txt"]
    B -->|"Base64"| C["Decoded once"]
    C -->|"Base64 again"| D["Decoded twice"]
    D --> E["CTF{follow_the_evidence}"]
```

The other demo flags are hidden like this:

| File | How the flag is hidden |
|---|---|
| `note.txt` | Base64 |
| `pixels.png` | Lowest bits of the pixels |
| `reverse.txt` | Written backwards |
| `traffic.pcap` | Split over network packets in the wrong order |
| `unicode.bin` | UTF-16 text |

## 3. What happens to each file

```mermaid
flowchart TB
    A["Artifact"] --> B["Read it and make a SHA-256 checksum"]
    B --> C["Work out the type from its first bytes,<br/>not from its name"]
    C --> D{"Same contents<br/>seen before?"}
    D -->|"yes"| E["Link it to the first copy"]
    D -->|"no"| F["Run each analyzer that fits"]
    F --> G{"Chosen with --tools?"}
    G -->|"yes"| H["Run the outside tool too"]
    G -->|"no"| I["Next artifact"]
    H --> I
```

If an analyzer fails on a damaged file, the error becomes a warning in the report and the scan goes on.

Files over 64 MiB aren't loaded whole. The first part is analyzed fully, and the rest is still read in pieces for its checksum and any flags.

## 4. The analyzers

They run in this order on every artifact they understand:

| Analyzer | Job |
|---|---|
| `triage` | File type, randomness, and names that don't match the contents |
| `text` | Flags, passwords, keys, tokens, hashes, links and addresses |
| `decode` | Base64, Base32, Base85, hex, decimal codes, reversed data, whitespace messages |
| `archives` | ZIP, TAR, gzip, bzip2, xz, and files buried in other files |
| `advanced-archives` | 7z and RAR, with the extra packages |
| `images` | Picture structure, metadata, lowest bits, damaged PNGs, OCR and QR codes |
| `network` | Packets, TCP streams, DNS and UDP clues |
| `documents` | PDF, SQLite and Office files |
| `audio` | Phone tones, Morse code and spectrograms |

**Lowest bits.** Each pixel has red, green and blue values. Changing the last bit of a value can't be seen, so it can carry a message. forensick collects those bits in several orders, because different hiding tools use different ones:

```mermaid
flowchart TB
    P["Pixels"] --> A["Take the lowest bits"]
    A --> B["Row by row or column by column"]
    B --> C["Different colour orders:<br/>RGB, BGR, RGBA, one colour"]
    C --> D["First or last bit first"]
    D --> E{"Does a flag appear?"}
    E -->|"yes"| F["Save the data and report it"]
    E -->|"no"| G["Try the next order"]
```

**Network captures.** Packets can arrive late, twice or in the wrong order. forensick sorts the pieces of each TCP connection by their sequence numbers, joins them, and scans the result like any other file.

## 5. Keeping false flags out

A flag looks like `name{text}`. So do CSS rules, LaTeX commands and program code.

```mermaid
flowchart TB
    A["Text that looks like name{...}"] --> B{"Known prefix, or one<br/>you gave it?"}
    B -->|"yes"| F["Listed as a flag"]
    B -->|"no"| C{"Looks like CSS, LaTeX<br/>or program code?"}
    C -->|"yes"| D["Kept in the report<br/>as a weak clue"]
    C -->|"no"| E{"Short, odd prefix in<br/>a long binary file?"}
    E -->|"yes"| X["Left out"]
    E -->|"no"| F
```

If you give a prefix with `--flag-prefix`, only flags with that prefix are accepted.

## 6. Staying safe

Challenge files can be hostile, so forensick follows these rules:

| Danger | What forensick does |
|---|---|
| A ZIP that unpacks to a huge size | Stops at fixed limits for size, number of files and depth |
| An archive with names like `../../x` | Reads the contents, but saves them under its own safe name |
| A shortcut that points outside the folder | Doesn't follow it |
| A program planted next to the evidence | Only starts tools from the system's PATH, never from the current folder |
| A file name written to act as a command | Never uses a shell, and skips such names for `.bat` tools |
| A report with harmful text in it | Escapes everything before writing the HTML and CSV |
| Links in the evidence | Never opened |

It is still not a sandbox. Use a virtual machine for files you don't trust.

## 7. The code

```mermaid
flowchart TB
    CLI["cli.py<br/>commands and options"] --> CORE["core.py<br/>waiting list, limits, findings"]
    GUI["desktop.py<br/>the window"] --> CLI
    CORE --> AN["analyzers/<br/>one file per kind of evidence"]
    CORE --> EXT["external.py<br/>outside tools"]
    CORE --> REC["recovery.py<br/>deleted files"]
    CLI --> REP["reports.py<br/>HTML, JSON, CSV, SQLite"]
```

| File | What it does |
|---|---|
| `cli.py` | Reads the command line and starts the right job |
| `core.py` | Runs the scan: the waiting list, limits, parents and findings |
| `models.py` | The settings, artifact and finding records |
| `reports.py` | Writes the reports, hides private data, and explains a finding |
| `external.py` | Finds outside tools and runs them with a time limit |
| `recovery.py` | Recovers deleted files from FAT disk images |
| `streaming.py` | Searches the rest of very large files |
| `sqlite_snapshot.py` | Copies a database before opening it, so the original isn't touched |
| `crypto.py`, `hashes.py` | Key and JWT checks, and hash types |
| `desktop.py` | The window |
| `util.py` | File types and safe names |
| `analyzers/carving.py` | Finds where files inside other files end, and reads damaged ones |
| `analyzers/vision.py` | QR codes and OCR |
| other files in `analyzers/` | See [The analyzers](#4-the-analyzers) |
