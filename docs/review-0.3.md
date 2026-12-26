# forensick 0.3.0 • Review and validation

This release is a separate build of the supplied 0.2.0 project. The original ZIP remains intact. The review covered the Python source, CLI, packaging, evidence processing, archive and media readers, network capture logic, recovery, external adapters and report generation. Tests used synthetic local fixtures. They measure specific behaviors, not a general challenge solve rate.

## Reproduced problems and fixes

| Priority | What went wrong | What changed and how it was checked |
|---|---|---|
| High | With redaction enabled, an embedded URL password and a flag in a filename remained visible. | Reports suppress evidence-derived values, details, labels, paths, preview references, command arguments and detailed warning text. A test searched HTML, JSON, CSV and SQLite bytes for a unique marker. |
| High | Two distinct files of equal length with identical inspected prefixes were classified as duplicates. | Only a full-file hash qualifies. Partial scans skip full-file archive, document and audio readers. The regression uses files ending in different bytes. |
| High | Equal-content ZIP members and empty entries vanished from the inventory. One of three remained in a test archive. | All three now have individual records. The content cache links duplicates. Filenames are checked before duplicate analysis stops. Matching main SQLite files are processed separately in case their WAL files differ. |
| High | Raw and streamed scans reported the same offset twice. A different occurrence of the same flag could disappear. | The byte offset is part of the finding identity. Overlap hits merge, distinct offsets remain, and the flag index groups their references. |
| Medium | A custom prefix matched inside another identifier. An extra UTF-16 interpretation turned a valid CTF prefix into TF. | Prefixes require a left boundary. Overlapping shifted UTF-16 interpretations favor the longer span. Both byte orders are tested. |
| Medium | Base64 after an equals sign and compressed PNG international text were missed. | The decoder accepts assignment syntax. PNG iTXt is parsed with bounded decompression. A damaged preceding zTXt chunk now yields a warning and the next chunk is still read. |
| Medium | A damaged ZIP signature with no directory silently passed. | The scan records a missing-directory warning. Member failures stay local to the affected entry. |
| Medium | PCAPNG files only received a suggestion to use TShark. | The native reader validates block lengths, respects byte order and timestamp units, and separates flows by section and interface. Tests include out-of-order TCP, both endiannesses, missing timestamps and corrupt blocks. |
| Medium | The media path could start FFmpeg even during an ordinary quick scan. | Conversion now requires explicit selection and standard or deep mode. A mock verifies the default starts no converter. A real MP3 test recovered the synthetic DTMF sequence. |
| Medium | Very short scan budgets intermittently finished as complete under Python 3.12 on Windows. | The local monotonic clock advanced in 15.625 ms steps. Budget accounting now uses perf_counter across the scanner and adapters. The repeat run passed. |

## Other changes

- The desktop picker runs analysis in a worker process. The CLI accepts a path directly and can list distinct flag values with evidence IDs from a saved case.
- Deep mode adds reverse-byte text, escaped ASCII and alpha-channel checks. The built-in PNG reader handles all five PNG row filters within its supported layout. A test disables site packages and checks extraction.
- SQLite analysis disables trusted schema processing and skips virtual tables and views. WAL analysis still uses a temporary copy. The regression compares original database and WAL bytes and checks that no shared-memory file appears beside them.
- The new portable build preserves CLI error exit codes. Report exports use exclusive creation. The HTML shortlist links to findings. Evidence text is escaped, spreadsheet formula prefixes receive protection and preview URLs are limited to generated preview names.

## Compatibility and scope

The command and import package are `forensick`. The distribution is `forensick-ctf`. New JSON reports use schema 2 and `forensick_version`. The original MIT notice remains in LICENSE. The reader can use structurally compatible older JSON reports, but old reports retain their original privacy behavior. Regenerate reports from the evidence when redaction matters.

This build focuses on offline forensic inspection. It omits the legacy hash wordlist command, automated archive-password discovery and retries, and automatic ROT/XOR searches. Use a single known password for supported archives and PDFs. Hash identification, evidence hashing, supplied-key JWT verification and key parsing remain available. The synthetic demo and tests are adapted to this scope. The old distribution files and stale reports are excluded.

## Test record

| Environment | Passed | Skipped | Failed |
|---|---:|---:|---:|
| Windows, Python 3.14.0, optional libraries and FFmpeg 9.0.2 | 65 | 1 | 0 |
| Windows, Python 3.12.14, reduced optional libraries and FFmpeg | 58 | 8 | 0 |

The suite contains 40 retained or adapted checks and 26 new regression checks. Both runs skipped the POSIX-only symlink test. The 3.12 run also skipped optional JWT, 7z, AES ZIP and RAR cases. Both logs are in `docs`. The test runner used ordinary workspace scratch folders because Windows restricted access to the sandbox's private temporary directories. The release uses Python's standard temporary-directory APIs.

- **Malformed evidence**. A fixed seed produced 240 inputs across 12 signature classes. All source hashes matched before and after. The scan saved its reports, produced 220 warnings and stayed inside the configured derived-byte budget. The test covers small malformed files only.
- **Packaged application**. Deep scans of the seven demo inputs recovered six unique candidates both with optional dependencies and with Python site packages disabled. The full run analyzed 22 artifacts with no warnings. The reduced run warned about unavailable media features. The installed wheel command listed all six candidates.
- **Desktop**. A hidden Tk test invoked folder selection, output selection, scan and report controls. Dialog answers were supplied programmatically and the browser call was intercepted. The standard scan returned four candidates and a local report URL. The layout and native file dialogs were not manually reviewed.
- **Versions used in the extended run**. Pillow 13.0.0, NumPy 2.5.5, Matplotlib 3.11.2, pypdf 7.4.2, pyzipper 0.4.0, py7zr 1.1.5, rarfile 4.5, PyJWT 2.15.1 and cryptography 51.0.1. These were installed only in a temporary test environment. Optional tools are not bundled.

## Remaining limits

1. **Resource isolation**. Time checks are cooperative. External tools and parser libraries can allocate memory before limits take effect. ZIP directory parsing and PDF decoding are examples. Preview and report files are outside the derived-artifact byte counter. Use a disposable environment for untrusted samples.
2. **Capture coverage**. Support covers classic PCAP and common PCAPNG packet blocks, TCP direction reassembly and DNS questions. IP fragment reassembly, IPv6 extension chains, TCP sequence wrap and connection reuse remain incomplete. Only the buffered region receives structured capture parsing. Raw strings can appear without a reconstructed flow.
3. **Recovery and interpretation**. Contiguous FAT recovery is a hypothesis. Signature carving can include unrelated trailing bytes. Candidate flags and decoded strings require human verification. A duplicate content record can point to another artifact for analysis, and identical derived transformations may share one retained child.
4. **Privacy**. Redacted reports deliberately sacrifice warning detail and timelines. Content hashes and sizes remain visible. The extracted files, generated previews, input directory, shell history and third-party diagnostics can contain secrets. Inspect individual files before sharing.
5. **Validation gaps**. No live memory image, full forensic disk corpus, Linux or macOS session, compressed RAR backend, Volatility, Sleuth Kit or other third-party adapters besides FFmpeg were exercised end to end. Stored RAR and a synthetic FAT16 volume were tested. This was a functional review and regression pass, not an exhaustive security assessment.
