# forensick 0.4.1 • Fixes

This release fixes problems found while reviewing 0.4.0. Each entry has a regression test in `tests/test_fixes.py`, and those tests fail on 0.4.0.

## Security

- **A program beside the evidence could run.** On Windows the tool lookup searched the current folder first. Starting a scan from a challenge folder with `--tools`, `--recover-deleted` or `--profile` could start a planted `exiftool.exe`. Tools are now taken only from absolute PATH folders. Windows is also told to skip the current folder for libraries that start programs by name, such as rarfile.
- **A file name could run a command.** Some tools are installed as `.bat` files, for example zsteg. Windows passes those through its command interpreter, so an evidence file named `a&command&b.png` ran `command`. Such paths are now skipped for batch tools, with a warning.
- **The desktop worker** no longer imports Python modules from the folder it was opened in when installed from the wheel.

## Evidence that was missed

| Case | 0.4.0 | 0.4.1 |
|---|---|---|
| Two ZIPs joined together | Read the last one, no warning | Reads both and reports the unlisted members |
| ZIP without its directory | Nothing | Reads members from their local headers |
| ZIP falsely marked as encrypted | Reported as locked | Read when the checksum of the plain data matches |
| ZIP or TAR member with an unsafe name such as `../x` | Skipped | Content is analyzed under a generated name. The unsafe path is never used |
| TAR that ends with a ZIP | Only the ZIP was read | Reads all members |
| Gzip that is cut short, damaged, or followed by other data | Nothing | Keeps the readable part and analyzes what follows |
| Cut-off bzip2 and xz | Nothing | Keeps the readable part |
| Many embedded files | Stopped after 16 in total, without saying so | 16 per type, with a warning. An embedded ZIP counts once |
| Embedded file far from the end of a large file | Skipped or unreadable | Saved up to its real end |
| Base64, Base32 or hex wrapped over several lines | Decoded line by line | Joined first |
| Base64 or hex over 32 KB on one line | Nothing | Decoded |
| Hex with separators, decimal byte lists, Base85 | Nothing | Decoded. Decimal and Base85 need a flag in the result. Base85 needs deep mode |
| Pixel bits in BGR, RGBA, BGRA or BMP file order | Nothing | Checked in deep mode. Needs a familiar or supplied prefix |
| PNG with a damaged signature | Nothing | Repaired in a separate copy |

## False alarms

CSS rules, LaTeX commands and program blocks no longer appear in the flag list. They stay in the report as low-confidence clues, so nothing is hidden. Familiar prefixes and prefixes given with `--flag-prefix` are never filtered.

## Known limits

- The public benchmark in `benchmark.html` measured 0.4.0. It was **not** repeated for 0.4.1.
- ROT13 and XOR searches are still left out on purpose. Bare zlib streams inside other files are not decompressed.
- 7z and RAR members with unsafe names are still skipped.
- This release was tested on Windows with Python 3.14 only. See `validation.txt`.
