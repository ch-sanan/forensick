# Benchmark results

[README](../README.md) · [Manual](MANUAL.md)

These results are for **version 0.4.0**. The benchmark wasn't repeated since, so don't quote them as a score of a later version.

- [Summary](#summary)
- [How to read this](#how-to-read-this)
- [Every challenge](#every-challenge)
- [How it was measured](#how-it-was-measured)
- [Tests of 0.5.0](#tests-of-050)
- [Tests of 0.4.1](#tests-of-041)
- [Other files](#other-files)

## Summary

33 public forensics challenges. A challenge counts only if forensick returned exactly the published flag.

| Group | Challenges | 0.3.0 | 0.4.0 with extras | 0.4.0 plain Python |
|---|---:|---:|---:|---:|
| Initial set | 17 | 4 | 14 | 8 |
| Second round | 8 | 0 | 5 | 2 |
| Held out | 8 | 2 | 2 | 2 |
| **All** | **33** | **6** | **21** | **12** |

## How to read this

- **The first two groups flatter the tool.** Those 25 challenges were used to find and fix its weak spots, so a better score there was expected.
- **The held-out group is the fair test.** It was kept aside until the end, and 0.4.0 found the same 2 of 8 as 0.3.0. There is no evidence that it solves more unseen challenges.
- **Two answers needed judgement.** In "beep-boop-robot" the flag was in Morse code, and forensick guessed the brackets. For "shark on wire 2" the copy of the answer had a typing error, so two other sources were used. Without either one, the score is 20.

## Every challenge

| Event | Challenge | 0.3.0 | With extras | Plain Python | What happened in 0.4.0 |
|---|---|---|---|---|---|
| picoCTF 2019 | Glory of the Garden | Yes | Yes | Yes | Raw JPEG bytes. The original scanner also emitted many binary lookalikes. |
| picoCTF 2019 | So Meta | Yes | Yes | Yes | Flag in the PNG metadata. Duplicate carving previously expanded this case to 170 artifacts. |
| picoCTF 2019 | What Lies Within | Yes | Yes | Yes | RGB least significant bits, read most significant bit first. |
| picoCTF 2019 | WhitePages | No | Yes | Yes | Two kinds of whitespace encoded binary text. |
| picoCTF 2019 | extensions | No | Yes | No | OCR read text from a PNG disguised as a text file. |
| picoCTF 2019 | unzip | No | No | No | The ZIP opened. The image contained handwriting without a complete flag wrapper. |
| picoCTF 2019 | shark on wire 1 | No | Yes | Yes | Short UDP payloads in capture order. One other flow contains a decoy. |
| picoCTF 2019 | shark on wire 2 | No | Yes | Yes | UDP source port values. Two independent references correct a typo in the mirror. |
| picoCTF 2019 | Mr-Worldwide | No | No | No | The scan exported 12 coordinate pairs. It did not turn locations into initials. |
| UTCTF 2021 | Doubly Deleted Data | No | Yes | Yes | The exact flag was second, after a decoy. The scan searched the first 256 MiB of the decompressed disk and did not verify the complete stream. |
| UTCTF 2021 | SHIFT | No | Yes | No | Row alignment followed by OCR. Trimming a space next to the opening brace recovered the exact text. |
| UTCTF 2021 | Sandwiched | No | Yes | No | Reassembled an interrupted JPEG by excluding PDF segments, then read a colored line. |
| UTCTF 2024 | Contracts | No | Yes | No | Extracted an image from a PDF. A second OCR pass and space removal recovered the answer. |
| UTCTF 2024 | Gibberish | No | No | No | Unsupported USB capture link type 249. No complete candidate. |
| UTCTF 2025 | Streamified | No | Yes | No | Converted the square bit grid into an image and read the QR code. |
| DownUnderCTF 2021 | How to pronounce GIF | No | Yes | No | Interleaved GIF strips yielded QR fragments. Two Base64 fragments combined into a complete candidate. No links were opened. |
| DownUnderCTF 2021 | Retro | Yes | Yes | Yes | Raw bytes. The large image exceeded the pixel analysis limit. |
| TJCTF 2022 | cool-school | No | No | No | Neither text nor the tested pixel orders produced a complete flag. |
| TJCTF 2022 | fake-geoguessr | No | Yes | Yes | Joined a JPEG metadata fragment and a separate comment. |
| TJCTF 2022 | sneaker-zipper | No | Yes | Yes | The ZIP directory entry itself contained data. |
| TJCTF 2022 | spongebob | No | No | No | Recovered 233 extra image rows. Text in them still needs human review. |
| TJCTF 2023 | beep-boop-robot | No | Yes | No | Audio timings yielded Morse text. The scanner inferred braces from the announced prefix. Counted separately as an inferred format. |
| TJCTF 2023 | miniscule | No | Yes | No | Recovered Zstandard-compressed PNG rows using Python 3.14, then read the image with OCR. |
| TJCTF 2023 | neofeudalism | No | Yes | No | Column-major red-channel low bits, least significant bit first. |
| TJCTF 2023 | nothing-to-see | No | No | No | Found the appended archive but could not read its locked member. |
| TJCTF 2024 | conversations | Yes | Yes | Yes | The answer was present directly in the capture bytes. |
| TJCTF 2024 | minisculest | No | No | No | Inconsistent PNG scanlines. No reliable reconstruction. |
| TJCTF 2024 | pals | No | No | No | No complete flag from the palette image. |
| TJCTF 2024 | purified | No | No | No | The QOI image format is unsupported. |
| TJCTF 2025 | deep-layers | No | No | No | Detected an appended ZIP. An inner member remained unreadable. |
| TJCTF 2025 | hidden-message | Yes | Yes | Yes | RGB low bits in raster order. |
| TJCTF 2025 | packet-palette | No | No | No | The scan found a damaged PNG signature in the capture but could not reconstruct a complete flag. |
| TJCTF 2025 | quant | No | No | No | The JPEG checks produced no complete candidate. |

## How it was measured

- Every scan used `--deep --budget 60 --flags-only`, without a flag prefix or password.
- The scanner got one challenge file at a time. Answers and write-ups were kept away from it.
- Answers were compared by their SHA-256 checksum, and no flags are stored in this repository.
- It ran on Windows with Python 3.14.0. The versions of the extra packages are in `benchmark.html`.

You can repeat it with the [benchmark script](MANUAL.md#development).

## Tests of 0.5.0

| Check | Result |
|---|---|
| Automatic tests | 126 run: 116 passed, 10 skipped, none failed |
| Four large files made for the test, up to 1.2 GB | 19 of 19 flags. 0.4.1 found none of them ([details](changes-0.5.0.md#measured)) |
| About 21,000 damaged files given to the file readers, and 600 to full deep scans | No crash or endless loop. Evidence files unchanged |

The same features as for 0.4.1 haven't been tested, because they need extra packages or Linux.

## Tests of 0.4.1

| Check | Result |
|---|---|
| Automatic tests | 109 run: 99 passed, 10 skipped, none failed |
| The new tests for the fixes, run on 0.4.0 | They fail there, as they should |
| About 34,000 damaged files given to the new file readers | One endless loop found and fixed |
| 450 more damaged files given to full deep scans | Evidence files unchanged |

The skipped tests need extra packages or Linux. For 0.4.1, the OCR, QR, PDF, 7z and RAR features, the window, Linux and macOS haven't been tested. See [validation.txt](validation.txt).

## Other files

| File | Contents |
|---|---|
| [results.csv](results.csv) | All benchmark numbers |
| [cases.json](cases.json) | Where each challenge file comes from, with its checksum |
| [benchmark.html](benchmark.html) | The benchmark as a web page. Download it to view it |
| [changes-0.5.0.md](changes-0.5.0.md) | Everything changed in 0.5.0 |
| [tests-0.5.0.txt](tests-0.5.0.txt) | Full test log of 0.5.0 |
| [changes-0.4.1.md](changes-0.4.1.md) | Everything fixed in 0.4.1 |
| [review-0.3.md](review-0.3.md) | The earlier review of 0.3.0 |
| [tests-0.4.1.txt](tests-0.4.1.txt) | Full test log of 0.4.1 |
| [tests-3.14.txt](tests-3.14.txt), [tests-3.12.txt](tests-3.12.txt), [replay.txt](replay.txt) | Logs of 0.4.0 |
