# forensick 0.5.0 • Large files

Disk images, memory dumps, big archives and long captures now work without extra options. The tests are in `tests/test_large.py`.

## What changed

| Case | 0.4.1 | 0.5.0 |
|---|---|---|
| Archives and pictures hidden past the first 64 MiB of a file | Not opened | Found anywhere in the file |
| A file over 16 MiB inside a ZIP, TAR, gzip, bzip2 or xz | Skipped, or searched for plain flags only | Unpacked to disk and scanned fully |
| Mostly empty disk images in a ZIP | Rejected as suspicious | Unpacked, within the total size limit |
| Captures over 64 MiB or 100,000 packets | Cut off | Up to 2 million packets |
| Reversed text, decimal codes, Base85 and `\u00xx` escapes | First 2 MiB | Whole file |
| More than 300 encoded pieces | The rest ignored | The rest checked for flags and known file types |
| More than 10,000 findings | Later flags dropped | Flags, keys and archive findings still listed |
| Embedded files | 16 per type | 16 per type, plus one for every MiB |
| Time limit | Fixed | Grows with the size of the evidence |

Empty space and text are also scanned faster. In a terminal, a progress line appears every few seconds.

## Measured

All files were made for this test and filled with ordinary links, encoded text, ZIPs and pictures. Both versions used `--deep` and no other limits. Three scans ran at once on a laptop with 8 GB of memory, so one scan alone can be faster.

| File | 0.4.1 | 0.5.0 | Time | Memory |
|---|---:|---:|---:|---:|
| 300 MB disk image | 0 of 6 flags | 6 of 6 | 2 min 21 s | 90 MB |
| 58 MB ZIP holding a 200 MB image | 0 of 6 | 6 of 6 | 2 min 8 s | 93 MB |
| 110 MB capture with 150,001 packets | 0 of 1 | 1 of 1 | 52 s | 200 MB |
| 1.2 GB disk image | 0 of 6, out of time | 6 of 6 | about 11 min | 95 MB |

The 1.2 GB time comes from the run before the last change, which took 10 min 44 s. The final run found all six flags, but the laptop went into standby during it. A sleeping computer uses up the time limit, so keep it awake for long scans.

## Changed defaults

- `--max-child-mb` has no default now. Set it to get a hard limit for one unpacked file, as before.
- `--max-extracted-mb` is 2,048 or 20 times the input, whichever is larger. It stays under 16,384 and half of the free disk space.
- `--max-files` is 5,000 instead of 1,000.

Large evidence can therefore fill a results folder with gigabytes of unpacked files. Delete the folder when you are done.

## Known limits

- The public benchmark measured 0.4.0. It was **not** repeated.
- The largest file tested was 1.2 GB.
- This is a search, not a file system or memory parser. Files split into pieces on a disk, or compressed in memory, still need The Sleuth Kit, Autopsy or Volatility.
- The other limits are listed in the [manual](MANUAL.md#limits).
