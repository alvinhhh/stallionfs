# Native image workloads on macOS

These tests compare StallionFS [a708e110d616](https://github.com/alvinhhh/stallionfs/commit/a708e110d6163b12bc7786b3af5092a1b71c91bb) with [f9152ab4f51c](https://github.com/alvinhhh/stallionfs/commit/f9152ab4f51cc777667e8e9f620e9563c77c4efb) on 3 hosted macOS runners. Each machine ran the same 24 offline workloads with ten measured pairs per workload. The results cover the C image API and native importer. Mounted FSKit requests, installed command startup, network transfers and comparisons with other filesystems are outside this measurement.

The source tree contains 222 files and 232 entries below the root. The database has 8,077,312 bytes. The update changes 9 pages. The input tree and both database hashes match across all reports.

* **Sparse import** ran 767.30–823.70× faster. Local positional reads fell from 5,369,228,093 to 325,349 bytes on macOS 15.8.3 arm64. Total tracked I/O fell by 99.993%. The importer walks data ranges, checks their positions again and verifies the allocated zero page. Most of these disks consist of holes.
* **Directory operations** improved by 31.98–40.52× for repeated lookups and 29.02–37.84× for enumeration with metadata. The wide import improved by 20.40–25.83×. The 257-file case improved by 8.29–10.29× and used 16 KiB of tracked importer heap, down from 48 KiB. Each source directory is now enumerated once per pass.
* **Database resave** grew the image by 20,480 bytes, down from 8,642,560. Saving the edited copy grew it by 196,608 bytes. An unchanged save still commits a timestamp update.
* **Resource fork import** improved by 1.75–2.36×. Peak worker memory went from 70.23 to 6.22 MiB on macOS 15.8.3 arm64. The importer used a 64 KiB source window in place of a whole-value allocation. Positive-size attribute reads rose from 4 to 4,104.

## Results across workloads

The first table shows speedups and how often the candidate used less elapsed or CPU time. Elapsed and CPU use the paired ratios. Other metrics compare medians. Growth, allocation and writes count only mutations and imports. Tracked I/O adds positional reads, writes and attribute payloads. A metadata operation and a large import each count once.

| Runner | Median elapsed speedup | Median CPU speedup | Faster pairs | Pairs using less CPU |
| --- | ---: | ---: | ---: | ---: |
| macOS 15.8.3 arm64 | 6.45× | 7.09× | 239 / 240 | 240 / 240 |
| macOS 27.0.1 arm64 | 6.35× | 6.83× | 240 / 240 | 240 / 240 |
| macOS 26.7.3 x86_64 | 3.36× | 4.69× | 239 / 240 | 240 / 240 |

These two medians weight the workload ratios equally. They do not predict a combined application workload. The counts below are **lower / equal / higher** for the candidate.

| Metric | macOS 15.8.3 arm64 | macOS 27.0.1 arm64 | macOS 26.7.3 x86_64 |
| --- | ---: | ---: | ---: |
| Elapsed time | 24 / 0 / 0 | 24 / 0 / 0 | 24 / 0 / 0 |
| CPU time | 24 / 0 / 0 | 24 / 0 / 0 | 24 / 0 / 0 |
| Peak RSS | 18 / 1 / 5 | 12 / 1 / 11 | 15 / 0 / 9 |
| Image growth | 16 / 2 / 0 | 16 / 2 / 0 | 16 / 2 / 0 |
| Disk allocation | 16 / 2 / 0 | 16 / 2 / 0 | 16 / 2 / 0 |
| Bytes read | 13 / 8 / 3 | 13 / 8 / 3 | 13 / 8 / 3 |
| Bytes written | 16 / 2 / 0 | 16 / 2 / 0 | 16 / 2 / 0 |
| Tracked I/O bytes | 16 / 7 / 1 | 16 / 7 / 1 | 16 / 7 / 1 |

## Elapsed and CPU ratios

Each column gives elapsed speedup followed by CPU speedup. Values below 1× are regressions. See the absolute medians for individual times and win counts.

| Workload | macOS 15.8.3 arm64 | macOS 27.0.1 arm64 | macOS 26.7.3 x86_64 |
| --- | ---: | ---: | ---: |
| `tree` | 38.06× / 38.67× | 40.52× / 40.47× | 31.98× / 31.98× |
| `browse` | 34.64× / 34.29× | 37.84× / 37.76× | 29.02× / 29.00× |
| `random` | 6.54× / 6.54× | 6.30× / 6.30× | 3.25× / 3.25× |
| `sequential` | 6.36× / 6.36× | 6.41× / 6.39× | 3.09× / 3.09× |
| `sparse` | 26.02× / 26.04× | 25.97× / 25.88× | 25.39× / 25.38× |
| `export` | 1.51× / 1.68× | 1.49× / 1.69× | 1.18× / 1.36× |
| `initialize` | 3.40× / 3.98× | 3.54× / 4.14× | 3.47× / 3.89× |
| `resave` | 4.22× / 9.73× | 4.80× / 7.26× | 3.16× / 5.16× |
| `update` | 4.33× / 6.64× | 4.23× / 6.21× | 2.85× / 4.50× |
| `verify` | 3.20× / 3.20× | 3.34× / 3.34× | 1.92× / 1.92× |
| `fork_resave` | 1.66× / 3.17× | 1.82× / 3.47× | 1.71× / 2.66× |
| `fork_edit` | 1.60× / 3.06× | 1.76× / 3.27× | 1.63× / 2.58× |
| `fork_tail` | 1.56× / 2.75× | 1.59× / 2.86× | 1.50× / 2.28× |
| `fork_replace` | 1.28× / 1.73× | 1.36× / 1.78× | 1.15× / 1.37× |
| `checkout` | 6.92× / 7.72× | 6.70× / 7.42× | 4.41× / 4.89× |
| `mixed` | 6.67× / 7.54× | 6.92× / 7.72× | 4.41× / 4.88× |
| `wide` | 25.47× / 26.42× | 25.83× / 27.07× | 20.40× / 20.89× |
| `boundary` | 10.29× / 11.28× | 10.22× / 11.95× | 8.29× / 8.91× |
| `linked` | 9.57× / 10.08× | 8.67× / 9.00× | 6.23× / 6.40× |
| `sparse_import` | 823.70× / 2,454.29× | 815.20× / 1,759.50× | 767.30× / 2,274.82× |
| `resource_fork` | 2.36× / 2.53× | 2.32× / 2.53× | 1.75× / 1.88× |
| `tags` | 3.98× / 4.39× | 3.81× / 4.15× | 3.15× / 3.44× |
| `vendored` | 10.57× / 11.35× | 10.06× / 10.83× | 7.92× / 8.36× |
| `allocated` | 24.77× / 32.93× | 25.98× / 34.00× | 16.79× / 30.98× |

## Tradeoffs

A first export and a whole-fork replacement still write the entire payload. An attempted fork edit can read extra blocks before the bounded comparison switches to rebuilding the index. The late nine-block edit reuses the authenticated prefix. On each runner the one-byte edit read an extra 12 KiB, the late edit read an extra 64 KiB and the full replacement read an extra 72 KiB. Whole-fork replacement increased tracked I/O by 3.3% on macOS 15.8.3 arm64.

Peak RSS includes the entire process. The narrower heap measurement counts live bytes requested through the importer's allocator, excluding the image core, library allocations and stack. Packing directory names requires temporary overlap while the text pool grows. The largest pool can stay allocated through subsequent directories.

| Runner | Largest RSS increase | Resource fork inventory CPU ms | Resource fork total CPU ms | Whole-fork replacement wins |
| --- | ---: | ---: | ---: | ---: |
| macOS 15.8.3 arm64 | 80.0 KiB (`fork_tail`) | 92.01 → 69.77 | 1,165.23 → 443.00 | 10/10 |
| macOS 27.0.1 arm64 | 144.0 KiB (`fork_tail`) | 94.14 → 77.16 | 1,182.96 → 463.29 | 10/10 |
| macOS 26.7.3 x86_64 | 120.0 KiB (`fork_tail`) | 61.86 → 63.16 | 2,383.02 → 1,251.57 | 10/10 |

A small speedup with few wins can reflect host variability. The workflow's regression floors detect sustained losses and do not establish statistical significance.

The sparse input had the same logical contents on every machine. The host filesystems reported different amounts of mapped data, including the explicitly written zero page. Both sides of each pair used the same mapping. A mostly allocated disk cannot skip as much work.

| Runner | Mapped source bytes | Sparse import ms | CPU ms | Tracked I/O bytes |
| --- | ---: | ---: | ---: | ---: |
| macOS 15.8.3 arm64 | 32,791 | 11,073.07 → 13.90 | 10,742.64 → 4.37 | 5,369,413,557 → 381,477 |
| macOS 27.0.1 arm64 | 32,791 | 10,576.63 → 13.63 | 10,487.70 → 6.22 | 5,369,413,557 → 381,477 |
| macOS 26.7.3 x86_64 | 8,215 | 12,529.28 → 15.91 | 12,505.28 → 5.32 | 5,369,265,333 → 291,365 |

The next two tables give medians for macOS 15.8.3 arm64. The raw reports include each machine's counters.

| Import | Peak importer heap in bytes | Logical scratch bytes | Final image bytes |
| --- | ---: | ---: | ---: |
| `checkout` | 24,576 → 12,288 | 113,529 → 113,528 | 26,894,336 → 9,609,216 |
| `boundary` | 49,152 → 16,384 | 121,777 → 121,776 | 12,943,360 → 311,296 |
| `wide` | 393,216 → 262,144 | 999,897 → 999,896 | 207,200,256 → 19,034,112 |
| `linked` | 24,576 → 6,144 | 186,841 → 186,840 | 19,046,400 → 1,011,712 |
| `resource_fork` | 67,109,399 → 65,792 | 67,109,908 → 67,109,908 | 68,653,056 → 68,603,904 |
| `sparse_import` | 512 → 256 | 1,465 → 1,464 | 176,128 → 49,152 |
| `allocated` | 512 → 256 | 961 → 960 | 35,737,600 → 790,528 |
| `vendored` | 49,152 → 24,576 | 186,841 → 186,840 | 36,909,056 → 1,077,248 |

| Fork operation | Read bytes | Write bytes | Image growth in bytes |
| --- | ---: | ---: | ---: |
| `fork_resave` | 1,134,592 → 1,134,592 | 1,097,728 → 20,480 | 1,093,632 → 16,384 |
| `fork_edit` | 1,134,592 → 1,146,880 | 1,097,728 → 32,768 | 1,093,632 → 28,672 |
| `fork_tail` | 1,134,592 → 1,200,128 | 1,097,728 → 86,016 | 1,093,632 → 81,920 |
| `fork_replace` | 1,134,592 → 1,208,320 | 1,097,728 → 1,097,728 | 1,093,632 → 1,093,632 |

## Changes over successive runs

Earlier macOS 15 arm64 jobs measured 23 workloads each. The last job adds the 257-file boundary case and checks exact extended attribute counters. Every ratio below uses a fresh baseline from its own job. Each job had a separate host allocation, so small differences across rows may be noise.

| Job and revision | Lookup ratio | List ratio | Checkout reads | Wide reads | Wide importer heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| [3c5a45fb8d](https://github.com/alvinhhh/stallionfs/actions/runs/49034468548/job/150825926705) | 21.81× | 24.48× | 11,877 | 69,196 | 288 KiB |
| [58478e5bc3](https://github.com/alvinhhh/stallionfs/actions/runs/49034884864/job/150827254695) | 42.19× | 34.57× | 9,009 | 52,808 | 288 KiB |
| [f19d7a50b2](https://github.com/alvinhhh/stallionfs/actions/runs/49035970674/job/150830795505) | 43.38× | 38.16× | 9,009 | 52,808 | 288 KiB |
| [f9152ab4f5](https://github.com/alvinhhh/stallionfs/actions/runs/49037338233/job/150835242799) | 38.06× | 34.64× | 9,009 | 52,808 | 256 KiB |

The second revision added bounded live metadata reuse and shortened path reconstruction. Repeated lookup time fell, and imports used fewer positional reads. The third allocated metadata slots in groups as needed. The last revision sized the name buffer to the directory and reused the sorting page. The earlier jobs supply context for those changes. All other tables use the final measured commit.

## Absolute medians

<details>
<summary>macOS 15.8.3 arm64 · baseline → candidate</summary>

Wins count pairs in which the candidate finished sooner. Growth is the logical image size change. Small nonzero values may round to zero.

| Workload | Elapsed ms | Wins | CPU ms | Peak RSS MiB | Reads MiB | Writes MiB | Tracked I/O MiB | Growth KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `tree` | 664.90 → 16.01 | 10/10 | 634.50 → 16.01 | 2.03 → 2.03 | 0.51 → 0.51 | — | 0.51 → 0.51 | — |
| `browse` | 652.85 → 19.70 | 10/10 | 615.25 → 18.61 | 2.11 → 2.09 | 0.51 → 0.51 | — | 0.51 → 0.51 | — |
| `random` | 334.49 → 50.00 | 10/10 | 331.51 → 49.98 | 1.77 → 1.80 | 32.34 → 32.34 | — | 32.34 → 32.34 | — |
| `sequential` | 274.00 → 43.34 | 10/10 | 272.79 → 43.27 | 9.58 → 9.62 | 61.96 → 61.96 | — | 61.96 → 61.96 | — |
| `sparse` | 444.70 → 16.56 | 10/10 | 441.94 → 16.54 | 1.66 → 1.70 | 0.04 → 0.04 | — | 0.04 → 0.04 | — |
| `export` | 33.72 → 22.34 | 10/10 | 26.93 → 15.89 | 10.27 → 10.05 | 8.96 → 8.96 | 8.24 → 8.24 | 17.20 → 17.20 | 8,432.00 → 8,432.00 |
| `initialize` | 121.75 → 35.80 | 10/10 | 115.34 → 28.35 | 36.54 → 36.14 | 36.68 → 6.71 | 34.28 → 2.34 | 70.95 → 9.05 | 35,096.00 → 2,392.00 |
| `resave` | 97.50 → 20.67 | 9/10 | 68.49 → 7.13 | 10.88 → 9.84 | 16.99 → 8.22 | 8.25 → 0.02 | 25.23 → 8.25 | 8,440.00 → 20.00 |
| `update` | 63.85 → 14.81 | 10/10 | 56.00 → 9.90 | 10.77 → 9.95 | 16.99 → 8.61 | 8.25 → 0.19 | 25.23 → 8.80 | 8,440.00 → 192.00 |
| `verify` | 62.01 → 19.35 | 10/10 | 61.36 → 19.28 | 2.94 → 2.91 | 9.14 → 9.14 | — | 9.14 → 9.14 | — |
| `fork_resave` | 6.68 → 4.05 | 10/10 | 3.24 → 1.03 | 2.66 → 2.64 | 1.08 → 1.08 | 1.05 → 0.02 | 2.13 → 1.10 | 1,068.00 → 16.00 |
| `fork_edit` | 5.08 → 3.22 | 10/10 | 2.91 → 0.97 | 2.66 → 2.64 | 1.08 → 1.09 | 1.05 → 0.03 | 2.13 → 1.12 | 1,068.00 → 28.00 |
| `fork_tail` | 5.57 → 3.64 | 10/10 | 3.00 → 1.10 | 2.66 → 2.73 | 1.08 → 1.14 | 1.05 → 0.08 | 2.13 → 1.23 | 1,068.00 → 80.00 |
| `fork_replace` | 6.05 → 4.59 | 10/10 | 3.02 → 1.73 | 2.66 → 2.72 | 1.08 → 1.15 | 1.05 → 1.05 | 2.13 → 2.20 | 1,068.00 → 1,068.00 |
| `checkout` | 917.71 → 131.70 | 10/10 | 890.68 → 112.48 | 7.02 → 3.98 | 142.93 → 59.94 | 26.07 → 9.38 | 169.01 → 69.32 | 26,264.00 → 9,384.00 |
| `mixed` | 955.37 → 137.94 | 10/10 | 923.14 → 118.31 | 7.90 → 4.12 | 146.64 → 62.48 | 26.28 → 9.44 | 172.92 → 71.93 | 26,472.00 → 9,444.00 |
| `wide` | 18,695.01 → 766.02 | 10/10 | 18,146.04 → 720.90 | 11.64 → 8.16 | 4,241.21 → 87.71 | 206.35 → 20.03 | 4,447.56 → 107.74 | 202,344.00 → 18,588.00 |
| `boundary` | 705.47 → 66.22 | 10/10 | 688.31 → 59.22 | 6.23 → 2.57 | 86.23 → 2.20 | 12.81 → 0.53 | 99.04 → 2.73 | 12,640.00 → 304.00 |
| `linked` | 1,365.17 → 139.65 | 10/10 | 1,328.71 → 129.90 | 7.12 → 3.11 | 214.49 → 24.34 | 18.87 → 1.55 | 233.36 → 25.89 | 18,600.00 → 988.00 |
| `sparse_import` | 11,073.07 → 13.90 | 10/10 | 10,742.64 → 4.37 | 2.12 → 2.06 | 5,120.49 → 0.31 | 0.18 → 0.05 | 5,120.67 → 0.36 | 172.00 → 48.00 |
| `resource_fork` | 1,212.03 → 534.86 | 10/10 | 1,165.23 → 443.00 | 70.23 → 6.22 | 582.44 → 454.36 | 129.48 → 129.43 | 967.92 → 839.79 | 67,044.00 → 66,996.00 |
| `tags` | 306.09 → 76.55 | 10/10 | 291.59 → 67.72 | 8.27 → 5.19 | 41.20 → 25.71 | 14.24 → 6.30 | 55.49 → 32.05 | 14,536.00 → 6,412.00 |
| `vendored` | 1,240.94 → 117.83 | 10/10 | 1,223.26 → 108.12 | 8.08 → 3.40 | 251.66 → 27.66 | 35.90 → 1.38 | 287.56 → 29.05 | 36,044.00 → 1,052.00 |
| `allocated` | 908.21 → 38.61 | 10/10 | 896.93 → 27.31 | 6.03 → 2.71 | 231.94 → 102.48 | 34.09 → 0.76 | 266.03 → 103.24 | 34,900.00 → 772.00 |

</details>

<details>
<summary>macOS 27.0.1 arm64 · baseline → candidate</summary>

Wins count pairs in which the candidate finished sooner. Growth is the logical image size change. Small nonzero values may round to zero.

| Workload | Elapsed ms | Wins | CPU ms | Peak RSS MiB | Reads MiB | Writes MiB | Tracked I/O MiB | Growth KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `tree` | 466.99 → 11.55 | 10/10 | 466.71 → 11.53 | 2.33 → 2.36 | 0.51 → 0.51 | — | 0.51 → 0.51 | — |
| `browse` | 504.90 → 13.25 | 10/10 | 503.09 → 13.26 | 2.41 → 2.41 | 0.51 → 0.51 | — | 0.51 → 0.51 | — |
| `random` | 292.74 → 49.93 | 10/10 | 292.36 → 49.68 | 2.11 → 2.14 | 32.34 → 32.34 | — | 32.34 → 32.34 | — |
| `sequential` | 253.00 → 39.18 | 10/10 | 252.98 → 39.13 | 9.89 → 9.92 | 61.96 → 61.96 | — | 61.96 → 61.96 | — |
| `sparse` | 411.49 → 15.54 | 10/10 | 410.77 → 15.53 | 2.00 → 2.03 | 0.04 → 0.04 | — | 0.04 → 0.04 | — |
| `export` | 34.18 → 22.96 | 10/10 | 27.06 → 16.03 | 10.56 → 10.64 | 8.96 → 8.96 | 8.24 → 8.24 | 17.20 → 17.20 | 8,432.00 → 8,432.00 |
| `initialize` | 110.85 → 31.61 | 10/10 | 106.61 → 25.75 | 36.58 → 36.64 | 36.68 → 6.71 | 34.28 → 2.34 | 70.95 → 9.05 | 35,096.00 → 2,392.00 |
| `resave` | 50.77 → 10.78 | 10/10 | 45.34 → 6.32 | 10.91 → 10.08 | 16.99 → 8.22 | 8.25 → 0.02 | 25.23 → 8.25 | 8,440.00 → 20.00 |
| `update` | 47.53 → 11.48 | 10/10 | 42.58 → 6.88 | 10.91 → 10.41 | 16.99 → 8.61 | 8.25 → 0.19 | 25.23 → 8.80 | 8,440.00 → 192.00 |
| `verify` | 52.46 → 15.72 | 10/10 | 52.40 → 15.64 | 3.27 → 3.28 | 9.14 → 9.14 | — | 9.14 → 9.14 | — |
| `fork_resave` | 4.78 → 2.57 | 10/10 | 2.89 → 0.83 | 2.91 → 3.02 | 1.08 → 1.08 | 1.05 → 0.02 | 2.13 → 1.10 | 1,068.00 → 16.00 |
| `fork_edit` | 4.58 → 2.57 | 10/10 | 2.80 → 0.86 | 2.91 → 3.02 | 1.08 → 1.09 | 1.05 → 0.03 | 2.13 → 1.12 | 1,068.00 → 28.00 |
| `fork_tail` | 4.66 → 2.92 | 10/10 | 2.78 → 0.97 | 2.91 → 3.05 | 1.08 → 1.14 | 1.05 → 0.08 | 2.13 → 1.23 | 1,068.00 → 80.00 |
| `fork_replace` | 4.76 → 3.53 | 10/10 | 2.79 → 1.56 | 2.91 → 3.02 | 1.08 → 1.15 | 1.05 → 1.05 | 2.13 → 2.20 | 1,068.00 → 1,068.00 |
| `checkout` | 813.60 → 119.43 | 10/10 | 791.09 → 105.28 | 7.44 → 3.91 | 142.93 → 59.94 | 26.07 → 9.38 | 169.01 → 69.32 | 26,264.00 → 9,384.00 |
| `mixed` | 991.85 → 146.82 | 10/10 | 956.25 → 124.83 | 7.52 → 4.07 | 146.64 → 62.48 | 26.28 → 9.44 | 172.92 → 71.93 | 26,472.00 → 9,444.00 |
| `wide` | 16,604.77 → 663.95 | 10/10 | 16,439.38 → 623.81 | 10.62 → 7.14 | 4,241.21 → 87.71 | 206.35 → 20.03 | 4,447.56 → 107.74 | 202,344.00 → 18,588.00 |
| `boundary` | 638.00 → 68.47 | 10/10 | 625.14 → 53.76 | 6.56 → 2.48 | 86.23 → 2.20 | 12.81 → 0.53 | 99.04 → 2.73 | 12,640.00 → 304.00 |
| `linked` | 1,365.72 → 165.61 | 10/10 | 1,330.28 → 156.70 | 6.91 → 3.03 | 214.49 → 24.34 | 18.87 → 1.55 | 233.36 → 25.89 | 18,600.00 → 988.00 |
| `sparse_import` | 10,576.63 → 13.63 | 10/10 | 10,487.70 → 6.22 | 2.28 → 2.19 | 5,120.49 → 0.31 | 0.18 → 0.05 | 5,120.67 → 0.36 | 172.00 → 48.00 |
| `resource_fork` | 1,256.55 → 543.07 | 10/10 | 1,182.96 → 463.29 | 69.77 → 5.92 | 582.44 → 454.36 | 129.48 → 129.43 | 967.92 → 839.79 | 67,044.00 → 66,996.00 |
| `tags` | 317.37 → 89.79 | 10/10 | 302.64 → 79.60 | 6.81 → 4.72 | 41.20 → 25.71 | 14.24 → 6.30 | 55.49 → 32.05 | 14,536.00 → 6,412.00 |
| `vendored` | 1,358.89 → 132.15 | 10/10 | 1,335.88 → 121.33 | 7.52 → 3.11 | 251.66 → 27.66 | 35.90 → 1.38 | 287.56 → 29.05 | 36,044.00 → 1,052.00 |
| `allocated` | 972.20 → 38.37 | 10/10 | 961.30 → 29.67 | 5.52 → 2.95 | 231.94 → 102.48 | 34.09 → 0.76 | 266.03 → 103.24 | 34,900.00 → 772.00 |

</details>

<details>
<summary>macOS 26.7.3 x86_64 · baseline → candidate</summary>

Wins count pairs in which the candidate finished sooner. Growth is the logical image size change. Small nonzero values may round to zero.

| Workload | Elapsed ms | Wins | CPU ms | Peak RSS MiB | Reads MiB | Writes MiB | Tracked I/O MiB | Growth KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `tree` | 732.58 → 22.96 | 10/10 | 731.71 → 22.95 | 1.35 → 1.38 | 0.51 → 0.51 | — | 0.51 → 0.51 | — |
| `browse` | 793.45 → 27.46 | 10/10 | 792.45 → 27.45 | 1.44 → 1.41 | 0.51 → 0.51 | — | 0.51 → 0.51 | — |
| `random` | 577.16 → 176.87 | 10/10 | 574.62 → 176.64 | 1.14 → 1.15 | 32.34 → 32.34 | — | 32.34 → 32.34 | — |
| `sequential` | 504.27 → 163.29 | 10/10 | 504.01 → 163.18 | 8.91 → 8.92 | 61.96 → 61.96 | — | 61.96 → 61.96 | — |
| `sparse` | 588.51 → 23.24 | 10/10 | 587.44 → 23.23 | 1.05 → 1.05 | 0.04 → 0.04 | — | 0.04 → 0.04 | — |
| `export` | 126.59 → 106.24 | 9/10 | 83.48 → 61.12 | 9.35 → 9.36 | 8.96 → 8.96 | 8.24 → 8.24 | 17.20 → 17.20 | 8,432.00 → 8,432.00 |
| `initialize` | 427.79 → 124.65 | 10/10 | 351.15 → 90.46 | 35.67 → 35.39 | 36.68 → 6.71 | 34.28 → 2.34 | 70.95 → 9.05 | 35,096.00 → 2,392.00 |
| `resave` | 162.14 → 51.91 | 10/10 | 118.54 → 22.99 | 9.68 → 9.02 | 16.99 → 8.22 | 8.25 → 0.02 | 25.23 → 8.25 | 8,440.00 → 20.00 |
| `update` | 160.68 → 56.61 | 10/10 | 118.60 → 26.30 | 9.68 → 9.28 | 16.99 → 8.61 | 8.25 → 0.19 | 25.23 → 8.80 | 8,440.00 → 192.00 |
| `verify` | 98.41 → 51.39 | 10/10 | 98.33 → 51.37 | 2.30 → 2.27 | 9.14 → 9.14 | — | 9.14 → 9.14 | — |
| `fork_resave` | 18.36 → 10.98 | 10/10 | 9.44 → 3.61 | 1.88 → 1.98 | 1.08 → 1.08 | 1.05 → 0.02 | 2.13 → 1.10 | 1,068.00 → 16.00 |
| `fork_edit` | 21.14 → 12.42 | 10/10 | 10.32 → 3.87 | 1.88 → 1.98 | 1.08 → 1.09 | 1.05 → 0.03 | 2.13 → 1.12 | 1,068.00 → 28.00 |
| `fork_tail` | 19.04 → 12.49 | 10/10 | 9.25 → 4.06 | 1.88 → 2.00 | 1.08 → 1.14 | 1.05 → 0.08 | 2.13 → 1.23 | 1,068.00 → 80.00 |
| `fork_replace` | 18.94 → 16.14 | 10/10 | 9.34 → 6.81 | 1.88 → 1.97 | 1.08 → 1.15 | 1.05 → 1.05 | 2.13 → 2.20 | 1,068.00 → 1,068.00 |
| `checkout` | 1,497.29 → 341.18 | 10/10 | 1,420.45 → 291.34 | 7.71 → 3.40 | 142.93 → 59.94 | 26.07 → 9.38 | 169.01 → 69.32 | 26,264.00 → 9,384.00 |
| `mixed` | 1,567.57 → 357.77 | 10/10 | 1,474.83 → 301.77 | 7.04 → 3.30 | 146.64 → 62.48 | 26.28 → 9.44 | 172.92 → 71.93 | 26,472.00 → 9,444.00 |
| `wide` | 28,368.31 → 1,424.52 | 10/10 | 27,836.52 → 1,361.93 | 13.24 → 9.27 | 4,241.21 → 87.71 | 206.35 → 20.03 | 4,447.56 → 107.74 | 202,344.00 → 18,588.00 |
| `boundary` | 911.01 → 110.03 | 10/10 | 881.62 → 98.57 | 5.87 → 1.58 | 86.23 → 2.20 | 12.81 → 0.53 | 99.04 → 2.73 | 12,640.00 → 304.00 |
| `linked` | 2,000.86 → 319.57 | 10/10 | 1,957.45 → 304.09 | 7.14 → 2.25 | 214.49 → 24.34 | 18.87 → 1.55 | 233.36 → 25.89 | 18,600.00 → 988.00 |
| `sparse_import` | 12,529.28 → 15.91 | 10/10 | 12,505.28 → 5.32 | 1.38 → 1.14 | 5,120.38 → 0.22 | 0.15 → 0.05 | 5,120.53 → 0.28 | 148.00 → 48.00 |
| `resource_fork` | 2,693.50 → 1,518.94 | 10/10 | 2,383.02 → 1,251.57 | 69.24 → 4.98 | 582.44 → 454.36 | 129.48 → 129.43 | 967.92 → 839.79 | 67,044.00 → 66,996.00 |
| `tags` | 550.14 → 174.03 | 10/10 | 511.21 → 148.59 | 7.21 → 4.91 | 41.20 → 25.71 | 14.24 → 6.30 | 55.49 → 32.05 | 14,536.00 → 6,412.00 |
| `vendored` | 2,348.98 → 290.99 | 10/10 | 2,207.88 → 266.43 | 8.50 → 2.22 | 251.66 → 27.66 | 35.90 → 1.38 | 287.56 → 29.05 | 36,044.00 → 1,052.00 |
| `allocated` | 1,905.40 → 110.38 | 10/10 | 1,807.10 → 58.79 | 5.75 → 1.92 | 231.94 → 102.48 | 34.09 → 0.76 | 266.03 → 103.24 | 34,900.00 → 772.00 |

</details>

## What the workloads do

The [runner](image_workloads.py) uses the reference checkout for both sides.
It preserves the paths and bytes of the tracked Python, C, header, Swift and
Markdown files. It also builds a real SQLite database from those files, changes
the revision column on every 29th row in a copy and runs SQLite's integrity
check. The resave and update workloads submit the whole database to the
filesystem. They do not time SQL queries or database construction.

| Cases | Input and operation |
| --- | --- |
| `tree`, `browse` | Twenty passes of lookups with metadata, or directory enumeration with metadata and a restart after every 16 entries. The expected order comes from the source tree. |
| `random`, `sequential` | 8,192 deterministic 4 KiB reads, or eight full passes through the database in 64 KiB requests. |
| `sparse`, `verify` | Four full passes through a 64 MiB file with mapped end blocks, or a full verification of the seeded image. |
| `export`, `initialize` | Write the database to an empty file, or write 32 MiB plus 29 bytes of allocated data with eight nonzero pages. |
| `resave`, `update` | Save the original database or the edited copy over the original. |
| `fork_resave`, `fork_edit`, `fork_tail`, `fork_replace` | Save a 1,048,553-byte resource fork through a live inode pin. Save it unchanged, change one byte near the end, change one byte in each of the last nine blocks, or invert every byte. |
| `checkout`, `mixed` | Import the reference sources. The mixed tree adds a symlink, two hard links and extended attributes on a file and directory. |
| `boundary`, `wide` | Import 257 empty files with short names, or 2,048 small JavaScript files named by content hash. The first case crosses the 256-name buffer boundary. |
| `linked`, `vendored` | Import 64 package directories with distinct entry points. Four common files per directory are either hard links or separate copies of real license, readme, manifest and lockfile bytes. |
| `allocated`, `sparse_import` | Import the allocated file from the initialization case, or a sparse disk with a header, mapped zero page at 1 GiB and short footer at 2 GiB, plus a 512 MiB disk with no data extents. |
| `resource_fork`, `tags` | Import a 67,108,887-byte resource fork, or eight documents with 48 SHA-256 page digests each in separate extended attributes. |

## How to read the measurements

Each pair runs both implementations on one machine, with a fresh process and
private input for each side. Both use the same [C harness](image_workloads.c)
and Clang flags. The runner discards one warmup pair, then alternates the
starting side for ten pairs. It does not flush the OS cache. Fixture preparation
and independent readback are outside the timer. Reads include the same
validation work on both sides. The random case hashes the returned bytes during
the trace and compares the hash against a replay from the database. Sequential
and sparse reads compare the actual buffers on every pass.

Save times include begin, mutation and commit. The harness checks generation,
both completed durability barriers, expected timestamps, contents after
reopening and the old snapshot. The commit receipt uses bit 1 for the record
barrier and bit 2 for the publication barrier. The combined value 3 means
both succeeded. The core also reads back the published slot.

Imports include inventory, production checks, publication, close and reopen.
For ordinary imports a separate process built from the **reference** reader
checks directory membership, bytes, metadata, attributes, links and block
placement against the source. Sparse imports use a different independent
check. It compares the two expected files' types, lengths, mapped blocks,
allocation, payloads and selected holes using source-derived data positions.
It relies on the importer's own comparison for exact directory membership,
ownership, permissions, timestamps and extended attributes.
Negative controls exercise wrong bytes in warmed reads, skipped saves that
still commit and valid images with wrong sparse contents or mappings.

* **Elapsed and CPU** use a monotonic clock and process user plus system time.
  The speedup is the median of the ten baseline/candidate ratios. The two
  absolute medians need not divide to that ratio. Compare within a runner.
* **Peak memory** is the worker's macOS `ru_maxrss` through the end of timing.
  It includes setup, the process and resident input buffers. The sequential
  case holds a database copy for comparison. The importer's tracked live
  allocations and largest logical source-value buffer are narrower measures.
* **Image growth** is the increase in logical image length, or final image
  length for a new import. `allocated_delta` uses `st_blocks × 512`.
  Neither measures unique physical storage across clones or snapshots.
  Scratch space is reported separately.
* **Local I/O** counts bytes returned by wrapped `pread` and `pwrite` calls in
  the core and importer, including scratch and verification. Attribute reads
  have separate counters. Tracked I/O adds positional reads, writes and bytes
  returned by positive-size attribute requests within each sample, then takes
  the median. The totals exclude API calls such as directory enumeration and
  metadata queries. They measure software I/O volume. Physical device and
  network traffic are unmeasured. Inventory time is part of total import time.

## Regression checks

Every measured pair must satisfy the workload-specific [work limits](image_workloads.py).
Examples include one directory pass per inventory or comparison, a maximum
of eight new cells for a database resave and 24 for a late nine-block fork
edit. The 257- and 2,048-file cases limit importer allocations to 16 and
256 KiB respectively. Each attribute fixture has exact read, byte and buffer
counts. A short run still checks correctness and structural limits.

At ten or more pairs the runner also checks elapsed and CPU ratios. A sustained
miss requires both a median below the floor and at least 90% of pairs below it.
The floor is 10× for sparse import and 1.5× for tree, browse, random, sequential,
sparse, resave, update, verify, checkout, mixed, wide, boundary, linked,
allocated and vendored. The remaining cases use 0.67×. The median peak-RSS ceiling is 1.5
times the reference plus 1 MiB. A passing run can still have slower samples
or higher memory use. The comparison is an explicit workflow dispatch.

The [focused checks](image_checks.py) enforce the requested test selection,
counts, completion and no skips. Check the job conclusion as well as the
report. Upload occurs before the ordinary and sanitized tests finish.
Each job ran 75 selected tests and repeated seven image tests under AddressSanitizer
and UndefinedBehaviorSanitizer. The Xcode 27 job also exercised direct Swift
callbacks with the real image core. The capacity tests write distinct data in every 4 KiB block, so
sharing a repeated block cannot defeat the intended disk-full condition.

## Additional checks after the published runs

The recorded lookup runs checked name, parent, type, size and the returned
inode's metadata. The current runner also checks that inode against the
reference seed's allocation order. This catches substitution of an otherwise
similar file.

The recorded verification runs required full reachable coverage and reported
database size as the work unit. Both revisions read 9,585,920 bytes per
verification in the retained samples. Subsequent runs count the database
pages and the two allocated sparse endpoints as RAW payload bytes. They
require at least that much positional input from each side and limit full
verification to exactly that many RAW cells. Before timing, both readers
must exhaust a budget one cell short and reject a separate copy with a
changed byte in the SQLite header page.

## Reproduce

Use **Checks** with mode `image-workloads`, the full selected commit in
`expected-source-sha`, workload set `all` and the desired runner. The checkout
must still point at that commit.

For a local measurement use a non-root macOS account, Python 3.13, Clang and
a private scratch volume with sparse-file and resource-fork support. Run from
a clean candidate checkout with a second clean checkout at the reference.
Choose a new output path outside both trees.

```sh
python3 -I -B tests/perf/image_workloads.py \
  --reference "$reference_checkout" --expected-source-sha "$(git rev-parse HEAD)" \
  --suite all --pairs 10 --output "$new_report_path"
```

To check a retained JSON or XZ report without running a benchmark, use the
matching harness and the candidate commit recorded for that run. For the
three retained reports below, run this command from a checkout of
`f9152ab4f51cc777667e8e9f620e9563c77c4efb` with an absolute report path.
The updated harness has a different digest and work-unit definition.

```sh
python3 -I -B tests/perf/image_workloads.py \
  --verify "$report_path" --expected-source-sha "$candidate_commit" \
  --suite all --pairs 10
```

This checks the report's structure, harness hashes, pinned revisions, pair
order, units, limits and recomputed summaries. Use the run links and file hashes below to check the origin of each report.
Offline checks alone cannot establish which machine ran the tests.

## Reports

Reference `a708e110d6163b12bc7786b3af5092a1b71c91bb`

Candidate `f9152ab4f51cc777667e8e9f620e9563c77c4efb`

### macOS 15.8.3 arm64

[Raw pairs and summaries](results/image-workloads-49037338233-arm64.json.xz) · [Run 49037338233, job 150835242799](https://github.com/alvinhhh/stallionfs/actions/runs/49037338233/job/150835242799) · Artifact `16643613080`

Apple clang version 17.0.0 (clang-1700.0.13.5) · SQLite 3.50.4

* GitHub ZIP SHA-256 `653942703087648c4e0c03444a62da3b413e991c28bc55cb8c6b1993fd3d899d`
* Report JSON SHA-256 `9811e2fd29a05adc413b037081d28789779c96c3af40e6cdcc5fa88cf7140f2e`
* Retained XZ SHA-256 `8aa3640539fa1f210e9e8ffde916c4b416cb5d4af5906924cdbc42b606dc9665`

### macOS 27.0.1 arm64

[Raw pairs and summaries](results/image-workloads-49037336000-arm64.json.xz) · [Run 49037336000, job 150835236568](https://github.com/alvinhhh/stallionfs/actions/runs/49037336000/job/150835236568) · Artifact `16643394724`

Apple clang version 21.0.0 (clang-2100.3.34.2) · SQLite 3.50.4

* GitHub ZIP SHA-256 `dc1be59744fa73b6e57209ef7b8c04ff1405f5c2f244a64fab288fc85dd3afe1`
* Report JSON SHA-256 `995a94e15f507e7817772bb0c9f9de8e9c33a95be4ede84358d4c6555a89ec06`
* Retained XZ SHA-256 `4efb3789387a618c0a5c2863392c0af4861171af27a1081539d708d08240fedc`

### macOS 26.7.3 x86_64

[Raw pairs and summaries](results/image-workloads-49037333834-x86_64.json.xz) · [Run 49037333834, job 150835228050](https://github.com/alvinhhh/stallionfs/actions/runs/49037333834/job/150835228050) · Artifact `16643898461`

Apple clang version 21.0.0 (clang-2100.1.1.101) · SQLite 3.50.4

* GitHub ZIP SHA-256 `216e0afcf18ae36d52ea713fc04b2992bf232796aea46bb80dd4ccdee1337587`
* Report JSON SHA-256 `ff11b73177029c2761bd407fd2f333bd4022b10949904486599b5f81692fdb05`
* Retained XZ SHA-256 `e953121a18aedaa4b5b907401ea656e7efcaebea83a11bd45132faa3222290f6`
