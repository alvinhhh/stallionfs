# Internal performance checks

## Native images

[Workloads, results and reproduction steps](image-workloads.md) for the offline
image core and native importer. The [runner](image_workloads.py) builds the
reference and candidate with the same instrumentation. It can also verify
saved reports without compiling or running either implementation.

## Fixed CLI native-reference collectors

`cli.py --native-move`, `--native-scan` and `--native-volumes` accept the same
`--candidate`, `--scratch`, `--output`, `--samples` and `--cache warm cold`
arguments as the native clone/delete collectors. Each candidate plain/JSON form
is independently paired with its native reference: 31 timing pairs plus one
warmup, and `--samples` separate resource pairs (minimum ten). Full original
`cli.make_fixtures` source manifests and the outside sentinel are checked after
every operation, outside measurement. Runtime/tool pins, correctness, preparation
receipts and failures are retained in journals; a denied cold purge is not retried.

Move compares `/bin/mv -n` on fresh `cp -cRp` operands, requires the original
4 KiB fixture contents/mode, source disappearance and unchanged device/inode.
Scan covers both `empty` and `nested_1000`, comparing the existing find/stat
numeric protocol with the six CLI counters. This is a **recorded-equivalent
counts reference**, not identical process work. The scan summary links two
per-case reports for the release gate; its parent journal retains all rows.
Volumes compares `/sbin/mount` (a getmntinfo-backed listing), projected to path,
filesystem and read-only status, against the candidate inventory. Plain/JSON
candidate contracts remain exact. A changing mount inventory fails validation.
These four cases now have campaign collectors and are not catalog-only entries.

[Expanded native comparisons and current status](../../work/BENCHMARKS.md).

JSON results retain samples, validation outcomes and source/runtime hashes.

## Hosted M1 document clone screen

November 4, 2026 (UTC): GitHub-hosted `xcode-27`, macOS 27.0.1, virtual Apple M1,
three logical CPUs, 7 GiB RAM and writable APFS. Public-source wheel from
[`c093766`](https://github.com/alvinhhh/stallionfs/commit/c093766bcf089637c92dfae5ce1d49a0d661eefa).
One warm `docs_5k_100mb` clone case, `--jobs 2`, versus `ditto --rsrc --extattr --acl`:
ten timing pairs and ten resource pairs, 40 validated rows, correctness and cleanup passed.

| Metric | Native | StallionFS | Median change | Paired screen |
| --- | ---: | ---: | ---: | --- |
| Elapsed time | 1.008 s | 573.912 ms | −43.0% | Lower beyond noise |
| Total CPU | 857.851 ms | 683.898 ms | −20.3% | Inconclusive |
| Peak process RSS | 5,472 KiB | 5,368 KiB | −1.9% | Lower beyond noise |

Wall time and RSS pass; CPU remains inconclusive. RSS is the reported peak of an
individual process, not whole-system memory. Its recorded measurement precision floor is 0 B.
A separate 16 KiB quantization-floor sensitivity still passes: paired mean and
median reductions are 102.4 KiB and 104 KiB. The raw comparison is unchanged.

Fixture: 5,002 regular files, 105 directories, 116,777,216 logical bytes, no symlinks.
Scope is this hosted source-build case; campaign, symlink-timestamp and
installed-release qualification remain open. Warm conditioning does not guarantee cache residency.

[Redacted raw report](results/hosted-clone-docs-jobs2-20261104-arm64.json.xz) ·
[Complete synthetic evidence](results/hosted-clone-docs-jobs2-20261104-arm64.evidence.zip) ·
[Provenance and checksums](results/hosted-clone-docs-jobs2-20261104-arm64.provenance.json) ·
[Hosted run](https://github.com/alvinhhh/stallionfs/actions/runs/41823313146).
The archive retains every generated report, journal, manifest and setup receipt;
the report export changes only explicit runner paths and retains original hashes.
Reproduce the selection with the manual
[`Checks` workflow](https://github.com/alvinhhh/stallionfs/blob/c093766bcf089637c92dfae5ce1d49a0d661eefa/.github/workflows/checks.yml).
It accepts no inputs and records the checked-out public source revision.

## Current native comparisons — October 29–30, 2026 (UTC)

macOS 27 arm64, warm fixtures, ten direct timing pairs and ten separate resource pairs per row. Values are native / StallionFS medians. Linked JSON (XZ) retains all samples, actual commands, CPU, reported RSS, p95, sample variance, precision floors, correctness and paired decisions; decompress before using a plain-JSON reader.

| Fixture and reference | Direct wall | Direct CPU | Reported RSS | Paired screen |
| --- | ---: | ---: | ---: | --- |
| [4 KiB ordinary copy, `cp -Rp`](results/ordinary-copy-tiny-20261030-arm64.json.xz) | 7.156500 / 9.539208 ms | 4.207000 / 5.710000 ms | 1,081,344 / 1,671,168 B | Wall gap inconclusive; CPU/RSS higher |
| [4 KiB move, `mv -n`](results/native-move-tiny-direct-controls-20261030-arm64.json.xz) | 3.730521 / 4.360750 ms | 1.854000 / 2.422000 ms | 1,032,192 / 1,654,784 B | Slower; CPU inconclusive; RSS higher |
| [Flat 20k scan, recorded find/stat](results/native-scans-20k-20261030-arm64.json.xz) | 11.416478 s / 33.169 ms | 11.182524 s / 29.916 ms | 5,111,808 / 1,769,472 B | Wall/CPU/RSS lower |
| [Nested 20k scan, recorded find/stat](results/native-scans-20k-20261030-arm64.json.xz) | 12.136531 s / 17.766 ms | 11.955517 s / 54.096 ms | 2,588,672 / 1,933,312 B | Wall/CPU/RSS lower |
| [Deep40 20k scan, recorded find/stat](results/native-scans-20k-20261030-arm64.json.xz) | 12.614668 s / 34.431 ms | 12.410770 s / 31.100 ms | 3,997,696 / 1,769,472 B | Wall/CPU/RSS lower |
| [Document clone, explicit `--jobs 2`, ditto](results/native-clone-docs-jobs2-20261029-arm64.json.xz) | 763.839 / 356.793 ms | 741.951 / 661.337 ms | 1,818,624 / 1,916,928 B | Wall/CPU lower; RSS higher |
| [Document clone, default 4 workers (`--jobs 4`), ditto](results/native-clone-docs-default4-20261029-arm64.json.xz) | 738.710 / 219.446 ms | 709.180 / 778.186 ms | 1,818,624 / 1,998,848 B | Wall lower; CPU/RSS higher |
| [Generated repository delete, `rm -rf`](results/native-delete-repository-20261030-arm64.json.xz) | 2.491947 / 1.612499 s | 2.314500 / 4.890427 s | 1,179,648 / 1,949,696 B | Wall lower; CPU/RSS higher |
| [Generated build-cache delete, `rm -rf`](results/native-delete-cache-20261030-arm64.json.xz) | 10.526252 / 6.966327 s | 9.562070 / 19.777616 s | 1,245,184 / 1,966,080 B | Wall lower; CPU/RSS higher |
| [Generated dataset delete, `rm -rf`](results/native-delete-dataset-20261030-arm64.json.xz) | 114.774 / 85.604 ms | 103.147 / 221.650 ms | 1,097,728 / 1,916,928 B | Wall lower; CPU/RSS higher |

RSS means `/usr/bin/time -lp reported maximum RSS`: the maximum individual child-process peak, excluding whole-system, aggregate descendant, kernel and server memory. Earlier exec-image coverage is unproven. Direct CPU uses serialized reaped-child accounting; rounded-zero resource CPU does not establish a CPU win. Copy's higher elapsed median has an inconclusive wall gap under the paired noise screen and the 0.01 ms single-file floor.

The measured executable is `fb743b75ea6053a0f3060e97e54ca95ab15f21d9fc6186c644eb56b8c960c7d1`, built from commit `0a1c708f5461f92bf085d5a9a8a072b7b8ce86ee` (tree `0364901cbbbab92b8a9741cba41f7c60bd0bb8f3`), before the current native changes. The move file is an explicitly derived direct-control subset of an interleaved collection; it is not a canonical-harness rerun.

### Measured commands and inputs

Recorded native command templates use the exact flags below; the data files retain each actual path and resource wrapper after explicit path redaction:

```sh
/bin/cp -Rp SOURCE DESTINATION
/bin/mv -n SOURCE DESTINATION
/bin/rm -rf TARGET
/usr/bin/ditto --rsrc --extattr --acl SOURCE DESTINATION
stallionfs copy SOURCE DESTINATION
stallionfs move SOURCE DESTINATION
stallionfs delete --recursive TARGET
stallionfs clone --jobs 2 SOURCE DESTINATION
stallionfs clone --jobs 4 SOURCE DESTINATION
/usr/bin/find -P -x ROOT -mindepth 1 -exec /usr/bin/stat -f '%Op%t%Dz%t%Dd' -- '{}' +
stallionfs --json scan ROOT
```

Scan comparisons apply only to that find/stat numeric-output recipe, not native scanners generally. Both sides count six stable-tree fields; content-read throughput is not measured. The enriched scan fixtures contain 20,003 regular-file names and 12,196,597 logical bytes, plus three symlinks and one special entry. Directory counts including root are 2 flat, 202 nested and 42 deep40. Copy and move each use one enriched 4,096-byte file. The document tree contains 5,002 regular files, 105 directories including root and 116,777,216 logical bytes. Generated ACL/xattr, hardlink, sparse, source-stability and command-specific correctness observations remain in the data.

Each delete report contains 40 measured rows, ten timing pairs and ten resource pairs, with no retries or exclusions. All use the default four workers.

The repository input begins with 50,000 generated source files and 2,000,000,000 logical bytes. Git adds 13 regular-file names and 9,527,940 logical bytes; metadata enrichment adds two names and 16,777,216 logical bytes. The measured tree contains 50,015 regular-file names, 115 directories including root and 2,026,305,156 logical bytes. Recorded allocation is 2,048,000,000 B for the original source, 9,560,064 B for Git and 4,202,496 B for enrichment, totaling 2,061,762,560 B. Allocation is `st_blocks * 512`, not exclusive physical storage. Counts and logical lengths include hardlink aliases. Six untimed Git preparation commands and 40 independent operand preparations precede the relevant measurements.

The build-cache input begins with 200,000 generated files and 10,000,000,000 logical bytes. Metadata enrichment produces the measured 200,002 regular-file names, 204 directories including root and 10,016,777,216 logical bytes, including hardlink aliases. Each of the 40 operands was independently prepared and validated outside command timing. All three source trees include ACL/xattr, resource-fork, hardlink and sparse metadata coverage; source preservation and target absence passed for every delete sample.

The dataset input begins with 2,000 generated files and 50,000,000,000 logical bytes. Metadata enrichment produces 2,002 regular-file names, 23 directories including root and 50,016,777,216 logical bytes, including hardlink aliases. All 40 operands were prepared and validated outside command timing. Whole-tree allocation and generation time were not recorded.

The clone configurations are the same workload. Two workers are explicit; the four-worker row records `--jobs 4`, matching the default setting. Both preserve the observed RSS increase. No worker default was changed. Older raw result files remain available.

The clone rows compare StallionFS with the recorded `ditto` command; they do not establish a mandatory-clone performance win. macOS `cp -cRp` requests cloning but permits fallback to `copyfile`; it is not equivalent to a clone command that must fail when cloning is unavailable. Keep command policy separate from observed sharing.

### Linux/OpenZFS descriptive references

Separate warm document-tree cells, ten direct and ten GNU Time resource samples each; these are unpaired native references, with no StallionFS comparison.

| Method | Direct wall median | Direct CPU median | Reported RSS median |
| --- | ---: | ---: | ---: |
| [GNU cp `--reflink=never`](results/linux-openzfs-docs-ordinary-20261030.json.xz) | 1.340353690 s | 864.389000 ms | 1,728,512 B |
| [GNU cp `--reflink=always`](results/linux-openzfs-docs-required-reflink-20261030.json.xz) | 714.952497 ms | 713.276500 ms | 1,728,512 B |

Linux VM on a macOS APFS-backed disk file. GNU Time reports per-process maximum RSS, converted from KiB to bytes once, excluding ARC, kernel and guest/host caches. Required-reflink API acceptance and the first validated destination's aggregate pool-counter corroboration are distinct; full per-file physical sharing and exclusive storage savings remain unknown. These descriptive cells establish no causal filesystem/product win.

Run from the repository with an installation outside the checkout and writable APFS scratch space. Use new output filenames:

```sh
python3 -m venv /tmp/stallionfs-perf-env
/tmp/stallionfs-perf-env/bin/python -m pip install .
mkdir -p /tmp/stallionfs-perf
```

Caches are flushed only for native cold-cache phases. Setup, validation and cleanup are outside timing unless stated otherwise. Uncertain child completion retains the fixture. KiB/MiB/GiB use powers of 1,024; MB/GB are decimal. Speedup is baseline/stallionfs time; signed changes are stallionfs minus baseline. CLI paired savings use Apple minus stallionfs.

CPU seconds measure total work. Average CPU cores is the median of per-sample CPU-seconds/wall-seconds ratios: command CPU for file operations, matching lifecycle CPU/wall phases for workspaces. Less CPU work does not imply lower average or instantaneous load. Peak utilization is unmeasured.

## Performance release gate

Collection passing is not release acceptance. Evaluate three independent result
directories (or benchmark summary/native JSON files) with the stdlib-only gate:

```sh
python3 tests/perf/release_gate.py RUN1 RUN2 RUN3 --json release-gate.json
```

For a completed sequential campaign, pass its original manifest directly:

```sh
python3 tests/perf/release_gate.py --campaign /tmp/stallionfs-campaign/campaign.json \
  --json release-gate.json
```

The gate checks the three ordered cycles and evaluates each against the same
37 cases. Keep the manifest and its stage evidence at their recorded paths.
Every stage must have confirmed cleanup, unchanged fingerprints and evidence for
its selected cache modes. The gate verifies native journals and checks that their
committed records match the final reports, including both linked CLI scan reports.
It checks for raw sample ID reuse between cycles. The manifest's collection
status records whether the collectors passed. Release qualification comes from
the gate decision.

The fixed denominator is all 37 `sfs benchmark --list` cases, including native
commands, scanner APIs and workspace references. Missing cases are reported as
`not collected`, never dropped. The CLI scan, volumes and move cases are
collected by `cli.py --native-scan`, `--native-volumes` and `--native-move`. Stopped or fingerprint-invalidated campaign
stages fail the run. Directories combine reports and
follow summary/campaign links; overlapping files cannot establish independent runs.
Native and CLI comparisons retain each recorded reference, cache and output form;
both API bulk variants must beat POSIX. The gate consumes existing paired decisions,
requires at least ten complete pairs and correctness for every candidate operation.
Reference preservation losses are shown, not attributed to the candidate. A
reference with no valid comparison solely because its own rows lost metadata or
sparse holes is excluded and listed as `reference not comparable: <losses>`.
At least one reference must remain comparable. Missing evidence, setup failures,
command failures, source changes and uncertainty still fail the case, including
on excluded-reference candidate operations. The gate does not regenerate paired
decisions or recover samples the collector excluded. Against every comparable reference,
elapsed must win beyond noise and either CPU or peak process RSS must also win.
At least 90% of cases must
pass, every tiny-file case must save at least 0.01 ms in median paired elapsed time,
and every bulk/scan case must improve the elapsed median by at least 10%.
Qualification requires at least three passing runs with identical per-case verdicts.
Raw samples must carry their collector-issued `sample_id` (UUIDv4 in lowercase
hex). Samples shared by API comparisons against POSIX count as one observation
for independence checks. The gate checks for reuse in all loaded raw benchmark
rows, including unscored workloads and copies or redacted exports. Historical
reports without IDs remain inspectable. IDs support reuse detection when retained
on the raw rows. They provide no authentication of measurements or IDs that have
been rewritten.
The command prints reasons and native-to-StallionFS medians, writes full evidence
and verdicts with `--json`, and exits nonzero unless qualified. One or two runs can
be inspected but cannot qualify. Missing RSS can be covered by a valid CPU win;
other unavailable or failed operations cannot. No missing collector is supplied
by this gate. Linux/OpenZFS native-only descriptive results do not qualify as
paired product comparisons; the platform/cache/memory caveats above still apply.

## Sequential campaign

With the isolated installation above, Node 24 or newer and an existing offline
npm cache containing the locked fixture dependencies:

```sh
/tmp/stallionfs-perf-env/bin/python tests/perf/campaign.py \
  --binary /tmp/stallionfs-perf-env/bin/stallionfs \
  --scratch /tmp/stallionfs-perf --output-dir /tmp/stallionfs-campaign \
  --node /path/to/node --npm /path/to/npm/bin/npm-cli.js \
  --npm-cache /path/to/isolated-npm-cache
```

The output directory must be new. Three outer cycles each collect all 13 existing
native file-operation fixtures (including installed dependencies), the existing
ordinary-copy comparison on `tiny_4kib` against `cp -Rp`, the existing CLI tiny-delete
comparison against `rm -f`, the three
native command scan layouts, the 20,000-file scanner API comparison with memory,
and folder-workspace lifecycle comparisons at concurrency one and four. Each
stage uses ten measured rounds by default (`--samples`, minimum ten). Native
stages use one internal repetition per outer cycle; the older fileops campaigns
are not run again. This includes the existing 50 GB dataset and its copies.

`--cache warm cold` is the default for native command stages. The API scanner
always has a warm stage and adds a separate purge-conditioned stage when cold
was requested: 30 planned stages for warm selection, 33 with cold. Workspace
stages remain warm. A denied purge is retained and never retried by later stages:
warm work continues only after confirmed source/runtime validation and cleanup;
later cold API stages, and native stages requested only cold, are unavailable.
Nothing is installed or downloaded.

The existing CLI tiny-clone case is collected by `cli.py --native-clone` against
`/bin/cp -cRp`, using the original 4 KiB/0640 source and fresh absent output.
Source and parent must have observed absent extended ACLs and common ownership;
no flags, ACLs or ownership are initialized. Both plain and JSON calls receive
fresh native references, 31 timing pairs and separate RSS pairs. Native cp can
fall back to copying, so results do not prove clone syscalls or physical sharing.
This does not qualify the case or substitute for the enriched native-file case.

`campaign.json` checkpoints stage arguments, exit status, log/report references
and source/runtime fingerprints. Native status is read from the small manifest,
with journal length checked; the driver does not independently verify its full
journal or final JSON. Completed native correctness/cache failures remain in the
campaign and allow later stages only after confirmed cleanup. Failed, incomplete
or uncertain completion stops the driver. Existing evidence is never resumed or
replaced.

Exit zero means the selected collection completed its correctness checks.
Each `case_performance_screens` result requires complete validated pairs and confirmed
cleanup, with any two of direct elapsed time, direct total CPU and resource-pass peak
RSS lower beyond precision and observed variation. The third metric remains visible,
including losses or inconclusive results; missing evidence makes the screen incomplete.
This is a case screen, not release acceptance. Release acceptance still requires three
consecutive complete suites covering every required comparison and correctness/recovery
check. `all_metrics_won` remains an unchanged placeholder. Finder, mounted FSKit resources,
workspace cold coverage/peak memory/full metadata equivalence, external-drive repeats,
replacement/exchange moves, mount listing, image/recovery workflows and
Other CLI JSON/startup-only cases remain outside this campaign, as does mounted-image
steady-state I/O. Child reports retain their
measurement limits and failures. Review local paths before publishing reports.

API scanner attempts check source contents and metadata before and after each
call. Cold attempts purge after the source precheck and immediately before the
API call or fresh memory child launch. Complete OS/device-cache eviction is not
established. Resource RSS includes child startup, imports and extension hashing
before its fixture scan; it is not standalone API memory. Footprint is optional
and reported as medians only; paired resource comparisons use RSS.
Cold tools retain entry and target metadata plus content hashes when readable.
Permission-denied content reads are reported with an unavailable hash; matching
metadata establishes observed identity stability, not unchanged executable bytes.
Missing tools, metadata failures and changed identity, hash or readability stop collection.
Evaluate the completed manifest with `release_gate.py --campaign`.
Use `native_suite.py --runs 1`
for a single native diagnostic run. It omits the campaign's API and workspace
stages and does not establish a complete acceptance suite.

## CLI startup and structured output

For `cli/delete/tiny_4kib`, each plain/JSON and cache group uses fresh paired
`rm -f` references. It collects 31 timing pairs plus warmup 0 and
`--samples` resource pairs (minimum ten). Candidate JSON
output is checked independently. Direct CPU covers command/reaped-child work;
resource comparisons use RSS only, with footprint unavailable. Full source and
candidate-based mount checks precede conditioning and follow measurement. Between
conditioning and either method, only root/operand metadata is checked, without
candidate execution or fixture file-content reads; fully cold metadata is not
established. This requires stable owned trees. The original
4 KiB/0640 fixture and every created root are validated; this case is separate
from the enriched native-delete workload. Failed validation or uncertain work
retains the owned fixture. A report-write failure after verified cleanup fails
the command and retains available journal evidence, without claiming fixture retention.

Use `cli.py --native-delete --candidate ... --scratch ... --output ...` for that
collection. It does not use an older StallionFS release as a native reference.

The baseline path must contain a separately installed release:

```sh
/tmp/stallionfs-perf-env/bin/python tests/perf/cli.py --baseline /tmp/stallionfs-baseline/bin/stallionfs --candidate /tmp/stallionfs-perf-env/bin/stallionfs --scratch /tmp/stallionfs-perf --output /tmp/stallionfs-perf/cli.json
```

Requires 256 MiB free. Timings include startup and completed operations: 31 measured rounds per case, seven for the nested scan, plus one warmup, with shuffled order. Checks cover output, contents, modes, inodes and absence of a workspace store.

Apple references are plain `cp -cRp`, `mv -n` and `rm -f`; JSON comparisons are unpaired against these plain-output measurements. No system-command reference was measured for scan or volume output. Raw paired intervals assume independent rounds. Host variation can affect the unpaired plain/JSON comparison; timestamps and sample order are retained. Memory is measured separately.

## File commands

```sh
/tmp/stallionfs-perf-env/bin/python tests/perf/fileops.py --memory --binary /tmp/stallionfs-perf-env/bin/stallionfs --scratch /tmp/stallionfs-perf --output /tmp/stallionfs-perf/fileops.json
```

Requires 2 GiB free. Clone, delete and move each cover a 4 KiB file, a 64 MiB file, 2,000 flat files and 10,000 nested files. References are `cp -cRp`, `rm -rf` and `mv -n`. The `cp -cRp` reference permits fallback to `copyfile`; these checks do not establish that it shared data. Moves use an absent exact destination. Overwrite and cross-volume behavior are outside this comparison.

Limit a run with `--fixtures flat_2000 nested_10000 --operations clone`. Unselected fixtures are never generated; JSON records selected cases and setup, validation and cleanup durations separately from command timing.

Fresh-process timings use 31 measured pairs for 4 KiB, seven otherwise, plus one warmup, with shuffled order. CPU uses `cpu_children_s`; `cpu_self_s` and aggregate `cpu_s` remain diagnostics. `--memory` adds three separate pairs using `time -lp`: child peak RSS and physical footprint, excluding the runner. Wrapped times are separate; memory counters do not measure unique filesystem-cache or APFS storage use.

Validation checks content, modes, symlinks, independent clone inodes, preserved move inodes and completed deletion. Deletion operates on a separate `cp -cRp` copy of the retained fixture. Verification reads precede timing; fixtures may exceed RAM. No durability flush is requested. `--timeout` adjusts the 600-second operation/setup-copy limit.

## Large file trees

```sh
/tmp/stallionfs-perf-env/bin/python tests/perf/fileops.py --suite large --memory --binary /tmp/stallionfs-perf-env/bin/stallionfs --scratch /tmp/stallionfs-perf --output /tmp/stallionfs-perf/large.json
```

Each profile measures clone and delete using the same protocol:

| Synthetic input | Source files | Source bytes |
| --- | ---: | ---: |
| Dependency-shaped JavaScript tree | 100,000 | 102.4 MB |
| Committed Git repository | 50,000 | 2 GB, plus `.git` |
| Build cache | 200,000 | 10 GB |
| HTML and assets | 5,000 | 100 MB |
| Sharded dataset | 2,000 | 50 GB |

Data is fully written; dependency files are generated, not installed packages. Git metadata is additional. Profiles run sequentially; the largest requires roughly 103 GB free. Each operation has seven timing pairs, one warmup and three memory pairs. `--suite all` includes the standard cases and moves.

Results distinguish logical/allocated bytes and file counts. APFS blocks may be shared; copy-on-write files/s is not data-transfer throughput.

## Metadata scanning

```sh
/tmp/stallionfs-perf-env/bin/python tests/perf/scan.py --memory --scratch /tmp/stallionfs-perf --output /tmp/stallionfs-perf/scan.json
```

New runs require at least ten measured rounds. `--memory` uses the same sample
count in separate processes. Reports include paired wall, CPU and RSS
comparisons with p95 and sample variance; warmups are excluded.

Each run checks source contents and metadata before and after scanning. Fixtures
include populated ACLs, xattrs and resource forks. Validation runs outside the
timed call and memory child; a failure stops collection and retains the fixture.

The scanner compares native POSIX `readdir`/`fstatat`, serial `getattrlistbulk`, and bulk with a four-worker limit. Each layout has 20,000 files plus Unicode, symlink, FIFO, sparse-file, hard-link and empty-directory checks. Nested uses 200 folders; deep40 uses a 40-directory chain. Flat and deep40 stay sequential.

Wall/process CPU include Python API overhead, excluding startup. Memory measurements use fresh Python children per method/layout, including interpreter, imports and count/hash checks; they are not standalone C-engine memory measurements.

Observed memory ranges are not confidence intervals. Small differences within overlapping ranges do not establish a memory advantage. JSON includes the ranges and signed comparisons. This measures metadata counts and logical lengths, not content reads or other applications.

### Native scan commands

The opt-in command comparison reuses the exact 20,000-file flat, nested and
deep40 fixtures above, including sparse files, hardlinks, symlinks and a FIFO:

```sh
/tmp/stallionfs-perf-env/bin/python tests/perf/native_suite.py --binary /tmp/stallionfs-perf-env/bin/stallionfs --scratch /tmp/stallionfs-perf --output /tmp/stallionfs-perf/native-scan.json --operations scan --fixtures scan_flat_20k scan_nested_20k scan_deep40_20k --cache warm
```

It compares `stallionfs --json scan ROOT` with this native recipe:

```sh
/usr/bin/find -P -x ROOT -mindepth 1 -exec /usr/bin/stat -f '%Op%t%Dz%t%Dd' -- '{}' +
```

Both commands must match all six counters and leave source contents and metadata
unchanged. Symlinks are not followed; hardlinked names count separately. The
numeric protocol contains no filenames. Malformed output and diagnostics fail
validation.

The runner collects three runs of ten pairs per phase. Find/stat includes helper
startup and per-entry output; its counters are aggregated after timing.
StallionFS aggregates inside its command. CPU includes waited children; peak RSS
is the largest individual process peak, not their simultaneous memory use.
These are comparisons on stable trees, not concurrent mutation tests.

Raw stdout is retained losslessly in `stdout_gzip_b64`, with its original hash
and length in `stdout_sha256` and `stdout_bytes`. Compression and validation run
after timing. Incomplete collector receipts can retain the original raw fields.

## Prepared workspaces

Use Node 24+ to fill a dedicated package cache, then compare folders:

```sh
npm ci --prefix tests/perf/fixture --ignore-scripts --no-audit --no-fund --cache /tmp/stallionfs-perf/npm-cache
/tmp/stallionfs-perf-env/bin/python tests/perf/run.py --binary /tmp/stallionfs-perf-env/bin/stallionfs --methods worktree_install stallionfs_folder --scratch /tmp/stallionfs-perf --npm-cache /tmp/stallionfs-perf/npm-cache --output /tmp/stallionfs-perf/workspaces.json
```

New runs require at least ten measured rounds (the default). Reports include
p95, sample variance and paired lifecycle wall/CPU comparisons against
`worktree_install`; a lower median alone does not establish a win. These
comparisons exclude memory and full metadata equivalence.

The baseline includes dependency installation, not just an Apple file command. Paired intervals assume independent rounds, which host drift can violate.
Folder comparisons use locked dependencies, generated source files and offline installation without lifecycle scripts. Validation checks content/executable modes and React rendering, excluding Git bookkeeping.

Use the Python and installed native executable from the same environment. The
campaign passes its candidate executable to this stage. `stallionfs_folder`
invokes `create`, `remove` and `gc --older-than 0 --yes` through that executable
with the isolated store and JSON output. Workspace `remove` retires to trash;
`gc` must finish deleting exactly the created IDs. CLI startup, output parsing
and completed operations are included. Ownership, content and reclamation
validation remain outside the timed phases. The isolated store uses its default
disabled automatic cleanup policy.

`ready_s` is batch creation/setup time at concurrency one and four, excluding
seed preparation and subsequent validation. It is not a prompt/UI latency or
first-use measurement. Lifecycle adds removal and completed reclamation. CPU
includes coordinator/worker threads and waited children over the same phases.
Only Git registration is serialized; installs and deletion run concurrently.
Baseline removal includes a final Git prune.

Use `--api-diagnostic` instead of `--binary` for the previous in-process folder
timing, which excludes CLI startup. Reports use format 4 and label every sample's
invocation mode; aggregation rejects missing or mixed modes. Historical API
reports remain diagnostics and cannot establish CLI lifecycle gains. The
existing byte-copy and image methods also remain API diagnostics.

This stage reports wall and CPU totals, without workspace peak RSS, unique
physical storage or full metadata equivalence. Seed logical bytes and image
allocated bytes do not establish unique physical storage savings. Prepared
reuse, offline installation and disabled package scripts remain part of this
workload's scope.

Omit `--methods` to include `prepared_byte_copy` and `stallionfs_image`, unmeasured here. Images require macOS 26+, include attach/detach, preserve ownership enforcement, disable Spotlight and default to 8 GiB (`--image-size`). Image CPU accounting excludes shared macOS helpers. Workload options: `--source-only`, `--samples`, `--concurrency`, `--source-files`.

### Workspace memory

The sampler sums current counters for the post-setup coordinator and observed descendants, including threads; preparation/validation are excluded. Sequential queries target 5 ms intervals; actual sweeps/gaps are recorded. These are sampled group sums, not exact atomic peaks or sums of lifetime maxima. Short processes/spikes may be missed; RSS may double-count shared pages; charged footprint is not unique RAM. Memory sampling does not measure CPU/wall speedups.

## File I/O inside a workspace

This harness loads the checkout, so use a separate editable build:

```sh
python3 -m venv /tmp/stallionfs-io-env
/tmp/stallionfs-io-env/bin/python -m pip install -e .
/tmp/stallionfs-io-env/bin/python tests/perf/io.py --scratch /tmp/stallionfs-perf --output /tmp/stallionfs-perf/io.json
```

Requires macOS 26+ and 4 GiB free. A 2 GiB image is compared with ordinary APFS: 2,000 small-file creates/reads/lookups/renames/deletes, four concurrent create/read/delete workers, 64 MiB writes/reads and 20 durable 4 KiB overwrites. Seven shuffled pairs follow a warmup. Timing excludes mounting and includes Python overhead/inline validation.

Compatibility covers permissions, xattrs, hard links, symlinks, open-file unlinking, atomic replacement, Unicode and case behavior. Durable writes require `F_FULLFSYNC`; other creates are buffered and read/metadata caches are warm. Flush success does not prove power-loss recovery. Image I/O is unmeasured in this release.

## Installed dependencies

`installed_dependencies` uses the checked-in package lock to install a real `node_modules` tree. It requires Node 24 or newer, the npm JavaScript entrypoint, and an existing isolated npm cache containing the locked packages. Missing cache entries fail preparation; the suite does not download packages or run package lifecycle scripts.

```sh
python tests/perf/native_suite.py \
  --binary /path/to/installed/stallionfs \
  --scratch /path/to/apfs/scratch \
  --output /path/to/new-result.json \
  --fixtures installed_dependencies \
  --node /path/to/node \
  --npm /path/to/npm/bin/npm-cli.js \
  --npm-cache /path/to/isolated-npm-cache
```

Installation, the fixture's `check.cjs`, and a TypeScript CLI version check run before measurement. The matching locked TypeScript platform package must be installed; a successful npm exit alone is insufficient. Results record the actual file count, bytes, canonical source-manifest hash, dependency versions, lock hashes, Node/npm versions, commands, and cache path. Runtime hashes cover the Node executable and npm entrypoint/package manifest; the entire npm package tree is not pinned. The cache is retained. The separate `dependencies_100k` fixture remains synthetic and does not represent installed packages.

The npm cache may receive npm metadata and logs. Keep it outside personal projects. Setup failures retain their command receipts; uncertain child completion also retains the disposable fixture for inspection.

Both npm version inspection and installation use the disposable project prefix and empty user/global configuration files. The manifest hash is SHA-256 of UTF-8 JSON with sorted keys and compact separators; it identifies the observed snapshot, not a saved copy of its contents.

## Native clone sharing

On macOS, the native suite observes regular-file data-stream clone attributes through the
already-open validation descriptors. Destination attributes are compared with
the post-copy source. The harness requires positive sharing evidence from StallionFS and `cp -cRp`
for every data-bearing regular-file stream. This is a validation requirement,
not a no-fallback command contract: macOS `cp -cRp` may use `copyfile`. Positive
sharing applies to the measured streams and does not make its command policy
equivalent to mandatory cloning. Ordinary `cp`, `ditto` and `rsync`
record sharing separately from copy correctness. Unsupported attributes and
zero identifiers remain unknown. Empty and observed holes-only streams are not
positive evidence; a tree with no qualifying streams remains unknown.

Matching nonzero clone IDs and full-sharing flags do not establish resource-fork
sharing or disk-space savings. Observations are sequential, not atomic. Every
pair's raw attributes and returned masks are retained as gzip/base64 JSON Lines
with an uncompressed SHA-256 and byte length. Encoding occurs outside timing
and streams directly into compressed storage. The exporter validates these
records before replacing explicitly selected path prefixes. Numeric scan output
is also validated and preserved byte for byte.

## Linux/OpenZFS native references

Linux supports `copy/cp`, `clone/cp-clone` and `delete/cp` for
`dependencies_100k`, `git_50k_2gb`, `cache_200k_10gb`, `docs_5k_100mb`
and `dataset_2k_50gb`. Ordinary copy defaults to the docs fixture. Git, cache
and dataset copies require explicit `--operations copy`. Select one workload
and method per report, with warm cache, ten direct timing samples, ten GNU Time
resource samples, one run, and no StallionFS binary or worker-count option.

Use a writable Linux/OpenZFS dataset with sufficient free space, GNU cp and GNU
Time. The dataset must support POSIX ACLs, user xattrs and observable sparse
holes. The Git fixture also requires `/usr/bin/git`. Use a fresh report path
and set the per-command timeout for the selected workload.

```sh
python tests/perf/native_suite.py --scratch /path/on/zfs \
  --output /path/to/new-copy.json --fixtures git_50k_2gb \
  --operations copy --copy-tools cp --cache warm --samples 10 --runs 1 --timeout 600

python tests/perf/native_suite.py --scratch /path/on/zfs \
  --output /path/to/new-clone.json --fixtures docs_5k_100mb \
  --operations clone --copy-tools cp-clone --cache warm --samples 10 --runs 1 --timeout 120
```

`gnu-cp` executes `/bin/cp -a --reflink=never -- SOURCE DESTINATION`.
`gnu-cp-reflink` executes `/bin/cp -a --reflink=always -- SOURCE DESTINATION`;
an unsupported clone fails rather than falling back to byte copy. Both retain
the same content, metadata, POSIX ACL/xattr, hardlink, sparse, independent-inode,
unchanged-source and sentinel checks. Missing required source metadata or hole
coverage refuses measurement. A destination metadata or hole mismatch, including
unobservable hole ranges, invalidates the sample and prevents a complete
ordinary-copy summary.

The Git fixture is generated locally. Before treating separate reports as the
same workload, require matching `metadata_preparation[].source_payload_sha256`
values, including the `.git` payload, and verify comparable metadata and hole
coverage separately. A matching profile name alone cannot establish equality.

For deletion, `gnu-rm` times `rm -rf --one-file-system -- TARGET` on a fresh
independent operand prepared with `gnu-cp` outside timing. The runner checks
space before each setup copy and rechecks the owned paths and mount inventory
before running the command. A command, raw measurement or validation failure
in a clone or delete cell stops collection and retains the fixture and journal.
Do not resume or rerun a failed cell.

Clone evidence has separate outcomes:

- Each row records required-reflink API acceptance from the exact command's exit
  status. Exit zero remains API evidence even if resource parsing or subsequent
  semantic validation fails; it does not make that measurement valid.
- Read-only `zpool get` observations bracket the first command and its strict
  validation, outside timing and before removing the first destination. The
  `zpool` executable is pinned before and after collection. Positive changes in
  both `bcloneused` and `bclonesaved`, on the same pool GUID with the feature
  active, corroborate that pool interval. A changed GUID stops the cell and
  retains the destination. Missing, stale, malformed or decreasing counters
  remain inconclusive; feature state or ratio alone is insufficient. There is
  no polling, forced transaction sync, property change or fallback.
- Per-file full physical sharing remains unknown. Aggregate pool counters do
  not identify every shared extent or establish exclusive storage savings.
  Linux does not use Darwin clone attributes, and unavailable FIEMAP/FIBMAP
  observations are not required. The macOS sharing gates above are unchanged.

Report `passed` describes collection and semantic validity, independently of
pool corroboration. Stale aggregate counters do not negate API acceptance; any
physical-optimization claim remains inconclusive without corroboration. GNU
documents required-reflink behavior in its [coreutils source](https://github.com/coreutils/coreutils/blob/v9.7/src/copy.c);
OpenZFS documents the aggregate [pool counters](https://openzfs.github.io/openzfs-docs/man/v2.4/7/zpoolprops.7.html).

The methods produce separate descriptive summaries, with no paired verdict
or product comparison. Keep an existing ordinary-copy reference intact when
adding clone evidence; do not pool statistics or recollect ordinary copy merely
because other source changed. The retained documents-tree measurements above
apply only to the recorded copy and clone cells.
Any published reference needs its measured source identity, raw evidence hashes,
host/guest context and independent verification, with private paths removed.

GNU Time resource samples retain raw output and convert RSS KiB to bytes exactly
once. Process RSS excludes ARC, kernel and guest/host caches; ARC/meminfo are
context rather than whole-system peak memory. Warm validation reads do not
guarantee residency. A Linux VM backed by a macOS APFS disk file is a VM reference,
not bare-metal or causal filesystem performance evidence. Linux ACLs and user
xattrs do not establish Darwin ACL/resource-fork equality. The macOS
`/usr/bin/time -lp` host-access readiness issue does not change the Linux GNU Time
wrapper or authorize broader permissions.

## Native report storage

During a run, `--output result.json` writes `result.json.journal` and
`result.json.manifest`. The journal appends raw measurements and subsequent
validation results; the manifest records the last committed prefix and its
SHA-256. Previous measurements are not rewritten at every checkpoint. The runner
keeps the current comparison in memory and writes the usual schema 1
`result.json` once at completion, including handled failures.

Keep the journal and manifest together. Interrupted or failed writes retain
their evidence; readers reject a truncated, changed or uncommitted tail. Runs
cannot resume from a journal. These checks do not establish power-loss recovery.

To export a large report without loading it all into memory, pass its manifest:

```sh
python tests/perf/export_native.py /path/to/result.json.manifest \
  /path/to/new-export.json --alias /path/to/private/root SCRATCH
```

The export uses the same schema and measurements, with explicit path
substitutions and provenance hashes. Review the content before publishing;
unrecognized strings are not automatically scrubbed. Regular JSON input remains
supported. Output paths must be new.
