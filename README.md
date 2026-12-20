# stallionfs ALPHA
**STILL IN DEVELOPMENT! DO NOT USE IN A PRODUCTION ENVIRONMENT!**

stallionfs provides native file operations and prepared Git workspaces on macOS.

[Usage](docs/usage.md) · [Storage and recovery](docs/storage.md) · [0.7.0 user guide](docs/user-guide-0.7.0.md) · [Draft release notes](docs/release-notes-0.7.0.md) · [Issues](https://github.com/alvinhhh/stallionfs/issues)

## Highlights

- Clone files and folders with APFS copy-on-write.
- Copy file data and metadata, including between compatible volumes.
- Move, swap and delete paths, or list mounted volumes.
- Install dependencies once and reuse them across workspaces.
- Clone a whole APFS workspace volume without copying every file.
- Snapshot managed workspaces and roll back while retaining the previous state.
- Opt into recoverable cleanup of explicitly closed workspaces.
- Count files and sizes with native bulk metadata reads.

APFS copy-on-write shares unchanged data on disk. Each workspace has its own Git repository and branch; edits in one don't affect the others.

## Usage

Use `sfs`; `stallionfs` remains available.

```sh
sfs copy source destination
sfs clone project project-copy
sfs move project-copy old-project
sfs delete --recursive old-project
sfs volumes
```

Run a quick comparison in disposable storage:

```sh
sfs benchmark --samples 10 --scratch /path/to/scratch --output benchmark.json
```

`--list` lists existing cases. `--full` collects the existing campaign and reports required coverage gaps; it needs explicit Node, npm and offline-cache inputs.

Destinations are exact paths. Copies, clones and moves refuse to overwrite existing files; `move --replace` and `move --exchange` are explicit alternatives. Use `--jobs 1` with copying, cloning, deletion or scanning for lower CPU use. See [file operations](docs/usage.md#file-operations) for options and supported filesystems.

Prepare a clean checkout, then start working in a copy:

```sh
seed=$(sfs prepare /path/to/project --key node22-npm10-v1 --image-size 8 -- npm ci)
workspace=$(sfs create "$seed" --name fix-parser)
cd "$workspace"
```

The command after `--` runs once during preparation. Change `--key` when you change the toolchain or setup environment. A new source commit gets a new seed automatically.

`--image-size 8` creates workspaces as separate 8 GiB APFS volumes and requires macOS 26+. Omit it to use ordinary folders. See [disk-image workspaces](docs/usage.md#disk-image-workspaces) for capacity and mounting details.

To count files and their total logical size:

```sh
sfs scan /path/to/folder
sfs --json scan /path/to/folder
```

The scanner counts symlinks without following them and skips nested volumes.

Leave the workspace and stop processes using it before removal. To remove, restore, or clear old trash:

```sh
sfs list
sfs remove WORKSPACE_ID
sfs restore WORKSPACE_ID
sfs gc                 # Preview trash older than 24 hours
sfs gc --yes           # Delete that trash
```

Files are stored in `~/Library/Application Support/stallionfs`. Set `STALLIONFS_HOME` or pass `--root` to use another location. Use `--json` before the command name for structured output.

With `sfs --json run WORKSPACE_ID -- COMMAND`, the child's stdout streams to stderr so stdout stays a single JSON receipt. Without `--json`, child stdout streams to stdout as usual.

## Installation

Requires macOS, Python 3.11+ and Xcode Command Line Tools when building from source. Workspace storage must be on APFS. Install from source:

```sh
git clone https://github.com/alvinhhh/stallionfs.git
cd stallionfs
python3 -m venv .venv
.venv/bin/pip install .
source .venv/bin/activate
```

Source and editable installs build a pinned private Git dependency targeting macOS 13 without installing system files. The first build downloads verified upstream source archives. Wheels include that dependency and its corresponding source; their macOS tag reflects the highest deployment target in the complete payload. Ordinary Git operations retain the selected Git provider's configuration and authentication behavior. Providers supporting configured hooks use the packaged runtime with the provider's live default paths. See [dependency builds](CONTRIBUTING.md#git-dependency) for offline inputs and rebuilding the delivered source.

## Performance

[Offline C image measurements](tests/perf/image-workloads.md) compared
[a708e110d616](https://github.com/alvinhhh/stallionfs/commit/a708e110d6163b12bc7786b3af5092a1b71c91bb)
→ [f9152ab4f51c](https://github.com/alvinhhh/stallionfs/commit/f9152ab4f51cc777667e8e9f620e9563c77c4efb)
on three hosted Apple silicon and Intel Macs, with 24 workloads and ten pairs
each. The candidate was faster in 718/720 elapsed pairs and used less CPU in
720/720 pairs. Per-machine medians of equally weighted workload speedup ratios
ranged from 3.36–6.45× elapsed and 4.69–7.09× CPU. These are not combined
application speedups or native-tool comparisons.

[Memory and read outcomes were mixed](tests/perf/image-workloads.md#results-across-workloads).
Peak RSS increased in 5/24, 11/24 and 9/24 workloads on macOS 15 arm64,
macOS 27 arm64 and macOS 26 Intel respectively. On each machine, read bytes
were lower/equal/higher in 13/8/3 workloads. The measurements cover the C image
API and importer, excluding mounted FSKit requests, installed command startup,
network transfers and other filesystems. They do not qualify current source
or an installed release.

[November 15: three private CLI document-clone comparisons against ditto](docs/performance-cli167-ditto-20261115.md).

macOS 27 arm64 · warm generated fixtures · October 29–30, 2026 (UTC). Median elapsed times include command startup; each row has ten timing pairs and ten separate resource pairs. These results describe the pinned measured executable; build provenance and exact commands are linked below.

| Operation | Native reference | Native | stallionfs |
| --- | --- | ---: | ---: |
| [Copy a 4 KiB file](tests/perf/results/ordinary-copy-tiny-20261030-arm64.json.xz) | `cp -Rp` | 7.157 ms | 9.539 ms |
| [Move a 4 KiB file](tests/perf/results/native-move-tiny-direct-controls-20261030-arm64.json.xz) | `mv -n` | 3.731 ms | 4.361 ms |
| [Scan a flat 20k-file fixture](tests/perf/results/native-scans-20k-20261030-arm64.json.xz) | Recorded find/stat | 11.416 s | 33.169 ms |
| [Scan a nested 20k-file fixture](tests/perf/results/native-scans-20k-20261030-arm64.json.xz) | Recorded find/stat | 12.137 s | 17.766 ms |
| [Scan a deep40 20k-file fixture](tests/perf/results/native-scans-20k-20261030-arm64.json.xz) | Recorded find/stat | 12.615 s | 34.431 ms |
| [Clone 5,002 document files, explicit `--jobs 2`](tests/perf/results/native-clone-docs-jobs2-20261029-arm64.json.xz) | `ditto --rsrc --extattr --acl` | 763.839 ms | 356.793 ms |
| [Delete a generated repository tree](tests/perf/results/native-delete-repository-20261030-arm64.json.xz) | `rm -rf` | 2.491947 s | 1.612499 s |
| [Delete a generated build-cache tree](tests/perf/results/native-delete-cache-20261030-arm64.json.xz) | `rm -rf` | 10.526252 s | 6.966327 s |
| [Delete a generated 50 GB dataset tree](tests/perf/results/native-delete-dataset-20261030-arm64.json.xz) | `rm -rf` | 114.774 ms | 85.604 ms |

[Detailed results](tests/perf/README.md). Scan results apply only to the recorded find/stat recipe.

[Document copy (hosted M1): 43% less elapsed time, 1.9% lower peak process memory. CPU inconclusive.](tests/perf/README.md#hosted-m1-document-clone-screen)

## Contributing

[Open an issue](https://github.com/alvinhhh/stallionfs/issues) for bugs or feature requests. See [CONTRIBUTING.md](CONTRIBUTING.md) for build instructions and tests, or [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

StallionFS code is [MIT](LICENSE). Bundled Git is GPLv2; the runtime includes component licenses and corresponding source. See [dependency builds](CONTRIBUTING.md#git-dependency). Maintained by [@alvinhhh](https://github.com/alvinhhh).
