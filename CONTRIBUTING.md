# Contributing

Open an issue with the macOS version, filesystem, Python version, command and smallest example that reproduces the problem. Remove tokens, private paths and repository contents before sharing logs.

For code changes, use a Mac with APFS and run:

```sh
python3 -m pip install -e .
python3 -m unittest discover -s tests -v
python3 -m compileall -q stallionfs
```

Reinstall after changing native C code; both the extension and CLI need rebuilding.

## Git dependency

Source, sdist and editable builds compile the pinned Git dependency for the current arm64 or x86_64 host. The recipe targets macOS 13 and uses the macOS system curl library with pinned public headers. The complete wheel may require a newer macOS version because of the Python toolchain used for its extensions; its platform tag is computed from the actual binaries.

The first build downloads the two archives pinned in `stallionfs/_git_sources.py`. For an offline source build, put those exact archives in an owned directory and set `STALLIONFS_BUILD_INPUTS` to it. The remaining patches, headers manifest, configuration and alias source are included in the sdist. No global package or system Git installation is changed.

Each built runtime contains `SOURCES.txt`, both component licenses, a sanitized Git source archive, the complete patches, eleven curl headers, and an archive of the exact build scripts with their original paths. `SOURCES.txt` describes rebuilding entirely from those delivered files through `--delivered-sources`; that mode has no download fallback. The sanitized source omits optional non-build contributor instructions and retains dated notices for modified files. The manifest records the original archive, sanitized source, patches, recipe, final modified source and payload as separate identities.

The Python package's regular-file runtime is separate from a signed native companion. An app uses its own private Git and corresponding source, and does not copy the wheel's `_git` tree. Keep the complete adjacent `.sources` directory with the app in the same distributed ZIP or disk image. Generic Git inspection does not grant native creation or recovery authority. Native compatibility and installed-runtime qualification remain separate checks.

### CI component publication

The installed CI matrix consumes an exact qualified component for its architecture before building the current wheel. Publish source and component updates in this order:

1. Prepare the source commit with a new immutable component URL and its final archive, manifest and qualification digests. Use a new component tag; preserve existing tags and assets.
2. Push only that tag, pointing to the prepared commit. The Checks workflow runs ordinary tests on pull requests and pushes to `main` or `stable`; a component tag push does not start that matrix.
3. Publish the component prerelease at that tag. Verify the public download's bytes, archive digest, finite manifest and corresponding source against the prepared commit.
4. Fast-forward the pull request branch to that same commit. Its newly triggered tests can now fetch the published component.

Intel qualification requires a separate explicit first-attempt dispatch pinned to the reviewed source SHA. Its metadata queries have a single bounded invocation, and timeout or capture failure stops the job. A failed diagnostic artifact does not qualify a native input. Register an Intel component only after its actual build, campaign and complete evidence pass review; ordinary Intel CI continues to refuse a missing qualified component.

On macOS 26+, include the disk-image tests:

```sh
STALLIONFS_TEST_IMAGES=1 python3 -m unittest discover -s tests -v
```

They create disposable APFS images, exercise mount recovery and fill a 1 GiB test volume. Allow at least 3 GiB of free space.

### Hosted source install

On the upstream repository, dispatch Checks from a branch containing the reviewed workflow and pass the full SHA of the selected commit.

```sh
gh workflow run checks.yml --repo alvinhhh/stallionfs --ref BRANCH \
  -f mode=source-install -f expected-source-sha=FULL_COMMIT_SHA
```

On macOS 15 ARM64 with Python 3.12, this mode runs the README's venv and `pip install .` commands against a fresh archive of the selected commit. The build downloads the pinned upstream sources and compiles the private Git dependency. From outside the source directory, the job checks the new venv's `sfs`, version, help, and the complete missing-app report from `sfs doctor --installation`. The report must exit 1 and leave the new store path absent. This covers the source CLI install on that runner. App installation, FSKit enablement, and release qualification have separate checks.

### Hosted ImageSpace diagnostic

The Checks `image-space-repeat` manual mode builds and admits the current installed wheel with the ordinary CI setup on macOS 26 ARM64 and Python 3.11. After pushing the reviewed commit to a branch, dispatch it with its full SHA:

```sh
gh workflow run checks.yml --repo alvinhhh/stallionfs --ref BRANCH \
  -f mode=image-space-repeat -f expected-source-sha=FULL_COMMIT_SHA -f repeat-count=20
```

This repeats only `test_images_space.ImageSpace.test_volume_full_preserves_existing_data_and_other_images`, selecting `STALLIONFS_TEST_SNAPSHOT_OBSERVATION=enospc-sibling-detach`. The count accepts integers 1–20. Each invocation has a fresh Python child, temporary directory and existing diagnostic collector. Each child has a 180-second outer limit; the job has 90 minutes for at most 20 children, existing setup limits and evidence transfer. Existing test commands and collector limits (four failure attempts, 12 seconds, existing byte caps) remain unchanged.

The run stops on the first test failure, skip, incomplete mapping/holder observation, unaccounted direct child, or uncertain fixture cleanup. Incomplete observations retain the fixture before normal test cleanup; the runner never retries a test, forces an eject, signals an observed helper, or assumes a shared helper belongs exclusively to the test. Failed fixtures remain on the ephemeral worker until it is reclaimed. The artifact contains raw command streams/receipts, bounded observations and result summaries, not disk images. Download it before the one-day retention expires.

A passing diagnostic reports only the requested exact-case invocations. It cannot replace the six installed jobs, three sanitizer jobs, or their six required aggregate checks. Ordinary pull request and push discovery, assertions and per-command limits are unchanged. Intel installed qualification has a 45-minute whole-job budget: run 43531158583 reached its previous 30-minute limit while tests were still completing after about 41 seconds of setup. The additional 15 minutes provides bounded suite and transfer headroom; it is not evidence of a performance improvement or a guaranteed pass. Other job budgets are unchanged.

On macOS 27+ ARM64 with a selected macOS SDK 27+, discovery also compiles and runs the direct FSKit callback suite with and without `STALLION_CONTEXT_HANDLERS`, then checks both ordinary read-only extension builds. Select the required Xcode through `DEVELOPER_DIR` or `xcode-select` before invoking tests. To run only this suite:

```sh
python3 -m unittest discover -s tests -p test_fskit.py -v
```

Unsupported runtimes and SDKs report a capability skip. Compiler failures, unexpected warnings and callback assertion failures fail the test. Failed fixtures and command receipts remain at the path printed by the test; CI uploads only the captured command diagnostics. These checks do not establish installed client-context delivery or kernel routing. Hosted FSKit coverage requires a job whose actual runtime and selected SDK pass the capability gate; a runner label alone is insufficient.

Keep changes focused. Add a regression check for behavior that can lose or share user data. Keep implementation, tests and related documentation together.

Performance checks live in `tests/perf`. Keep locked fixtures and raw samples when changing published performance numbers. Count seed preparation and complete deletion separately from workspace startup. Report regressions as well as improvements.

Contributions are licensed under the project's MIT license.

### Installed suite closure

The ordinary installed suite runs through `tools/ci_test_entry.py`. Its supervisor
uses the existing matrix job allocation, anchored before checkout, less a
130-second reserve for cleanup, receipt finalization and bounded collection/upload. Setup, sparse metadata
work and the two synthetic probes consume that same allocation. Sparse metadata
runs before the suite with its existing nine-minute and 300-second CPU caps.
Only its actual elapsed time is deducted. The allocation file is exclusively
created before checkout, bound to the job, worker and attempt, and retained with
a digest; ordered phase receipts reject replay, mixed state and reset anchors.
This detects accidental inconsistent CI evidence, not a malicious runner that
can rewrite all retained evidence. The build helper's 600-second cap
is unchanged and does not govern the full suite.

A passing probe and an expected assertion-failure probe use the same installed
admission, diagnostics close, final admission, accounting and exit path as the
suite. Probe receipts are separate from qualification. The suite retains required
skip and contextual-success gates. Any close or admission exception fails it.

The `suite-closure-*` artifact records bounded phase events, direct-child status,
per-stream EOF, capture limits and uncertainty. Three delayed post-suite snapshots
include at most 64 threads and 64 frames per thread, with all paths and source text
redacted. The original 300-second during-suite watchdog remains enabled. Additional
diagnostic records are capped at 1 MiB; suite console capture is capped at 16 MiB.
A valid exit request alone is insufficient: success requires actual reaping and
EOF on both streams. Direct-child closure does not establish escaped-descendant or
shared-service closure. Deadline, cancellation, invalid markers and incomplete
capture remain failures. These observations do not identify the cause of a prior
hosted stall or substitute for supported-platform qualification.

Suite totals are recorded before close/admission and must match final accounting.
Records use exact typed schemas, reject duplicate JSON keys, and bind invocation,
mode, direct child identity and monotonic launch interval. Durable failure receipts
retain malformed collection and allocation refusals. No probe certifies the suite.

Runtime seal verification and doctor retain their post-test ordering inside the
installed child admission phase; failures prevent qualification. Sanitizer workers
retain their separate post-test runtime/doctor step. Failure diagnostics retain their separate artifact names and validators. Each tail
action has a one-minute cap and is admitted only if its full cap fits the original
job deadline with cleanup space. Slow actions consume the shared tail; exhaustion
refuses subsequent actions and retains failure receipts rather than extending it.
