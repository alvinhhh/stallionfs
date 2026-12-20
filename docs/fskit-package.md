# Unsigned FSKit development package

This recipe assembles a containing app and nested FSKit extension for the
adapter described in [fskit-readonly.md](fskit-readonly.md).
It uses host ID `com.alvinhhh.stallionfs` and module ID
`com.alvinhhh.stallionfs.module`. The default package profile uses filesystem
short name `stallionfs`; `--profile private-sfsro27` explicitly selects the private
test type. Packaging is preparation for controlled qualification, not an installer.
The read-only recipe below does not qualify writable workspace creation.

The module declares `FSActivateOptionSyntax` with `shortOptions` set to `o:`.
The system mount tool requires this activation syntax before it can activate
an FSKit volume. The native controller uses `/sbin/mount -F -t stallionfs` to
select FSKit explicitly and prevent fallback to a legacy filesystem helper.
This metadata and routing do not establish mounted correctness.

First complete the offline recipe in that document in a Bash session. Keep its
successful output directory, three fixture files, source hashes and compiler
logs. Current production extensions accept supported validated format-0.6 images.
Generated `FixtureIdentity.swift` belongs to the offline helper and historical
fixture-restricted builds; it is not a restriction on the current public factory.
Keep fixture images and identity files outside the app bundle, and do not
substitute an older extension binary for the current reviewed source.

From the same repository root and Bash session, choose an explicit development
bundle version. The value below is an example for a disposable package, not a
claim about an installed version or permission to replace an app.

```bash
package_version=2
test ! -e "$experiment_out/package-host"
test ! -e "$experiment_out/StallionFS.app"
"${swift[@]}" -warnings-as-errors -parse-as-library \
    filesystem/fskit/Host.swift -o "$experiment_out/package-host"
python3 -I -B tools/package_fskit.py \
    --host "$experiment_out/package-host" \
    --extension "$experiment_out/readonly-extension" \
    --out "$experiment_out/StallionFS.app" \
    --bundle-version "$package_version" \
    --profile private-sfsro27 --access-policy read-only
```

This adds one host compilation and one packaging invocation. Packaging performs no compilation or extension execution. It uses bounded
`lipo`, `nm` and `otool` inspection of private copies of the exact executable bytes. It creates only a fresh output app, copies
the two executable byte streams, and fills the bundle-version fields in the two
Info.plist templates. It refuses an existing destination, never replaces an app,
and retains partial output on failure. Do not retry into that partial output.
The manual recipe does not impose an overall deadline or output cap.

Both executables must have matching, nonempty architecture inventories drawn
from `arm64`, `arm64e` and `x86_64`. Inventory order does not matter. Every slice
must have exactly one modern `LC_BUILD_VERSION` command for macOS (numeric
platform `1`), a numeric minimum OS and SDK, and an SDK at least as new as that
slice's minimum. Legacy-only, missing, duplicate or conflicting deployment
metadata is refused. Versions accept one to three numeric components;
`27`, `27.0` and `27.0.0` compare equally. Different compatible slice minima and
SDKs are allowed.

Each executable minimum must be no greater than its own generated plist's
`LSMinimumSystemVersion`; the containing app's declared minimum must be at least
the module's declared minimum. The current templates remain `27.0`. An executable
requiring `26.0` is compatible with that declaration; one requiring `28.0` is
refused. These structural checks run even without a manifest. Actual ordinary
Host/module test evidence is arm64/macOS 27 only. Synthetic universal test cases
cover parsing and admission; they do not qualify installed Intel, universal or
arm64e FSKit behavior or change the Intel CLI contract.

Each inspection tool has a 30-second deadline. A nonzero exit, invalid UTF-8 or
complete output larger than 1 MiB is an error. This accepted-output limit does
not cap temporary-file growth while the tool runs. Input substitution, a
host/module inventory mismatch, an unsupported platform or an incompatible
minimum is an error before output creation. Packaging never launches either
executable.

## Optional candidate manifest

Add `--manifest-out "$experiment_out/candidate.json"` to either packaging command
to write an external unsigned assembly receipt. The path must be a fresh `.json`
sibling of the output app with the same existing resolved parent. No receipt is
created by default. Missing/different parents, paths inside the app, existing
entries and dangling or final symlinks are refused. The packager never creates
manifest parent directories or overwrites an entry.

The schema-1 JSON has kind `fskit-unsigned-assembly-candidate` and assembly
`no-signing-performed`. It records the package profile/version, filesystem short
name, controller protocol, derived factory policy, sorted architecture inventory,
and each artifact's bundle ID, declared minimum, per-slice platform/minimum/SDK
and `pre_sign_input_sha256`. `pre_sign_package_files` lists all four package paths
and SHA-256 hashes of their verified staged bytes. Executable hashes equal the
corresponding input hashes. Serialization sorts keys and ends with a newline;
there are no timestamps, absolute paths, source-tree claims, account identifiers
or credentials. The existing module factory declaration is unchanged.

The parent directory is held open and the manifest leaf is exclusively reserved
without following a final symlink, at mode `0600`, after input/template inspection
and before app assembly. JSON is written only after all four app files are
written and verified. The retained descriptor must remain a regular single-link
file, match its named entry, and pass complete-write/readback checks. A short
write, replaced/unlinked entry or manifest failure fails the whole invocation;
`Unsigned package: PATH` is printed only after optional manifest completion.
A later assembly or manifest failure can leave a partial app and an empty or
incomplete reserved manifest, or a complete app without a valid receipt. Only an
exit-zero invocation yields a completed candidate receipt. Keep failed outputs
for diagnosis and choose fresh paths for retries; the packager does not remove
or rewrite replaced entries. Directory anchoring protects this manifest write
from subsequent parent-path substitution; it does not establish protection
against arbitrary hostile replacement of the app's directory ancestors.

App staging directories intentionally remain private `0700`; this command does
not normalize shared-installation permissions. “Pre-sign” identifies the
build/package input boundary: the packager performs no identity signing, while
the linker may already have added ad-hoc executable signatures. The receipt
neither validates those signatures nor proves they are absent. External JSON
can be edited and supplies no authenticated authority, trusted signing,
notarization, installed module identity or ordinary-install qualification.
Signing can change executable bytes; retain separate final hashes for a later
signed/notarized artifact. The runtime controller does not trust this receipt.

Normal host launch retains the AppKit run loop. `--discover-json` instead uses
public FSClient inventory discovery before initializing NSApplication. Its
completion and deadline share a single gate; package/signature inspection runs
on a background queue. Nil inventory, fetch failure, malformed metadata and
timeout are errors. Package metadata and the complete JSON result each have a
1 MiB transport limit; exceeding it fails the inventory without omitting modules.
The controller owns this helper, captures output and reaps it after completion
or interruption. Building the host does not launch or activate an extension. The module keeps path-resource
support, `FSRequiresSecurityScopedPathURLResources=true`, and no block-resource
support. Its existing security-scope handling and read-only image open are
unchanged. The required flag preserves the installed module's scoped-resource
policy. Actual scope delivery, acquisition, lifetime and mounted access remain
unverified; packaging does not exercise them. Experimental bundle version 2
distinguishes this test bundle from version 1, not a product release.

`Module.entitlements` declares only the existing sandbox and FSKit capability.
`Host.entitlements` is empty. These are templates for later reviewed signing,
not applied permissions. Any provisioning profile, certificate selector and
profile-derived team/application identifiers must remain external inputs.
No profile, private key, team/device identifier or signing credential is bundled
by this recipe. “Unsigned” means no identity-signing action or bundle seal is
performed; the compiler/linker may already have produced ad-hoc executable
signatures. Those do not establish FSKit entitlement authority.

Before an existing-ID update, establish the exact installed bundle/version,
registration and enablement state; retain a verified backup; choose the intended
new version, filesystem short-name behavior, activation-option compatibility
and minimum-system requirements; validate the existing profile
and signing eligibility against the final package; and qualify the signed
artifact and restoration procedure. The same module ID can collide with the
existing installation, so do not register this second copy or replace the
installed app merely because packaging succeeded. No new identifier or account
registration is presumed necessary. The package has not established mounted
correctness, writable operation, ordinary installation or distribution readiness.

## Writable controller packages

A writable production extension must be compiled with both
`-D STALLION_CONTEXT_HANDLERS` and `-D STALLION_CONTEXT_WRITES`. Neither or just
one flag leaves the public factory read-only. Caller context, admitted resource
write access and retained item-open mode remain independent runtime checks.
Do not use diagnostic write flags or fixture identity hooks in the product.

Using the same selected SDK/tool arrays and ordinary `image.o` from the offline
recipe, build the current public writable factory and normal Host explicitly:

```bash
"${swift[@]}" -warnings-as-errors -D STALLION_CONTEXT_HANDLERS \
    -D STALLION_CONTEXT_WRITES -parse-as-library -application-extension \
    -Xlinker -e -Xlinker _NSExtensionMain \
    filesystem/fskit/Extension.swift filesystem/fskit/Volume.swift \
    "$experiment_out/image.o" -o "$experiment_out/writable-extension"
"${swift[@]}" -warnings-as-errors -parse-as-library \
    filesystem/fskit/Host.swift -o "$experiment_out/writable-host"
python3 -I -B tools/package_fskit.py \
    --host "$experiment_out/writable-host" \
    --extension "$experiment_out/writable-extension" \
    --out "$experiment_out/WritableStallionFS.app" \
    --bundle-version "$package_version" --profile production \
    --access-policy contextual-writes
```

These outputs must be fresh private preparation paths. This builds and assembles
an unsigned candidate only. Shared-release directory permissions, distribution
signing, installer/CLI delivery and installed qualification remain separate.

For a qualified writable build, package with `--profile production
--access-policy contextual-writes`. The optional access-policy argument is a
consistency assertion: packaging derives policy from the exported factory marker
selected by the actual compiled both-flags branch. Every architecture must expose
exactly one matching defined marker. Missing or stripped markers, contradictory
markers, mixed architecture policies and a falsely requested policy are rejected.
The plist records the derived policy, architectures and explicitly pre-sign input
digest. Signing can change executable bytes; that digest is build traceability,
not a post-sign identity assertion. The final signature seals executable and
derived declaration together. Final artifact qualification can repeat the same
compiled-profile inspection on the signed executable. This does not grant write
authority. The controller requires the derived declaration and protocol 1, checks the package
signature, OS minimum, exact discovered bundle URL/ID/version/signing identity,
enabled state and absence of enabled short-type collisions. Discovery alone
does not establish writable behavior or attest an exact live adapter session.
First managed use also verifies the prepared Git branch/commit and performs a
real write/fsync/remove probe through the mounted repository path. Acceptance is
durable and required even when the first mount follows installation recovery;
failed checks retain the installed image and unresolved probe record. Later
accepted writable sessions may legitimately change branch and content.

Contextual creation access accepts `addFile` and `addSubdirectory`, separately or
together, on linked owner directories with write/search mode bits, no special
mode bits or opaque ACL, and only supported BSD flags. This includes the linked
root without a namespace parent ID. Creation access requires a mounted writable resource; every combined
right still passes its original permission checks. On regular files the SDK's
`addSubdirectory` bit remains `appendData` under the existing file policy.
Directory construction checks `addSubdirectory` and search through that same
policy. Installed mkdir routing and persistence require separate qualification;
direct callback tests do not establish them.

File, directory and symbolic-link creation accept optional access, modification
and birth times in the initial creation transaction. Each concrete signed second
and nanosecond value is preserved exactly, including zero and negative seconds.
Omitted times and the child's ctime use the core creation sample; the parent's
mtime/ctime use that sample independently of restored child times. Invalid
nanoseconds and mixed unsupported fields reject the entire request. Fields are
acknowledged only after both complete SDK result roles and the commit validate.

Creation still requires explicit owner mode/UID/GID and the original parent's
write/search authority. Restrictive initial child modes do not prevent applying
supplied times. Flags may be absent or contain only `UF_NODUMP` (0x1) and
`UF_HIDDEN` (0x8000); file/directory size must be absent or zero, and every explicit
symlink size is refused. Computed fields, changeTime,
backupTime, addedTime and capability hints remain unsupported. These callback
semantics do not establish which attributes Finder or copying utilities supply,
or qualify installed copy metadata fidelity and close/remount behavior.

Contextual extended-attribute mutation accepts owned regular files, directories
(including root) and symbolic links. It requires a mounted writable resource,
owner-write mode, only supported BSD flags, no special mode bits and no opaque
ACL. Every combined access right must independently pass against the original metadata.
Directory search is required only for a separate search or creation right.
Symlink attributes belong to the link's exact held inode and pin, never its
target; a dangling or changed target does not redirect an attribute operation.

Get/list retain owner-read and ACL checks, including on read-only resources and
readable flagged or special-mode objects. Values are opaque whole values bounded
at 1 MiB; create-only, replace-only and delete policies use current committed
existence. Ordinary FinderInfo, quarantine and vendor names are supported; ACL,
security, compression and provenance namespaces remain refused. ResourceFork
mutation, including deletion, is regular-file-only; inherited nonregular values
remain readable. This does not implement named-fork streaming or FinderInfo
field transformations.

Mutation prepares the SDK free-space result before commit and acknowledges only
a verified commit. Get/list results carry values and names, not item-attribute
snapshots. Xattrs change only their stored values and ctime. Held unlinked
items retain their original pin and last-parent witness without gaining namespace
authority; detached values are not promised to survive close or crash. Linked
and root values are checked by closed read-only readback in callback tests.
Installed Finder/copy behavior, no-follow syscall routing, caching and mounted
durability require separate qualification.

Contextual removal accepts regular files, symbolic links and empty directories.
A known nonempty directory returns `ENOTEMPTY` before a transaction begins; the
core also rechecks the exact name/inode and directory emptiness during unlink.
After final-name removal, core metadata remains detached: link count zero and
no live parent/name. The retained item separately keeps its verified last-known
parent relationship, bound to that item and pin. Removal and later held-item
results use that informational parent ID with current post-transaction metadata
and the full SDK-required attributes. The relationship is published only after
a verified commit and discarded when the pin is reclaimed. It grants no
permission to use a detached directory as a namespace parent or relink an item.
Direct core edits without that verified callback relationship do not acquire it.
Contextual rename also accepts atomic replacement of an owned destination item.
The adapter verifies both name-to-inode bindings and each item's removal policy
before one core transaction. Files and symlinks can replace either nondirectory
kind; directories can replace only empty directories. All four result roles use
current post-transaction metadata and the full SDK-required attributes. A victim
losing its last name uses the same commit-bound informational parent relationship
as removal. Its held pin remains independent of the moved source until reclaim.
Renaming a path onto itself or another name of the same inode is a validated
no-op: it overwrites nothing, returns no overwritten-item snapshot and does not
start a transaction. Failures preserve the existing rollback or uncertain-outcome
rules. Direct callback tests do not qualify installed syscall or cache behavior.
Mounted snapshots and generic stale cleanup remain unsupported.

Contextual attribute setting accepts ordinary owner permission bits, `UF_NODUMP`
and `UF_HIDDEN`, and explicit access, modification and birth times, including a
request combined with regular file resize. The original item and caller must pass the owner, ACL, flags and
special-mode policy. Metadata and security access checks use that same policy;
security authorization does not implement ACL or ownership changes. Every other
requested access right still requires its original permission. Mode cannot grant
the data permission needed by a resize in the same request. Flag setting requires
WRITE_SECURITY under that original-state owner policy. Explicit zero clears flags;
omitted flags preserve them. Both requested and existing flags must fit the exact
core mask `SFS_FLAGS_SUPPORTED` (0x8001); unsupported bits are refused without
stripping. The two supported flags are dump exclusion and a GUI visibility hint;
they do not prevent otherwise eligible xattr, execution, create, link, rename or
remove operations, including flagged parents and replacement victims.

Resize and metadata changes share one transaction. Explicit times are applied
after resize, even when equal to the original times. Nanoseconds are preserved
exactly; unsupported date coercions are refused. Full SDK result attributes are
prepared before commit, and supported fields are acknowledged only after verified
success. Setter and creation results require valid flags even if the SDK result
mask omits them. An all-value no-op still requires authority and returns and
acknowledges valid requested fields, without a transaction or ctime change.
Held detached items retain their own token and informational parent relationship;
their metadata still does not survive the core handle closing. UID/GID, other BSD flags and special permission
bits remain unsupported setters; backup and added times have no on-disk
representation and remain unconsumed. UID/GID changes, ACL evaluation and full
platform authority semantics remain open. Installed chflags/fchflags, chmod/fchmod, time-setting,
Finder/copy, cache and unmount/remount behavior require separate qualification
with a newly built signed artifact; direct callbacks do not establish their routing
or qualify an existing installed artifact.

Release qualification must bind the final signed artifact to the reviewed
both-flags build and exercise two complete create/run/write/fsync/unmount/remount
read cycles through the installed module. Follow the
[installed persistence procedure](fskit-maintenance.md#installed-native-image-persistence-qualification).
Retain package identity, public inventory and command/current-image
observations. Source, fake-controller and
direct callback tests do not establish mounted persistence or distribution
eligibility. The production signing/profile, installation, enablement and mounted
qualification gates remain open until that intended artifact passes them.

The contextual writable profile authorizes regular-file execution only for the
volume owner, with owner read and execute bits (`0500`), no special permission
bits, only supported BSD flags and no opaque ACL descriptor. Both contextual
build flags,
contextual-write admission, enabled writes, mounted readiness and current writable
resource access are required. Read-only, legacy and diagnostic fixture profiles
retain their execution refusal. Every combined access right still needs its own
original permission; directory search and unrelated reads are unchanged.

Retained detached files use their exact owned pin and current inode permissions
and ACL. Their last-known parent grants no namespace or execution authority, and
a replacement path cannot supply the held victim's permissions. Access checks
grant no open modes and cannot restore an unlinked pathname. This policy is not
an execution sandbox: an external interpreter can consume readable script data.

Direct callback tests qualify these decisions and SDK result construction only.
Installed direct script/native launch, loader mappings, new-launch permission
revocation, executable replacement, retained descriptor/mapping lifetime and
remount persistence remain required qualification gates. Actual mount flags and
platform code-signature/quarantine restrictions remain independent constraints.

The SDK27 contextual interface implements sparse data/hole seek for regular
files, on both read-only and writable volumes. Mapped 4096-byte blocks count as
data through EOF, including allocated zeros and zero-filled growth tails;
unmapped blocks are holes. Queries use committed state and exact retained pins,
including detached replacement victims. They do not change atime or open modes.
Current owner/read-attributes and opaque-ACL policy applies; the callback has no
per-descriptor mode identity. This does not prove mounted write-only-descriptor
or permission-change behavior.

Negative offsets, unknown regions and nonregular items return `EINVAL`;
at/beyond EOF or exhausted data returns `ENXIO`. A hole search starting below EOF
can return EOF. The at-EOF hole policy follows Darwin's syscall description;
FSKit's callback wording does not explicitly document that exception or the
beyond-EOF errno. Installed forwarding remains a qualification gate.

One query budget covers the complete mapping traversal: 4 GiB each for metadata
read/hash work and 128 Mi checks, with cancellation and finite memory. Dense
next-hole work is linear in visited mapping metadata, not file bytes; sparse
gaps are skipped. Exhaustion returns nonpoisoning `EAGAIN`, never invented EOF.
These limits are not a guarantee that arbitrary valid large files complete.
The opt-in 10 GiB mapping-shape test encodes 2,621,440 mappings with shared raw
payload and minimum leaf occupancy; it qualifies metadata traversal only.
Actual dense 10 GiB payload/copy completion, installed seek routing and existing
sparse copy/import round trips remain separate gates. Clone support remains
pending. SDK26.2/legacy builds do not reference the new seek handler API.

## Optional self-contained CLI runtime

This recipe is for release developers assembling a private macOS arm64
candidate from reviewed inputs. For a fresh end-user installation, extract
the approved distribution ZIP and place `StallionFS.app` in `/Applications`.
See [User command link](#user-command-link) for optional command setup.

### Prepare the inputs

Run these commands at the root of the trusted checkout on macOS with
`python3` set to Python 3.11 or later. Verify the selected commit and tree
independently. The hosted binding checks the producer receipt and selected
bytes. It does not authenticate the checkout. Use absolute physical paths,
an owned input directory and exclusive control of the inputs. Check all
component and dependency digests against independent records before staging.
Hashes calculated during preparation pin those bytes for assembly.

For hosted builds, copy these three archive members into the input directory
as separate regular files. Keep their bytes unchanged and set execute bits on
the copies. Verify each copy against the admitted producer receipt.

| Archive member | Staged filename |
| --- | --- |
| `StallionFS.app/Contents/MacOS/StallionFS` | `host` |
| `StallionFS.app/Contents/Extensions/StallionFS.appex/Contents/MacOS/StallionFS` | `extension` |
| `StallionFS.app/Contents/Resources/Maintenance/stallionfs-maintenance` | `stallionfs-maintenance` |

Stage the complete set of inputs.

- `host`, `extension` and `stallionfs-maintenance` are the three matching regular
  executables from the selected build. The production extension must have both
  [writable factory flags](#writable-controller-packages). The Host and extension
  must have matching architecture inventories that include arm64. The
  maintenance executable also needs an arm64 slice. Under `filesystem/fskit/`,
  use the matching `Host.Info.plist`, `Module.Info.plist`, `maintenance_native.c`,
  `maintenance_observer.py` and `stallionfs-python.sh`. For hosted
  components, add [the producer binding](#hosted-unsigned-components) to the
  generated input JSON before assembly.
- `stallionfs-0.7.0-cp313-cp313-macosx_15_0_arm64.whl` is the source-matched
  wheel with complete RECORD, both native launchers and the `_scan` and `_image`
  extensions. Its source and benchmark-resource provenance must match the
  checkout, including `_bundle.py` and the Git build inputs. Use a fresh wheel
  after changes to that source.
- `python.json` is the retained admitted CPython descriptor for the preserved
  arm64, non-debug, traditional-GIL 3.13.18 runtime with tag `cp313`, SOABI
  `cpython-313-darwin` and extension suffix `.cpython-313-darwin.so`.
  Keep `python_root` and `license_root` as absolute paths,
  and `python_exe` set to `bin/python3.13`. Preserve the absolute paths in
  `python_archive` (install-only), `full_archive`, `python_inventory`,
  `metadata_file`, `static_receipt` and `license_records`, with the matching
  `python_archive_sha256`, `full_archive_sha256`, `python_inventory_sha256`,
  `metadata_sha256`, `static_receipt_sha256` and `license_records_sha256`.
  The license records have a nonempty `licenses` array with `path`, `sha256`
  and `size` for each file. Those paths are relative to the parent of
  `license_root`. Use unique license basenames because assembly places them
  together under `Licenses/CPython/`. Independently authenticate the archives
  and static receipt before supplying these pins.
- `private-git` and `git-tree.json` are the pre-sign arm64 companion and its
  exact captured inventory. Keep the inventory bytes as captured, including
  formatting. The inventory file's SHA-256 must be
  `9b9401eaea9d2f2b3e88c8c87509b52414b5522016c505718c050cd562725700`.
  Retain the independent static closure and local correctness receipts for
  this exact inventory. Stop if either receipt is missing, failed or covers
  another tree. The inventory is a sorted array of `path`, `type`, octal
  string `mode` and `size` rows with `sha256` for files or `link` for links.
- `git-qualification.json` is the retained qualification for that inventory.
  It requires integer `schema` 1, `inventory_sha256` equal to the inventory
  file's digest and both `static_closure_accepted` and
  `local_correctness_passed` set to true. These are operator assertions.
  The packager checks their values without reading the underlying reviews.
  The `native_create` object must match [the current Git contract](../stallionfs/_bundle.py)
  with `input_inventory_sha256` set to the same inventory digest for arm64.
  Preserve the original receipt and its independent evidence.
- `git-distribution` holds the corresponding source files in the layout
  emitted by [the Git runtime builder](../tools/build_git_runtime.py) for the
  pinned Git 2.56.0 source, curl headers and build inputs. Use retained,
  reviewed producer files, or copy the exact members listed by the preparation
  below from the `stallionfs/_git/` prefix of an authenticated wheel that
  carries them. Preserve the original bytes. In particular, use the builder's
  sanitized `sources/git-source.tar.xz`, its `SOURCES.txt` and both complete
  license texts. Retain the producer manifest with the reviewed inputs. The
  builder's `sources/build-scripts.tar.xz` contains `tools/build_git_runtime.py`,
  `tools/_git_capture.py`, `stallionfs/_git_sources.py` and `stallionfs/_bundle.py`,
  plus `alias.c`, `combined.patch`, `notices.patch`, `config.mak` and
  `header-manifest.json` under `tools/git-inputs/`. The packager checks the
  four scripts against the wheel's source hashes and the five inputs against
  the separately mapped files. When the
  assembly wheel carries Git source assets, the complete map must match those
  bytes. Otherwise the producer's review must establish license and notice
  completeness. Use the admitted companion in `private-git`.

Preserve both runtime trees' original modes, including executable regular
files at `bin/python3.13` and `bin/git`. Replace `/absolute/reviewed-inputs`
with the directory staged above. This step checks the Git inventory and
qualification, then creates a fresh `runtime-inputs.json`.

```bash
input_dir=/absolute/reviewed-inputs
umask 077
python3 -I -B - "$input_dir" <<'PY'
import json
from pathlib import Path
import runpy
import sys

inputs = Path(sys.argv[1])
packager = runpy.run_path("tools/package_fskit.py")
read = packager["_runtime_read"]
sha256 = packager["_runtime_sha"]

def pin(path):
    return {"path": str(path), "sha256": sha256(read(path))}

git = {
    "root": str(inputs / "private-git"),
    "inventory": pin(inputs / "git-tree.json"),
    "qualification": pin(inputs / "git-qualification.json"),
}
native_create = packager["_runtime_admit_git"](git, {}, architecture="arm64")["contract"]

assets = inputs / "git-distribution"
license_names = ("COPYING", "CURL-COPYING")
names = [
    *license_names,
    "SOURCES.txt",
    "sources/git-source.tar.xz",
    "sources/combined.patch",
    "sources/notices.patch",
    "sources/config.mak",
    "sources/header-manifest.json",
    "sources/alias.c",
    "sources/build-scripts.tar.xz",
]
headers = json.loads(read(
    assets / "sources/header-manifest.json",
    native_create["curl_header_manifest_sha256"],
))
names.extend("sources/" + row["file"] for row in headers)
if len(names) != 21 or len(set(names)) != 21:
    raise SystemExit("Expected exactly 21 Git source files")
sources = [dict(pin(assets / name), destination="Git/" + name)
           for name in sorted(names)]
licenses = [row for row in sources
            if row["destination"] in {"Git/" + name for name in license_names}]

runtime = {
    "schema": 1,
    "python_descriptor": pin(inputs / "python.json"),
    "git": git,
    "wheel": pin(inputs / "stallionfs-0.7.0-cp313-cp313-macosx_15_0_arm64.whl"),
    "licenses": licenses,
    "sources": sources,
}
runtime_path = inputs / "runtime-inputs.json"
with runtime_path.open("x", encoding="utf-8") as output:
    json.dump(runtime, output, sort_keys=True, indent=2)
    output.write("\n")
PY
```

Each source destination is `Git/` plus its path under `git-distribution`. The
ten fixed entries and the pinned manifest's eleven
`baseline/include/curl/*.h` entries form the entire source map. Both license
entries also appear in `licenses` with the same bytes. The packager rejects
missing or extra source entries, changed pins, wrong header sizes or digests,
mismatched build scripts or license bytes, unsupported ABIs and unsafe input
types, ownership, links or modes. Use owned directories and single-link
regular files without group or other write bits or special permission bits.
Runtime symlinks must be relative and resolve within the inventoried tree.
Stop on an admission error and resolve it with the input producer.

### Assemble the unsigned app

Keep `input_dir` from preparation. Replace `/absolute/private-candidate` with
an existing owned `0700` directory outside the input trees. Every ancestor
must belong to root or the invoking user and have no special mode bits or
group or other write access. A private child of `/private/tmp` fails this
check. Use fresh app, receipt and source sidecar paths under the candidate
parent. Replace `146` with the selected build number. Use one to three numeric
components with a positive first component and no leading zero on that component.

```bash
candidate_parent=/absolute/private-candidate
bundle_version=146
python3 -I -B tools/package_fskit.py \
    --host "$input_dir/host" \
    --extension "$input_dir/extension" \
    --maintenance-native "$input_dir/stallionfs-maintenance" \
    --runtime-inputs "$input_dir/runtime-inputs.json" \
    --out "$candidate_parent/StallionFS.app" \
    --manifest-out "$candidate_parent/candidate.json" \
    --bundle-version "$bundle_version" \
    --profile production --access-policy contextual-writes
```

For an approved cross-version release, add `--upgrade-predecessors` as
described in [Upgrade declarations](#upgrade-declarations). Assembly inspects
the supplied binaries without launching them.

The app preserves `Contents/Resources/Runtime/{CPython,Git,CLI}`. Native `sfs`
and `stallionfs` stay in `CLI/bin` and keep their existing C fast paths. Their
sibling `stallionfs-python` is a fixed `/bin/sh` helper using only quoted
relative bundle paths, `-I -B -S` and the explicit wheel bootstrap. It preserves
cwd, arguments and the helper identity needed by existing benchmark dispatch;
it does not use PATH to find Python, process `.pth` files or inherit shell
startup instructions. Unsupported direct relative/symlink helper invocations
refuse. Source/wheel installations retain their existing entry points.

Internal Git operations, including the diagnostic version call and budgeted
path, remove inherited `GIT_*` routing before setting the private executable,
helper/template directories and child-only private Git PATH prefix. Generic
preparation and user workspace commands retain their existing PATH behavior.
Caller-selected external tools/configuration remain outside the private Git
closure; no network, credential or keychain qualification is implied.

The schema-2 runtime descriptor adds a compact native-creation Git contract:
source, build-config and input-inventory hashes plus the assembled payload's
canonical tree hash and entry count. Native creation selects it from the same
companion Host used for package verification, including source/wheel callers.
Schema-1 descriptors remain usable by generic/bootstrap paths but do not grant
native branch-mutation authority. Package verification must accept that same
app under the expected publisher requirement before the first creation effect.

With this option, app directories and executables are generally `0755` and
ordinary resources `0644`. The external `candidate.json` receipt is `0600`
and records the staged inventory, input hashes, source build ID and license
and source mappings. App licenses are under `Contents/Resources/Licenses`.
The sibling `StallionFS.app.sources` contains the corresponding source and
build files. A failed assembly can leave partial output and an incomplete
receipt. Use fresh paths after reviewing the failure.

### Sign and stage the distribution

1. A separate signer stages signer-owned copies of `candidate.json` and
   `StallionFS.app` in a signer-owned `0700` directory under the same ancestor
   rules as assembly. Preserve the bytes, modes and symlink targets throughout
   the app, including its Git tree. Set `candidate_parent` to that directory
   in the signing shell. Run from a matching trusted checkout owned by the
   signer. The helpers load code from this checkout. Before signing, the
   signer authenticates the receipt independently and compares the staged
   app's full inventory with `runtime.inventory`.
   Confirm the production factory, Developer ID Application identity,
   expected publisher, signing eligibility, FSKit provisioning and role
   entitlements. Keep signing and notarization credentials under owner control
   and outside the release files.

   Obtain independent approval for the exact macOS Developer ID distribution
   profile, module signing certificate and full module App ID. Verify the Apple
   issuer and signature, distribution channel, current validity and revocation
   status, authorized certificate, team, App ID prefix and effective DER
   entitlement authorization. Include the FSKit capability and sandbox in that
   review. Record the approved values together in an authenticated release
   record. A decoded CMS payload or values copied from the candidate alone
   cannot establish approval.
2. Under exclusive control, sign and verify the nested Mach-O leaves for Git,
   CPython and the CLI, including loadable extensions and dylibs. Sign the
   standalone maintenance leaf with `sign_maintenance_leaf` from
   `tools/package_fskit.py`. Its `expected_unsigned_sha256` comes from the
   `runtime.inventory` row whose path is `runtime.maintenance_roles.native`.
   The helper also takes the approved `identity` and `expected_publisher`.
   Install the approved profile as a regular file at
   `Contents/Extensions/StallionFS.appex/Contents/embedded.provisionprofile`
   inside the app before sealing the extension. Sign the extension after its
   nested code. Require a trusted timestamp for every signature, including the
   final app seal, and enable hardened runtime for every process executable.

   Sign the module with exactly four entitlements. Set
   `com.apple.developer.fskit.fsmodule` and `com.apple.security.app-sandbox`
   to Boolean true. Set `com.apple.application-identifier` to the independently
   approved full App ID and `com.apple.developer.team-identifier` to the approved
   publisher team. Leave the Host, maintenance executable and other code
   without entitlements. Debug and library validation exceptions are prohibited.
3. After verifying the resulting Git signatures and before sealing the outer
   app, run the finalizer below. Prepare `git_signed_leaf_map` as an absolute
   path to a JSON object supplied by the signing controller. The signer must
   own the file and its immediate parent. Use a single-link regular file
   with mode `0600` outside the app. Each key is an
   approved signed regular-file path relative to `Contents/Resources/Runtime/Git`
   and its value is the exact verified post-sign lowercase SHA-256. Include
   every allowed Git signature transform. Keep the app and receipt under
   exclusive control through the outer seal.

```bash
git_signed_leaf_map=/absolute/verified-git-leaf-hashes.json
python3 -I -B - "$candidate_parent" "$git_signed_leaf_map" <<'PY'
import json
from pathlib import Path
import runpy
import sys

parent = Path(sys.argv[1])
packager = runpy.run_path("tools/package_fskit.py")
read = packager["_runtime_read"]
receipt = json.loads(read(parent / "candidate.json"))["runtime"]
prefix = "Contents/Resources/Runtime/Git/"
before_rows = [
    dict(row, path=row["path"].removeprefix(prefix))
    for row in receipt["inventory"]
    if row["path"].startswith(prefix)
]
packager["finalize_git_payload"](
    parent / "StallionFS.app",
    expected_descriptor_sha256=receipt["descriptor_sha256"],
    before_rows=before_rows,
    signed_leaf_sha256=json.loads(read(Path(sys.argv[2]))),
)
PY
```

The finalizer checks the inventoried Git descendants against the pre-sign
descriptor and canonical payload. For each mapped regular file it accepts the
verified post-sign digest and observed size. The signer must establish that
signing the admitted leaf produced those bytes. All other Git files, names,
modes and link targets must match. The finalizer updates the payload hash and
count in `runtime.json` before the outer seal. Signature verification and
checks on the rest of the app remain the signer's responsibility.

4. After finalization and nested verification, sign the containing app with
   the approved Host settings. Verify the sealed app, extension, nested code
   and effective entitlements. Submit a temporary ZIP of that signed app for
   [Apple notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow#Staple-the-ticket-to-your-distribution).
   After acceptance, staple the ticket to the same app and validate it with
   `xcrun stapler validate "$candidate_parent/StallionFS.app"`.
5. Stage the final ZIP from that sealed and stapled app on macOS 27. First
   verify on the selected release builder that a known single Developer ID
   Application signature passes and that Security reports both
   `kSecCodeInfoTotalSignatures` and `kSecCodeInfoChosenSignature` as integer
   one for each slice.
   Missing, partial or multiple signature slots are unsupported. Replace
   `/absolute/private-release` with an existing owned `0700` directory outside
   the app. The directory must have no ACL. Set `publisher_team` to the
   independently selected Apple Developer team ID for this release. The tool
   requires the repository's expected publisher. From the approved record,
   supply the lowercase SHA-256 digests of the complete embedded profile bytes
   and the DER leaf signing certificate, plus the exact module App ID. Use the
   approved ten-character App ID prefix independently of the team ID. Keep
   the app and staging directories under exclusive control throughout.

```bash
release_parent=/absolute/private-release
publisher_team=REPLACE_WITH_APPROVED_TEAM_ID
module_profile_sha256=REPLACE_WITH_APPROVED_PROFILE_DIGEST
module_signer_sha256=REPLACE_WITH_APPROVED_CERTIFICATE_DIGEST
module_app_id=REPLACE_WITH_APPROVED_PREFIX.com.alvinhhh.stallionfs.module
python3 -I -B tools/build_fskit_distribution.py \
    --app "$candidate_parent/StallionFS.app" \
    --release-parent "$release_parent" \
    --publisher "$publisher_team" \
    --module-profile-sha256 "$module_profile_sha256" \
    --module-signer-sha256 "$module_signer_sha256" \
    --module-app-id "$module_app_id"
```

The command prints a new `stallionfs-distribution-*` directory containing
`StallionFS.zip` and `final-maintenance-bindings.json`. Before creating the
directory and again on extraction before ticket validation, the tool checks
the bundle identities, physical main executables, maintenance executable and
every regular Mach-O file regardless of name or mode. It checks each slice
for a strict Developer ID Application signature from the selected team,
the trusted timestamp, runtime policy and signed entitlements. Only the Host,
extension and maintenance executable have fixed signing identifiers. Supported
inputs are little-endian 64-bit arm64, arm64e and x86_64 executables, dylibs
and loadable bundles, thin or in standard big-endian universal containers.
Unsupported Mach-O encodings or incomplete observations stop staging.

The Host and extension must have matching architecture sets including arm64.
The maintenance executable and every Mach-O under `Contents/Resources/Runtime`
also require arm64. The runtime descriptor must match the packaged paths and
CPython ABI. The tool requires physical CPython and Git executables, the
`sfs` and `stallionfs` executables and both `_scan` and `_image` loadable
bundles. The two launchers and two native modules must be arm64 only.

The tool compares the embedded profile digest, actual module signer and
signed claims to the supplied approval. The per-slice Security framework
validity check requests offline evaluation. Independently check revocation
and notarization online. Issuer, profile eligibility, current authorization
and effective DER review remain external. The tool rechecks
the inventory, exact ZIP and maintenance bindings and validates the extracted
app's staple before writing the unchanged binding format. Retain the approval
separately. A successful check alone cannot establish Gatekeeper acceptance,
FSKit activation or runtime behavior on target systems.

The ZIP contains one `StallionFS.app`. The archive limit is 128 MiB,
with at most 5,001 members including the app root, 128 MiB per member and
512 MiB total uncompressed file and symlink data. The tool rejects ACLs and
extended attributes other than quarantine and provenance, and checks that
filesystem flags survive extraction. Failed staging can leave a private
directory for review.

Retain and authenticate the final bindings with the owner's release record.
Keep the source sidecar for corresponding-source delivery outside the app ZIP.
Before publication, qualify the exact finished artifact through the intended
installation, FSKit enablement, app/CLI pairing and mounted lifecycle. Apply
the existing [installed persistence
procedure](fskit-maintenance.md#installed-native-image-persistence-qualification)
and any declared exact predecessor qualification. These developer steps stage
the artifacts for that review.

## Upgrade declarations

For an explicitly declared cross-version release, `--upgrade-predecessors
/absolute/predecessors.json` accompanies `--runtime-inputs`. The file is a JSON
array of objects with exactly `predecessor_artifact_id` (the predecessor's final
canonical inventory hash) and `predecessor_descriptor_sha256`. Both are lowercase
64-character hashes from independently admitted predecessor release records.
The packager pins and rechecks this input, generates schema-2 exact-pair rows
bound to the current candidate source/build, observer, runtime and parser, and
includes them before signing. Without the option, existing schema-1 output and
empty support remain unchanged. Neither arbitrary version ranges nor a
descriptor-only predecessor is accepted for the upgrade controller.

`final_maintenance_bindings` validates the signed resource against actual bundle
and runtime build metadata and returns its declared support and build along with
the exact final inventory, archive and signing roles. This records capability,
not qualification. Qualify the unchanged finished signed artifact against each
declared exact predecessor before publishing its existing authenticated release
mapping. Do not edit or reseal the app to attach test results. The retained
upgrade controller, manual publication steps and interruption/rollback boundaries
are specified in [Exact-artifact maintenance](fskit-maintenance.md#cross-version-upgrade-controller).

## User command link

The Control Panel offers `Install Command`, `Remove Command` and `Refresh` for
one per-user `~/.local/bin/sfs` link. The target must be the admitted physical
`/Applications/StallionFS.app` and its bundled native CLI. Workspace, relocated,
translocated, symlinked and mounted-volume candidates are refused. These actions
manage a command link; they do not install, replace or remove the app or prepare
an FSKit module for an update.

`Extension Settings` opens the macOS File System Extensions pane for manual
module enablement and any macOS authorization. `Quit StallionFS` (Command-Q)
uses normal app termination. Command setup must finish before the app can quit
or its panel can close.

The corresponding bundled CLI actions are `sfs command status`, `sfs command
install` and `sfs command remove`; place `--json` before `command` for structured
output. They run before workspace Store initialization. Status creates no
directories, lock or workspace store. Install creates missing user-owned command
directories but never changes existing permissions. Ownership, mode and ACL
checks must admit the held parents. A regular file, dangling foreign link or link
to a previous/other target is a conflict, not an entry to overwrite or adopt.

The panel displays an exact zsh/bash PATH line; CLI output includes it when its
process PATH lacks the command folder. They never edit a shell profile or change
PATH. Terminal configuration can differ from the app's environment; use the
displayed command path or PATH line in that terminal.

The Host requests helper termination after 30 seconds or oversized output. It
keeps mutation controls disabled until the owned helper actually exits and both
streams finish. This is not a hard stop guarantee for uninterruptible OS work.

Mutation is serialized by an owned local lock and rechecks the target, parents
and exact owned link. It does not provide atomic compare/unlink protection
against arbitrary same-user replacement. Interrupted or uncertain operations
retain the observed entry; refresh status before an explicit install/remove.
Removal deletes only the exact current-user link to the admitted target. Empty
directories and the small lock file remain. If app admission is unavailable,
restore the app to its supported location before managing its link. No workspace
data, mount, signing state or system registration is changed. Ordinary app
installation, upgrade/removal and signed installed qualification remain separate.

## Hosted unsigned components

The manual **Checks** workflow mode `unsigned-app-artifact` builds from the
selected commit on a verified macOS 27 ARM64 host with selected Xcode 27.1 and
SDK 27.0. It compiles the ordinary host, the production extension with
`STALLION_CONTEXT_HANDLERS` and `STALLION_CONTEXT_WRITES`, a matching CPython 3.13
ARM64 wheel, and `tools/mount_witness.c`. The mount witness is compiled without
being run. This finite job does not sign for distribution, install, register,
or mount anything. Linker-added ad-hoc signatures may be present.

The artifact contains the unsigned Host/extension files, standalone maintenance
leaf, wheel, mount witness,
repository `LICENSE`, and public `provenance.json` in `StallionFS-unsigned-arm64.tar.gz`. The manifest
records the source commit/tree, source and component hashes, actual tools and
SDK, command results, production symbol checks, existing packager candidate
receipt, and wheel RECORD/source/native-member validation. The archive is
reopened and its exact inventory and file hashes verified before upload.
Failed builds do not upload a component archive. Retention is three days;
download and verify the archive into durable storage before expiry.

These are assembly inputs, not a self-contained release: the shell app lacks
the private Python and Git runtimes required by the bundled-runtime recipe.
No private runtime descriptors, licenses/source sidecars, installation receipts,
fixture identities, keys, profiles, or account identifiers are workflow inputs.
Bundle version 146 identifies this component build. For private assembly
from these components, include this entry in the `--runtime-inputs` JSON using
the commit, tree and receipt digest retained from the reviewed producer run:

```json
"hosted_components": {
  "source_commit": "<40 lowercase hexadecimal digits>",
  "source_tree": "<40 lowercase hexadecimal digits>",
  "provenance": {"path": "/inputs/provenance.json", "sha256": "<64 lowercase hexadecimal digits>"}
}
```

The packager checks the unsigned producer receipt's SHA-256 and compares
its commit and tree fields with the independently selected values.
It compares the Host, extension, maintenance executable and wheel it actually
consumes with the producer's sizes and digests. It also checks the local plist
templates, maintenance sources and launcher helper against their producer
source digests. Assembly can assign a different bundle version to the new app.
The external assembly receipt records the matched inputs in
`runtime.hosted_components`. Keep it with the producer receipt. Manual
assembly can omit this entry and produces no hosted component binding.

## Maintenance resources

Runtime assembly includes `Contents/Resources/Maintenance/observer.py`, the
separately signed standalone `stallionfs-maintenance` native leaf, and
`compatibility.json`. The observer reads existing declared stores without
initializing them or performing recovery, cleanup, replacement or mounts.
It retains default, environment and explicit roots and can observe a missing
default store or an initialized empty store. For populated offline native
workspaces, it can use the exact installed app's inventoried validators for
structural checks. Missing required roots, unknown records, pending work and
uncertain activity remain blockers. Results describe one user's declared
roots at the time of observation during cooperative downtime.

The bounded schema-1 resource records the observer's bytes, fixed resource
roles, stable bundle/package/source build fields and exact runtime/parser
contracts. Assembly checks these against retained input bytes and actual build
fields, reads both staged resources back and requires their exact rows in the
external candidate inventory. These checks establish structural consistency.
The resources are unsigned assembly inputs awaiting the existing app seal.

`public_upgrade_support` is empty. Recognizing a retained request schema does
not qualify an installed predecessor/candidate pair. The external observer and bounded native retention entry point implement the
[exact-artifact maintenance procedure](fskit-maintenance.md). Installed
removal/reinstall/restoration qualification remains outstanding.
Before launching the external observer, use the
[independent admission checks](fskit-maintenance.md#delivery-and-independent-admission)
to verify its exact bytes, the installed runtime and the applicable signed
release mapping. In a declared upgrade, admit the candidate observer and the
selected installed runtime separately.

The compatibility resource does not contain its own hash, a final app/archive
hash or the unfinished runtime descriptor's hash. Existing Git finalization may
rewrite `runtime.json` after Git signing and before the outer app seal. Final
artifact, descriptor and compatibility identities must be bound afterward in an
independently retained authenticated release/pair record. The build fields in
this resource remain stable through that ordering.
