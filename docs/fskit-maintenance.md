# Exact-artifact maintenance

The same-artifact procedure covers removal, reinstall, interrupted reinstall and restoration
of the exact last independently authorized app at `/Applications/StallionFS.app`.
It preserves stores. It does not authorize an upgrade, downgrade, pending-request
recovery, forced unmount, process termination, registration reset or automatic
replacement. Default packages retain empty `public_upgrade_support`. The separate
cross-version controller below requires an explicit signed exact-pair declaration
and release qualification for the final artifacts.

The implementation supplies a standalone native collector and an external
observer. For populated stores that need structural validation, the observer can
use bounded, read-only validators and a hosting identity check from the exact
admitted installed package. Its reports describe conditions at observation time.
`maintenance_clearance` and `store_access_eligible` remain false. Use this
procedure for controlled qualification. End-user support requires the installed
checks below to pass on the exact signed artifact.

## Delivery and independent admission

The fixed resources are `Contents/Resources/Maintenance/observer.py`,
`stallionfs-maintenance`, and `compatibility.json`. The native executable is a
separately signed C leaf, not an extracted app main. No Python, daemon, developer
tool or system scripting runtime is required for its retained collection.

Build the leaf from `filesystem/fskit/maintenance_native.c` with the producer's
selected SDK/architecture and `-std=c11 -Wall -Wextra -Werror -O1`. Production
builds pass no test/fault/cap macros. Hosted unsigned component production now
includes this executable and its source hash. Pass that matching input as
`--maintenance-native` to `tools/package_fskit.py`; runtime assembly requires it.
The assembly receipt pins both C source and input executable and requires exact
inventory mode/readback for the role. A digest does not prove compiler/source
correspondence: retain the matching producer provenance and reviewed inputs.
Existing unsigned components and app candidates without the new role cannot be
relabelled as this build. A changed producer, leaf, observer or packager requires
new matching source/component and assembled-artifact membership evidence.

Sign the standalone role with identifier
`com.alvinhhh.stallionfs.maintenance` before the outer seal. The packager's
`sign_maintenance_leaf` accepts an explicit signer and unsigned input digest,
refuses an already sealed app, and verifies the independent expected publisher.
Sign all other nested code, finalize Git and its generated `runtime.json`, then
seal the outer app.

For direct distribution, submit a separate ZIP for notarization and staple the
accepted ticket to the sealed app. Create a fresh final ZIP after stapling.
Set `FINAL_APP` to the source-matched, admitted physical `StallionFS.app`,
`RELEASE_PARENT` to a caller-exclusive 0700 output directory outside the app,
and `PUBLISHER_TEAM` to the independently selected publisher. Use the
[approved distribution record](fskit-package.md#sign-and-stage-the-distribution)
for the lowercase SHA-256 digests of the complete extension profile
(`MODULE_PROFILE_SHA256`) and DER leaf certificate (`MODULE_SIGNER_SHA256`).
Set `MODULE_APP_ID` to the approved full application identifier, including
its independent prefix. Run from the reviewed checkout on the qualified
macOS 27 release builder with a trusted Xcode selected. Keep the input and
working directories local, outside file sync and exclusive to this staging
operation.

```sh
python3 -I -B tools/build_fskit_distribution.py \
  --app "$FINAL_APP" --release-parent "$RELEASE_PARENT" --publisher "$PUBLISHER_TEAM" \
  --module-profile-sha256 "$MODULE_PROFILE_SHA256" \
  --module-signer-sha256 "$MODULE_SIGNER_SHA256" \
  --module-app-id "$MODULE_APP_ID"
```

On success, the printed private directory holds `StallionFS.zip` and
`final-maintenance-bindings.json`. The command checks the exact archive before
extraction and checks the physical extraction against the same binding. It
requires one fully reported Developer ID Application signature per slice
on both passes and validates the stapled ticket on the extracted app.
The ZIP excludes quarantine and provenance transfer metadata.
Other extended attributes, ACLs, and filesystem flags changed by the archive
round trip stop staging. A failed attempt can leave a private ZIP and
verification scratch at the path reported with the error. Use only the
directory reported on success, and retain its archive and bindings together.
Keep corresponding sources and
licenses beside the archive. Installation and qualification of that exact ZIP
remain separate release steps.

`final_maintenance_bindings` verifies the outer app,
extension, leaf and every Mach-O member against the independently expected
publisher, compares the exact app-only ZIP against the final app inventory, and
returns final artifact, descriptor, observer, compatibility and signed-leaf
hashes for external retention. Source/license sidecars stay separate. It does
not establish installation history or STORE authority. Preserve that final
record through a separately authenticated release channel; a candidate's own
resource, a locally calculated hash, or a self-reported publisher is insufficient.
The compatibility resource deliberately contains no final/self hash.

Before launching the observer for withdrawal or after restoration, use trusted
system static verification and the independently authenticated final release
mapping. Verify the physical fixed-path app, complete inventory, runtime
descriptor, interpreter, validator modules and extensions, and the expected
publisher for each signed nested role. Match the external observer and standalone
leaf to the authenticated release bytes and verify the leaf's publisher. Verify
the provenance and fixed paths of the external system tools used for verification
and observation. Follow the [exact layout checks](#exact-installed-layout-before-any-runtime-launch).
Use the static checks to establish trust before starting the installed
interpreter or Host. For `codesign -R`, start a literal requirement with `=`.
The leaf requires
`=anchor apple generic and identifier "com.alvinhhh.stallionfs.maintenance" and certificate leaf[subject.OU] = "4CQS5J4848"`.

Retain the admitted observer, leaf, exact app ZIP and release mapping outside
the app in accessible owner-controlled storage before withdrawal. Copy controls
exclusively without following links. The controller requires an existing private
0700 output directory; files are exclusive 0600, copied executable 0700, with
owner/mode/no-ACL checks, immediate readback and held/path identity checks.
It refuses aliases, hardlinks, unsafe ownership/modes and unsupported ACLs.
Do not use an app-local retention directory. Loss of the leaf permits recovery
only from the separately statically admitted exact archive, followed by the same
publisher/byte/ownership checks. Missing trustworthy artifact or publisher
identity stops restoration. Do not extract an arbitrary replacement helper.

## Observation while the app is intact

Prepare the external session authorization from the authenticated final mapping
and independently retained installation history. The schema-1 authorization has
exact `artifact`, `archive`, `inventory`, `roles`, `runtime`, `publisher`, `home`,
`last_installed`, `executable_history`, `store_history`, `store_runtime`, and
`cooperation` fields. `runtime` describes interpreter routing; `store_runtime`
is the separate final Git/descriptor/executable identity used by retained requests.
The independently supplied authorization digest and expected publisher must
match. `cooperation` names the current boot UUID, confirmation time, all covered
UIDs and either `single-user-controlled` or
`all-possible-users-cooperative`. A shared `/Applications` app requires every
possible user's continuous cooperation, or a controlled single-user window;
current-UID inspection cannot stand in for that agreement. Unknown/uncovered
sessions block. An authorization file is not proof that someone actually
stopped their writers; the operator must establish and maintain that condition.

Run the external observer using only the already statically admitted installed
runtime, at the fixed path, with `-I -B -S`:

```text
/Applications/StallionFS.app/Contents/Resources/Runtime/CPython/bin/python3.13 -I -B -S /external/observer.py remove --authorization /external/session.json --authorization-sha256 EXPECTED --publisher 4CQS5J4848 --retain /external/new-observation --root /explicit/store
```

Use `reinstall` or `restore` after the exact app has been restored and verified.
For a completed exact pair, follow the separate
[post-upgrade procedure](#observations-after-a-completed-exact-pair).
Use a fresh empty external retention directory for each invocation. When
structural validation is needed, the isolated observer loads only the inventoried
validator modules and extensions from that installed app. Site initialization and
`.pth` processing stay disabled. Package-resource execution under
`__name__='maintenance_observer_resource'` stays inert.

The observer acquires the account database home/default root, actual literal
`STALLIONFS_HOME`, and every explicit root. It durably publishes `request.json`
before STORE control enumeration, content reads, locks or recovery, and never
replaces its denominator after a failure. Output admission first reads only
path/ancestor metadata to exclude physical app/STORE overlap; unsafe,
unresolvable or overlapping output refuses before any publication, including
`failure.json`.
Relative/hostile or empty environment roots remain visible and refuse rather
than silently falling back. It checks actual interpreter version, ABI,
architecture, GIL build, executable, isolation flags and initial search paths
against independent expectations. It separately verifies static app/nested
role signatures and hashes before collecting stores, and rechecks the full
installed inventory afterward. The original request and separately retained
activity have distinct hashes. Native evidence cannot rewrite requested roots.

A missing default store with verified parents and an initialized empty store can
be observed without creating anything. A populated native workspace can be
recognized structurally when it is offline and its layout, physical and stable
hosting bindings, lifecycle controls and terminal operation history validate.
Missing explicitly requested stores, live or uncertain activity, unknown
records and pending work still block the procedure. Recognition describes
one invocation. The observer does not hash the full backing image, compare
separate invocations, grant store access or edit the app.

For same-artifact `remove`, `reinstall` and `restore` observations, a retained
`staging/native-create-<transaction>` can be reported as
`recognized-completed-create` when it belongs to a recognized offline native
workspace and that workspace has no creation journal. The observer validates
the retained writer proof against the creation request and physical identities.
It checks the fixed layout and owner-only modes of the stage, including its
creation spec, marker, actor logs and discovery archive. It validates terminal
actor and discovery helper receipts and matches recorded output lengths to the
retained streams. The retained store, seed, use and workspace locks must be
idle during the check and match their recorded identities. The use lock's lease
generation must also match.

Stream lengths do not authenticate log bytes. Retained receipts do not replace
the fresh checks for live activity. If the stage is unrecognized, stop and
preserve the stage, store and report for separate qualification. For a declared
forward upgrade, use the [completed-stage checks](#completed-native-creation-stages).

New ordinary native helper `stdout` and `stderr` files are created with
owner-only permissions. Preexisting helper logs with group or other read
access still block observation.

The leaf's typed `sysctl(KERN_PROC_ALL)` spine includes rows missed by
libproc-only enumeration. `proc_pidpath` supplements those rows, with repeated
PID/start/UID/parent/path checks and a second process snapshot. ENOENT for a
stable live PID is uncertainty, not absence. Only typed PID0/P_SYSTEM evidence
classifies the kernel. Typed mount snapshots and login-session records retain
unknowns, caps, denial, truncation, churn and PID reuse. Relevant helpers,
managed descendants, unknown live paths, unknown FSKit mounts and uncovered
sessions block. An exited collector and complete transport receipt cannot
convert an incomplete native observation into clearance.

The admitted bundled command actions, when their individual step is qualified,
are concrete fixed-path invocations:

```text
/Applications/StallionFS.app/Contents/Resources/Runtime/CLI/bin/sfs --json command status
/Applications/StallionFS.app/Contents/Resources/Runtime/CLI/bin/sfs --json command remove
/Applications/StallionFS.app/Contents/Resources/Runtime/CLI/bin/sfs --json command install
/Applications/StallionFS.app/Contents/Resources/Runtime/CLI/bin/sfs --root /exact/store unmount EXACT_ID
/Applications/StallionFS.app/Contents/MacOS/StallionFS --discover-json
```

Command-link actions precede Store initialization. Unmount is a STORE operation
and belongs before the final baseline. After reinstall, a qualified persistence
trial uses the same explicit root/ID with `mount`, actual read/write/fsync/close,
then ordinary `unmount` and `mount` followed by independent content comparison.
These commands do not bypass pending/history/enablement or installed
qualification gates. Finder app copying/removal and Settings choices remain
manual, with actual outcomes recorded at each step.

Known pending requests stay pending even when their exact original runtime
matches. Exact runtime restoration does not make them terminal. Use only their
separate qualified same-runtime recovery route; keep unknown/mixed mutation
history as a STORE blocker. The observer never initializes, reconciles, purges,
mounts, unmounts, creates locks or reserves a store. Its existing finite
per-root entry/document/control-byte limits and global request/output limits
still apply. A complete inventory can contain blockers. Missing coverage,
revalidation or close errors, and serialization failures stop the procedure.

Check `ulimit -Sn` in the launch shell. The observer holds descriptors for
one root at a time, including its operation records and logs. A limit of 256
can be too low after the two-workspace trial below. If observation fails with
`EMFILE`, preserve all evidence and repeat the full observation in a fresh
retention directory with enough descriptor capacity. Keep every original root.

## Fresh observation without Python

When the app is absent or damaged, use only the independently verified external
standalone leaf for native activity collection. This branch allows only
software restoration. Run the leaf in a **new empty private child of the
previously admitted external retention location**.

```text
/external/stallionfs-maintenance retain /external/new-native-observation
```

The admitted parent must still be physically bound and disjoint from the
original retained root denominator. A missing/changed parent requires separate
metadata-only disjointness admission before collection. The standalone leaf
enforces private transport and fixed-app ancestry exclusion; without the root
history it cannot independently attest STORE disjointness or grant maintenance
authority. Do not substitute an arbitrary private directory.

`retain` forks exactly one owned observer worker. It closes inherited worker
FDs, uses a five-second monotonic deadline and a 16 MiB output cap, drains the
owned pipe, reaps only its own child, and retains `native.json` plus
`native-completion.json`. The worker has an independent alarm if its controller
dies. Timeout/output/I/O/close/binding uncertainty preserves partial output and
refuses. It never signals a saved or unrelated process. Completion is usable
only if the leaf exit is zero, both files read back at the expected private
bindings, the raw output byte count/SHA256 match the retained stream receipt,
completion is true with reaped/EOF/durable/bound/cleanup fields true
and error fields false, the worker outcome is success with returncode zero,
**and** native JSON is complete with no uncertainty.
The collector hashes its bounded stream and performs exact FD byte/hash/size/
mtime/ctime readback before claiming transport completion. An empty/truncated
receipt after interruption is unresolved, not success. The Python controller's
terminal exit/JSON also must confirm its final descriptor closes; a pre-close
observation file alone cannot prove controller cleanup.

Observe a fresh boot UUID and reconfirm cooperation after restart. Previous
mount/process/session/enablement/discovery/link observations are stale. Reacquire
all required observations; a restart does not prove unmount/writeback success.
Any unknown relevant live identity still blocks executable withdrawal/restoration.
The native result and independently retained exact artifact/history allow the
manual software-only route below without asking the missing Python to approve
its own restoration. After restoring software, run the normal observer against
the unchanged original requested roots before any STORE use. If that request is
lost, retain the scope uncertainty and reconstruct it independently; never
silently replace it with the current default alone.

## Finite removal and restoration procedure

1. Retain exact independently authenticated recovery bytes, the final mapping,
   current history and any existing request outside the app. Check complete
   archive extraction, static signatures, fixed path and available copy space.
   A full disk can still interrupt the copy.
2. Establish the controlled/cooperative all-user window. Finish known helpers
   and managed descendants normally. Resolve only separately supported pending
   work under its exact runtime. Normally unmount each exactly identified owned
   workspace through the admitted app before the final read-only baseline.
   Busy/unknown unmount, unresolved child, pending work, unknown activity or a
   failed root stops removal. Do not purge to make observations green.
3. While static app admission works, inspect/remove only this user's exact owned
   command link through the existing app command action. No link, owned link,
   owned dangling link and foreign file/link are separate states. Preserve
   foreign entries; app-first deletion requires same-artifact restoration before
   the normal owned-link action. Other users manage their own links.
4. Quit normally, use ordinary File System Extensions settings when required,
   and inspect actual selection and enablement separately from app bytes.
   After unmount, link and Settings changes, run the `remove` observation.
   Save the following baseline privately outside the app and stores.

   - Keep the authenticated release mapping and authorization for the exact
     artifact. Save the ordered literal roots and reasons in `request.json`
     and the root status, membership and physical identities in
     `observation.json`.
   - For each native workspace, retain `meta.json`, `native-create.json`,
     `native-install.json`, `native-binding.json` and the separate
     `lifecycle/ID.json` from the store. Preserve the applicable
     `native-mount.json`, `native-operations/` and `native-reconciliations/`
     records. Record the image UUID, the binding's `stable` fields, and the
     current device and inode pairs with the boot UUID.
   - Record `generation`, `root_digest` and `committed_end` from the validated
     closed guard with the highest generation in those records. A catalog
     operation can advance the generation after unmount. Stop if the latest
     guard is uncertain or guards for the same generation disagree.
   - For a same-byte claim, independently record each quiescent offline
     backing's logical size and full SHA-256. Verify the file identity and
     timestamps before and after hashing as in the
     [persistence checks](#installed-native-image-persistence-qualification).

   Keep all users and writers in the agreed downtime. Stop if any required
   evidence is busy, incomplete or uncertain. Use Finder Move to Trash only
   for the exact admitted app. Leave the withdrawn copy in Trash and preserve
   stores, sidecars and registration.
5. For reinstall/restoration, inspect actual target state using the table below.
   Copy only the independently admitted **same exact last artifact** to the
   physical fixed path using Finder. Cancellation, denied authorization,
   disk-full or interruption leaves the result unverified. Preserve all data,
   archives, original scope and observed uncertainty.
6. Before any restored runtime launches, repeat the independent final mapping
   and external tool checks. Open only that fixed-path app. Use ordinary
   Settings enablement and admitted installed Host discovery. Require the exact
   URL, build and publisher team, enabled state and unique supported type.
   Stop on wrong, stale, duplicate or unselected identity. Avoid election
   resets and staging-copy launches. Reinspect owned and foreign links separately.
   Quit the app normally and let its helpers exit before the next observation.
7. Before store use, run `reinstall` or `restore` with the same original ordered
   roots and reasons, including the original environment selection. Independently
   compare the retained evidence for exact artifact identity, root and workspace
   membership and identities, offline backing identities, image UUIDs and stable
   hosting bindings, lifecycle and terminal operation controls, and terminal
   generation, root digest and committed end. For a same-byte preservation
   claim, independently repeat the quiescent size and full SHA-256 checks on the
   same admitted backings and require both to match the baseline. Stop before
   store use on a mismatch or on missing or uncertain evidence. Preserve all
   copies, archives, stores, sidecars, registration, requests and observations.
   A device number can change across boots. Compare the stable binding and
   current identities for each boot. If the observer rejects the binding,
   leave the store untouched.
   Keep dormant pending requests bound to their exact runtime for separately
   qualified recovery.
   Record the first potentially mutating store dispatch externally and treat
   unknown dispatch as potentially mutating. Proceed only with the exact
   artifact's separately qualified mount, read, write and remount checks.

| Actual state | Required action |
| --- | --- |
| Intact exact app | Keep it; verify bytes and fresh downtime. Finish only supported remaining steps. |
| Absent or partial app | Restore exact same artifact only with independent artifact/publisher authority, known exact last-installed history, no possible newer executable, and fresh complete native downtime. Missing Python is not itself a STORE or software authorization. |
| Intact wrong app | Preserve evidence. Unknown or possibly newer history blocks the same-artifact route; do not select an older archive opportunistically. With independently proven exact history, correct only the known interrupted same-artifact operation. |
| Exact artifact authority survives, root request lost | Software-only restoration may proceed after fresh downtime; STORE scope remains blocked. Do not reduce the original denominator. |
| Leaf lost, exact admitted archive survives | Recover only that archive's statically admitted leaf, then reacquire native evidence. No arbitrary helper fallback. |
| Artifact/publisher identity lost, last version unknown or possible newer execution | Stop; retain app, archives and stores. No restoration/downgrade. |
| Any live/unknown mount, helper, descendant, session or changed binding | Stop and reestablish the cooperative window normally. No force detach, saved-PID signal or assumption that counts imply clearance. |
| Known dormant exact-runtime request | Preserve pending status and original runtime; software restoration does not authorize continuation. |
| Unsupported or unknown STORE mutation history | With independent exact-artifact authority and fresh native downtime, restore software availability only. Keep all STORE operations blocked pending separately qualified resolution. |
| Removal/reinstall interrupted or rebooted | Record app/link/enablement independently, reacquire every required observation, then resume only the exact supported unfinished step. |

These observations are cooperative snapshots. They cannot exclude arbitrary
future writers or atomically prevent a same-user replacement between checks and
Finder actions. New work, another session, reboot or any relevant binding change
invalidates the gate. Maintain cooperation throughout; repeat observation after
reaching a known state. No boolean or caller-supplied empty activity list grants
clearance.

## Remaining installed qualification

| Required final-artifact case | Proof still required |
| --- | --- |
| Native producer/platform | SDK27 production build, final Developer ID nested+outer signatures, copied-leaf publisher verification, ARM64 and Intel paths independently. Current SDK26.2/ad-hoc owned fixtures are not this proof. |
| Installed bootstrap | Exact fixed-path installed CPython flags/ABI/search path; hostile environment, wrong publisher, stale descriptor, external tamper and import-side-effect refusal. Copied-runtime evidence does not cover removal/reinstall. |
| Normal removal/reinstall | Actual fixed-path Finder withdrawal and exact reinstall with owned, absent, dangling and foreign links and ordinary Settings and discovery checks. Cover missing default, empty and populated offline native stores. Compare retained evidence for every original root and backing, including independent size and full SHA-256 for a same-byte claim. Preserve every store and external reference. |
| Interruption/control loss | Cancel/denied authorization/disk full/partial copy, missing interpreter/leaf/request, controller death and reboot; fresh native evidence and same-artifact software-only recovery without reducing STORE scope. |
| Real filesystem behavior | Normal unmount/remount and actual read/write/fsync/close/rename persistence with final signed artifact, including admitted namespace/metadata policy and lifecycle checks. |
| Read-only metadata | Existing Documents ctime drift remains unresolved, including snapshot-only drift. Nonempty control ACLs remain unsupported. No fixture substitution or waiver closes these cases. |
| Upgrade | Exercise the exact signed predecessor/candidate pair, its interruption and recovery paths, and any claimed post-upgrade removal, reinstall or restoration. Public support remains empty until the exact pair passes qualification. |

Current host observation includes persistent live process paths that remain
unavailable. The implemented refusal stays in place; neither native counts nor
synthetic tests establish normal-host maintenance clearance.

## Installed native-image persistence qualification

Use a dedicated disposable qualification Mac and synthetic data only. Admit the
final signed production `contextual-writes` artifact against the authenticated
release mapping for the reviewed both-flags build. Use the
[delivery checks](#delivery-and-independent-admission) and
[exact installed layout checks](#exact-installed-layout-before-any-runtime-launch).
The operator installs the exact app at `/Applications/StallionFS.app` and approves
its File System Extension in System Settings. Keep other users, automounts,
and unrelated writers out of the trial.

Set `umask 077` in the qualification shell before the first command and again
after reboot. The probe requires new files to have mode `0600`.
After static admission, record the boot UUID (`/usr/sbin/sysctl -n kern.bootsessionuuid`)
and run `/Applications/StallionFS.app/Contents/MacOS/StallionFS --discover-json`.
Require `ok: true`, protocol 1, and exactly one row for
`com.alvinhhh.stallionfs.module` at
`/Applications/StallionFS.app/Contents/Extensions/StallionFS.appex`. It must be
enabled and the only enabled `short_name: "stallionfs"` row. Match its version,
minimum OS, signing identifier and team to the admitted module, with
`signature_status: 0` and `access_policy: "contextual-writes"`. Retain the full
inventory and the release identity.

Set `STORE` to a fresh, empty, owner-only (0700) physical absolute directory on
local APFS. Use a separate owner-only (0700) evidence directory. Set `FIXTURE`
to the physical root of a clean, standalone synthetic Git checkout with no
remote, and pin its full commit as `COMMIT`. Keep all three directories disjoint.
The fixture must omit the probe files. Set `PROBE` to the physical absolute path
of the separately reviewed `fskit_persistence_probe.py` in its pinned checkout.
Retain and verify the probe's source pin and SHA-256 before use.

Capture each command's exact argument vector, stdout, stderr and exit status in
separate, fresh evidence files. Run the commands one at a time and check each
result before proceeding. Keep the store and original records, including
discovery and native operation receipts. Any error, incomplete result, changed
identity or missing or reused proof stops the qualification. Preserve partial
evidence. If a compound operation reports an operation ID (`OP`), capture
`"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json snapshots "$ID" --operation "$OP"`
for status. Never replay a mutation or retry past a failed phase.

```sh
RUNTIME=/Applications/StallionFS.app/Contents/Resources/Runtime
"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json cleanup --disable
"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json prepare "$FIXTURE" --ref "$COMMIT" --key persistence-qualification
```

Require cleanup `enabled: false` throughout, including after enrollment. Match
the prepare result's `source`, `commit` and `key` to the pins and use its fresh
`id` as `SEED`. Run exactly two creates with different names, checking each
before continuing.

```sh
"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json create "$SEED" --backend native-image --capacity-gib 8 --name persistence-1
"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json create "$SEED" --backend native-image --capacity-gib 8 --name persistence-2
```

Require distinct workspace IDs and distinct `native_image.uuid` values. For each,
retain the create result and `$STORE/workspaces/$ID/native-binding.json`.
Record the binding's `stable` fields (`volume_uuid`, `collection`, `object` and
`file`), the image UUID and the physical store location. Compare the current
guard's backing identity with the device and inode of
`$STORE/workspaces/$ID/image.sfs`. Require confirmed installation, the expected
prepared commit and mounted repository `$STORE/workspaces/$ID/volume/repo`.
Retain `$STORE/workspaces/$ID/native-install.json` with
`first_use.accepted: true` and `first_use.write_probe.complete: true`. Match
`first_use.operation` to the create result's completed `native_operation.id`
and retain that operation's discovery and observed mount. Create already
mounted the workspace.

For each mounted interval, run
`"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json mount "$ID"` to reobserve the
accepted current mount. Match the observation to the mount evidence from the
create, fresh mount, or verified compound remount for that interval.
Reobserving an already-mounted workspace returns `.mount` without a new
`native_operation`. Capture the complete `.mount` object, with every field
intact, as `MOUNT_JSON`. Supersede it at every unmount or compound remount.
Keep the full source response alongside the extracted JSON. Generate a fresh
random `TRIAL` for each workspace and use it throughout that workspace's
phases. Keep the `ID` and `TRIAL` pins outside the store, each as 32 lowercase
hexadecimal digits.

```sh
"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json run "$ID" -- \
  "$RUNTIME/CPython/bin/python3.13" -I -B -S "$PROBE" "$STORE" "$ID" "$TRIAL" "$PHASE" "$MOUNT_JSON"
```

Set `PHASE` to the named step and use the corresponding workspace and trial.
Pass `MOUNT_JSON` as one argument. Require wrapper exit zero and wrapper stdout
JSON with the pinned `workspace` and `returncode: 0`. Require exactly one child
JSON record tagged `stallionfs-persistence-probe-v1` on wrapper stderr. Check
its workspace, trial, phase, repository and full mount row against the current
pins. The row must describe the expected `volume` path, `stallionfs` type,
operator UID and a writable mount with ownership enforced. The probe checks the
opened repository and mounted descriptor, creates exclusively, writes, fsyncs
and closes, then opens and reads back the expected files. For
`.stallionfs-persistence-a` and `.stallionfs-persistence-b`, the expected bytes
are the ASCII line `stallionfs-persistence-v1 ID TRIAL A` or
`stallionfs-persistence-v1 ID TRIAL B`, substituting the pins and appending one
LF. Compute the expected SHA-256 independently from those 94 bytes and compare
the reported file name, length and digest for every expected file.
`create-a` and `verify-a` require A and report B absent after an `ENOENT` check.
`create-b` and `verify-b` require both files and an empty absence list.

1. Run `create-a`, normally unmount, mount afresh, and run `verify-a` for each
   of the two workspaces. Before every normal unmount, stop writers and
   release volume handles and working directories. Use
   `"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json unmount "$ID"`.
   Require `unmounted` to match the ID, `already_absent: false`, a complete
   `native_operation` with `before_mount` matching the accepted row, a
   successful ordinary unmount helper, and `observed_mount: null`. Require
   `current_guard` to match the backing device, inode and UUID, with
   `core_consumed: true`, `status: 0` and `parent_close_errno: 0`.
   Corroborate absence with
   `"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json volumes` showing no row at or
   below the target. A fresh mount must report a new completed
   `native_operation`, a matching current backing guard and discovery,
   and the usable repository and observed mount for this interval. Capture
   the new `MOUNT_JSON` before running the probe.
2. With the first workspace mounted after `verify-a`, stop and flush all
   writers and release volume handles before each `--quiescent` command.
   Enroll just this workspace and take snapshot A.

   ```sh
   "$RUNTIME/CLI/bin/sfs" --root "$STORE" --json enroll "$ID"
   "$RUNTIME/CLI/bin/sfs" --root "$STORE" --json snapshot "$ID" --name A --quiescent
   ```

   Require `enrolled: true` and the snapshot result's `id` and `name` to be
   `A`. For snapshot and rollback, require `mutation: "committed"`,
   `mount: "verified"`, and a complete `native_operation` in phase
   `final-verified`. Retain the committed image
   result and verified remount evidence, including
   `native_operation.final_evidence.observation`. Capture the current mount
   row and run `create-b`. Unmount normally, mount again and capture the
   fresh mount row as in step 1.
   Run `verify-b` to confirm both files survived before rollback.

   ```sh
   "$RUNTIME/CLI/bin/sfs" --root "$STORE" --json rollback "$ID" A --quiescent
   ```

   Require the same committed and verified-mount evidence for rollback and
   check that its `snapshot` is `A`.
   Capture the current mount row and run `verify-a` again. In the current
   mounted workspace, require A's exact bytes and B's absence (`ENOENT`).
   Perform and verify the final ordinary unmount as in step 1, then capture
   `"$RUNTIME/CLI/bin/sfs" --root "$STORE" --json snapshots "$ID"`.

   **Read back displaced B from an isolated copy**

   - From the first workspace's rollback response, set `RECOVERY` to
     `recovery` (match `recovery-[0-9a-f]{32}` and
     `native_image_result.recovery` exactly) and `VIEW` to
     `native_image_result.recovery_view` (an integer from 1 through 32).
     In the JSON array returned by `snapshots "$ID"` after the final unmount,
     require exactly one row for that recovery name. Check that `id` and
     `name` both equal `RECOVERY`, `view` equals `VIEW` and `backend` is
     `native-image`. Use the first workspace's `ID` and `TRIAL` and set
     `B_SHA256` to the independently verified `files.B.sha256` from its
     pre-rollback `verify-b` record.
   - From the final ordinary unmount's `native_operation.current_guard`, pin
     `uuid`, `generation`, `committed_end` and `root_digest` as `UUID`,
     `GENERATION`, `COMMITTED_END` and `ROOT_DIGEST`. Require 32 lowercase hex
     digits for the UUID, positive decimal integers for generation and
     committed end, and 64 lowercase hex digits for the root digest. Match
     the guard's UUID and `[device, inode]` to the create response's
     `native_image.uuid` and `native_image.file`. Match the guarded device and
     inode to the original `$STORE/workspaces/$ID/image.sfs`.
   - Keep the original unmounted and quiescent through readback. Copy it to
     `$COPY_DIR/image.sfs`, where `COPY_DIR` is a fresh, empty, canonical
     absolute directory owned by the operator with mode `0700` on local APFS
     outside `STORE`. Require a fresh, inactive, operator-owned regular file
     with mode `0600`, one link and a distinct device/inode pair. Independently
     record the original's identity, size, modification and change times, and
     whole-file SHA-256 before copying. Check that they match after copying
     and that the copy has the same whole-file size and SHA-256. Record the
     copy's device and inode. Use ordinary file metadata and hashing tools
     (for example, `/usr/bin/stat` and `/usr/bin/shasum -a 256`).
   - Use the reviewed checkout containing both the test reader and its image
     implementation. Set `READER` to an unused private absolute output path
     and compile and run it from the checkout without installing it.

     ```sh
     /usr/bin/xcrun clang -std=c11 -Wall -Wextra -O1 -I filesystem \
       tests/fskit_recovery_readback.c filesystem/image.c -o "$READER"
     "$READER" "$COPY_DIR" "$UUID" "$GENERATION" "$COMMITTED_END" "$ROOT_DIGEST" \
       "$RECOVERY" "$VIEW" "$ID" "$TRIAL" "$B_SHA256"
     ```

   - The reader opens only the copy read-only and checks the pinned recovery
     view and B's exact 94 bytes. Require exit zero and exactly one fresh
     stdout JSON record emitted after successful close. Match `workspace`,
     `trial`, `uuid`, `generation`, `committed_end`, `root_digest`, `recovery`
     and `view` to the pins, `length` to 94 and `sha256` to `B_SHA256`.
     Match `device` and `inode` to the independently recorded copy identity.
     Check the image format against the pinned importer. For this release,
     require `major` 0 and `minor` 6.
     Keep the original, the copy and the evidence. Leave the copy unmounted
     and unregistered.

   A passing readback establishes B's bytes in the named recovery view of
   the copy pinned after final unmount. The intervening remount leaves exact
   commit continuity from the rollback receipt unverified.
3. For the separate cross-boot phase, use the second workspace and normally
   unmount it as in step 1. Record the current boot UUID before the operator
   reboots the Mac. After reboot, require a different boot UUID, re-admit the
   same exact app and require the same qualified discovery identity. Verify
   the store location, workspace ID, image UUID and all four `stable` fields
   against the pre-boot records. Confirm absence before mounting and require
   a fresh verified mount as in step 1. Match its guard to the backing file's
   current device and inode. Retain both boots' device numbers. The hosting
   volume can have a different device number after restart.
   Run `verify-a` with the original workspace ID and trial token and the
   new mount row. Keep these records with both boot UUIDs.

The resulting evidence covers the synthetic files and observed lifecycle.
Rename, activation, removal/restoration and recovery qualification still
follow their existing gates.

## Cross-version upgrade controller

`observer.py upgrade` retains a cross-version transaction and issues one manual
step at a time. It never copies, deletes or launches an app, changes Settings,
manages registrations, or mutates a store. Its output is a next step under the
continuing cooperative window; `maintenance_clearance` and
`store_access_eligible` remain false. Installation, selection and actual mounted
persistence are separately checked outcomes.

A schema-2 compatibility resource declares the exact predecessor's complete
final inventory ID and descriptor SHA256, plus the candidate build/source ID,
observer SHA256, runtime and parser contracts. Schema-1 resources remain readable
but do not authorize this route. Version ranges, descriptor equality alone, and
same-publisher equality do not admit another predecessor. Declare the pair before
signing, then qualify that exact finished signed artifact. Publish its unchanged
authenticated release mapping only after qualification; there is no runtime
`qualified` flag or separate test-result authentication mechanism.

Before running the external controller, independently admit both release mappings
and statically verify the candidate observer and the selected **installed**
runtime. The controller is the candidate's signed observer retained externally;
it need not equal the predecessor observer. Prepare/publication use the admitted
predecessor at the fixed path. After publication, verification uses the admitted
candidate at that same path. Never execute a staged candidate to authenticate it.
The current runtime artifact identity is supplied independently in each session
and must match the complete installed inventory before runtime and store checks.
Runtime routing checks cannot authenticate an interpreter already loaded before
the required static checks.

Populated stores are inspected through held, no-follow descriptors. Recognized
folder and sparseimage seeds/workspaces retain their payloads without traversal
or image interpretation. Native workspaces require matching creation and install
lineage, binding, hosting volume UUID/file identities, lifecycle, terminal operation
archive and absent-mount evidence. Schema-2 bindings also require their exact
reconciliation receipt and scope. A lifecycle status of `open` alone does not
mean an active mount. Unknown entries, pending operations, orphan lifecycle
records, moved/device-translated identities and unrecognized layouts block the
handoff. Cooperative downtime and the fresh native activity snapshot remain
mandatory; schema recognition is not a reservation against other writers.
Open or closed native lifecycle records may retain a `native_idle` baseline.
Its generation, held target, timestamp, anchor and consumed guard must agree;
the baseline may be historically stale and never replaces the independent
terminal archive, absent-mount evidence or fresh downtime checks.

Sparseimage admission additionally captures `/usr/bin/hdiutil info -plist` with
the existing bounded inspection collector (30 seconds, 2 MiB, EOF, reaped child,
durable output/readback and a fresh request/boot binding). **Every attached disk
image blocks sparseimage admission**, including unrelated images and attachments
without a mounted volume. Reported image paths are never followed to guess alias
equivalence. Use an extracted ZIP candidate; a mounted installer DMG also blocks
this check. The controller never detaches an image. Failed, stale, malformed or
incomplete inspection remains a blocker.

The controller imports a fixed module closure only from the fully inventoried,
publisher-verified installed package. It checks every source/extension hash,
compiles source bytes without accepting cached bytecode, rejects ambient product
imports and does not add site/user/staged-candidate search paths. Store constructors,
resolution/recovery routines and native backing operations are not called. The
only package-native primitive used is `hosting_identity` on already held directory
and image descriptors; it reads host metadata and is rechecked before descriptor
release. The old installed package supplies these validators before publication;
the candidate installed package supplies them afterward. A missing API blocks
the operation and never selects an alternate package or interpreter.

The independently SHA256-pinned schema-2 session object has exactly:

| Field | Value |
| --- | --- |
| `schema`, `kind` | `2`, `upgrade-session` |
| `old`, `candidate` | Exact `final_maintenance_bindings` mappings with complete inventory/signing roles and archive digest; candidate requires `build`. A legacy predecessor mapping may omit `build` as described below. Resolve archive locations to admitted absolute external paths. |
| `controller` | Candidate `artifact_id` and `observer_sha256`. |
| `runtime_artifact_id` | Exact independently admitted installed predecessor or candidate artifact ID for this invocation. |
| `home`, `cooperation` | Account database home and the existing explicit all-user/cooperative window contract. |
| `history` | `request_sha256`, `previous_step_sha256`, `last_installed`, `candidate_access` (`none`, `possible`, `unknown`), `continuous_downtime` (boolean). |

For preparation, both history digests are null, last installed is the exact
predecessor, access is `none`, and downtime is continuously established. These
are independently established history assertions, not facts inferred from an
empty journal. For continuation, use the returned request and step digests in a
fresh independently admitted session with current history/cooperation. The app
bindings, original root denominator and baseline stay unchanged. Test reports
are retained release evidence, not fields added to this session.

Older schema-1 final mappings did not contain `build`. Preserve that exact old
mapping and signed app. After its full historical inventory, nested publishers
and descriptor/resource hashes pass, derive the predecessor build from its own
Info.plist and runtime descriptor. Require their versions, fixed bundle ID,
source ID in the independently admitted store runtime, and signed compatibility
resource to agree. Retain the derived build in that attempt without enriching
or changing the original mapping. Missing or conflicting old metadata refuses;
candidate build metadata cannot substitute for it. The candidate mapping still
requires an explicit independently admitted build.

Use the existing trusted static admission before each command. To preserve the
option of later paired observations, arrange [final result capture](#observations-after-a-completed-exact-pair)
before `prepare`. Substitute independently admitted absolute paths in this command.

```text
/Applications/StallionFS.app/Contents/Resources/Runtime/CPython/bin/python3.13 -I -B -S /external/observer.py upgrade --phase prepare --candidate-app /external/candidate/StallionFS.app --authorization /external/session.json --authorization-sha256 EXPECTED --publisher 4CQS5J4848 --retain /external/upgrade --root /exact/store
```

`prepare` requires an empty private external `0700` transaction directory and an
intact exact predecessor. It retains the original literal roots/reasons,
environment/default contract, both artifacts/archives, controller and history
before reading store controls. Candidate/archive locations must be outside
stores; archives must also be outside the installed and staged apps. The
baseline records every requested root's physical identity or admitted absent
default. Duplicate aliases remain separate requested rows. Pending work,
unknown activity, incomplete roots, unsafe paths or cleanup uncertainty stop.

Run one controller at a time. Each phase takes an exclusive, nonblocking lock
on the transaction directory while it checks and commits the next step. If
another controller holds the lock, let it finish, then check the retained steps
and any incomplete attempts before continuing. The lock covers this directory
only. Keep the agreed downtime in effect between commands.

Use the same transaction directory and explicit roots for every phase. Pin
each updated session independently. For an uninterrupted upgrade keep the
original `cooperation` object, including `confirmed_ns`, set
`history.continuous_downtime` to `true` and collect fresh native activity
evidence at every step.

1. For `publish`, use the request and step digests from `prepare` as
   `history.request_sha256` and `history.previous_step_sha256`. Keep
   `runtime_artifact_id` and `history.last_installed` at the predecessor ID
   and `history.candidate_access` at `none`.
2. After a committed `publish`, complete the instructed Finder replacement
   and independently admit the exact fixed-path candidate. For `verify`,
   use the request and step digests returned by `publish`. Set both
   `runtime_artifact_id` and `history.last_installed` to the candidate ID
   and `history.candidate_access` to `possible`.

If the history is uncertain or the window broke, preserve the evidence.
Use `resume` with the actual history when the installed app can be admitted.
A refused `verify` can leave an unclosed attempt that blocks the ordinary
handoff.

| Phase | Result |
| --- | --- |
| `publish` | Recheck both admitted artifacts, full original root coverage, continuous original cooperation and fresh native downtime while the exact predecessor is still installed. Durably record possible candidate exposure **before** returning the Finder instruction to preserve the predecessor and install the exact candidate. |
| `verify` | Require the actual fixed-path candidate, its full inventory/signatures, declared pair and candidate runtime. Reobserve the original roots and apply any required [completed-stage checks](#completed-native-creation-stages) before the ordinary Settings/discovery/link verification handoff. Record those manual outcomes separately. |
| `resume` | Inspect actual installed bytes and the bound journal/history. An intact predecessor after possible/unknown exposure yields exact-candidate repair. An intact candidate with unknown last-installed/access history or an unclosed attempt yields software-only verification, without the Settings/discovery handoff. Foreign or unresolved artifacts stop. |
| `rollback` | Before any exposure handoff, require positive complete baseline/current root evidence and unchanged uninterrupted cooperation/history. Keep the intact exact predecessor. This bounded route does not restore an older app after publication. |

Each invocation retains its own signature/activity/observation attempt. Steps
are exclusive, fsynced and read back, with the original request, baseline and
previous-step digests. These digests hash the exact canonical retained JSON bytes
including their final newline, so native `openssl dgst -sha256` can compare them
without Python. Partial/torn records are preserved and block continuation;
no step is silently discarded. A lost response after the exposure record was
written still counts as possible exposure. A stale external continuation digest
stops; inspect and independently reconcile retained history before supplying a
new digest. Record absence alone never proves that candidate code did not run.
Changed default/environment roots, dropped/added explicit roots, changed physical
identities and newly appearing absent-default roots stop instead of rebasing.

Every durably created attempt directory must be accounted for. Only its committed
step closes an attempt. An unreferenced attempt, including controller death before
the exposure record, is preserved and makes access unknown; it cannot silently
inherit the earlier prepared step's continuity. Such a transaction cannot issue
initial publication or predecessor rollback. Fresh complete admission may still
permit exact-candidate software repair. Unknown last-installed history likewise
cannot issue first publication or normal candidate verification; a claimed prior
candidate installation cannot be interpreted as an unexposed predecessor merely
because the actual current app is the predecessor.

Publication, enablement or a possible launch makes this transaction candidate-only
for software repair. An unknown launch/history interval or broken cooperative
window cannot regain predecessor rollback. Restoring an old app after candidate
STORE access needs a separately qualified reverse transition; it is not provided
by this forward controller. Preserve the old app/archive, candidate, partial
copies, records, every store and foreign command links throughout.

If installed Python is absent or partial, this Python controller cannot run.
Use the native/static no-Python procedure below with the exact independently
authorized **candidate** and fresh complete downtime to restore software
availability only. The original scope and all STORE restrictions remain. Do not
substitute predecessor restoration, a relocated Python or a source interpreter.
If exact candidate history/authority, static verification or native downtime is
unavailable, stop and preserve everything. After candidate restoration, verify
the full fixed-path inventory and nested signatures before launching its Python
and this externally admitted controller. Foreign/uncertain installed contents
need independently resolved history; do not overwrite them opportunistically.

Release qualification must exercise the real predecessor-to-candidate path,
including retained completed creation stages, normal unmount/remount,
cross-version content and admitted metadata persistence, cancelled/partial
publication, controller death and reboot recovery. Source tests exercise inert
app/store bytes and retained transaction I/O with controlled
signature/runtime/activity adapters. Signed installed replacement, FSKit
selection and user-data persistence remain unqualified. The default package
and observation report list no public upgrade support. To qualify a private
pair, the signed candidate's schema-2 `public_upgrade_support` list must include
the exact predecessor artifact ID and descriptor SHA-256 as one tuple. The
authenticated candidate mapping must carry the same list. An empty candidate
list causes `prepare` to refuse with `unsupported-predecessor`. Check the
finished signed artifacts regardless of prior private metadata trials.

### Completed native creation stages

When a completed stage is present, `prepare` uses the external candidate
observer with the authenticated installed predecessor validators. It retains the
exact authenticated predecessor extension plist bytes as
`predecessor-extension.plist` in the committed prepare attempt. Keep the
original request and committed step SHA256 pins independently outside the
transaction directory. Publish with the predecessor still at the fixed path and
preserve the committed record of possible candidate exposure before switching
the app.

After the fixed-path switch, the installed candidate supplies the validator
code. Verify the retained stages against the original predecessor runtime
binding and authenticated plist from the prepare attempt. Both installed builds
must be able to validate the predecessor's protocol-3 creation proof.
Check the native-creation Git contract, the required predecessor validator API
and the hashes of all four inventoried writer modules. Load validators only
from the admitted fixed-path app. Never execute from a staged copy or Trash.

The installed predecessor checks its own creation policy at prepare and
publish. Historical derived defaults identified by importer hashes
`a9d2934b…` and `bad196d3…` remain readable without rewriting requests or
receipts. A candidate may admit an inherited default only against the original
authenticated prepare baseline, including unchanged paths and control bytes.
Authentication of a historical stage does not waive that controlled baseline.
A completed import records the budget mode and all six limits. These values
can confirm an explicit request, but the result alone cannot identify which
source revision computed a default. Keep the original request and upgrade
records.

A fresh replacement cannot use an old derived default. It requires the current
default or the original exact six explicit limits, and the same admitted runtime.
Do not substitute current limits or silently enlarge a budget. Historical
readability grants no new writer authority.

The controller's scratch record binds files under `input` beside `repo` before
native writes. Completed candidates must finish the journaled `input_cleanup`
sequence before installation. A cleanup failure retains the complete journal
and proof. Controlled continuation requires their unchanged ownership and
candidate evidence. Failed imports remain inspectable and may use only the
existing deliberate eligible purge route. Historical stage-root scratch lacks
this input-bound proof and remains a reported blocker. Do not move it into
`input`, synthesize identities or delete it to satisfy stage admission.

These are offline creation and recovery controls. They do not establish mounted
persistence, installed upgrade acceptance, signing or performance qualification.

Ordinary staged verification requires committed prepare and publish steps,
affirmative uninterrupted cooperation, no orphan attempts,
`candidate_access` set to `possible`, and `last_installed` set to the exact
candidate artifact ID. If the journal records a return to the predecessor after
observing the candidate, this transaction can no longer establish a continuous
upgrade. Preserve the journal and follow the candidate-only repair procedure.
Confirm the installed candidate's identity and signatures, recheck validator
module selection and applicable downtime, and
collect fresh native activity evidence. Require the full original stage set
and matching stage, workspace and payload identities and control hashes.
Recheck exact ownership, owner-only modes, idle lock identities and the
use-lock lease generation. Require the workspace creation journal to remain
absent. Stop on missing or changed evidence and preserve the receipts. Do not
delete them, change their permissions or bypass a failed check.

Upgrades with no retained creation stages use the same original root checks.
The staged checks grant neither STORE access nor maintenance clearance.
Candidate software repair remains software-only. Unsupported or unknown
history blocks paired observations. The original transaction stays intact.

### Observations after a completed exact pair

1. Before `prepare`, check that the two final signed release mappings fit
   together in each authorization. The limit is 4,194,304 bytes for each
   complete input file, including the enclosing post-upgrade fields,
   whitespace and any final newline. Check each file again before use.
   Never omit inventory rows or signing roles to fit the limit.

   Set up exclusive stdout capture in an admitted private location outside
   the app, stores and transaction directory. Start with the
   original `--retain` directory empty. Use the exclusive redirection shown
   below with a new capture path for each phase. For `prepare`, `publish` and
   `verify`, require a zero process exit and final JSON with `exit_code: 0`,
   `status: manual-step-ready`, the expected phase handoff and
   `cleanup_complete: true`. A step can commit before outer descriptor
   cleanup fails. After successful cleanup, place the exact stdout bytes,
   including the final LF, exclusively in the original transaction as
   `prepare-result.json`, `publish-result.json` or `verify-result.json`,
   respectively, with mode `0600`. Independently pin each successful outcome
   at capture and verify each retained file against its pin. Keep stdout
   separate from stderr. Stop this route on a failed or missing final result.
   Preserve the evidence without reconstructing stdout or retrying a committed step.
2. Require the independently authorized exact pair and the original
   identity-pinned transaction closed with exactly the three ordinary steps
   (`step-0000.json` through `step-0002.json`) and no other attempts. Record the
   original verify handoff's manual Settings, discovery and link outcomes.
   Keep those notes and independent pins outside the transaction directory.
   The reader rejects unexpected top-level entries. Preserve the original
   request, baseline and phase records. Establish history
   independently for every ordered literal root and reason, including default,
   environment and repeated explicit roots. Preserve the order and reasons
   even when multiple rows identify the same store. Through `prepare`, the
   predecessor must be the only installed app that could run or write to the
   STORE. The admitted external candidate observer and activity collector
   run read-only checks during the handoff. Allow no STORE writers from
   `prepare` through ordinary `verify`. Since verification, the exact
   candidate must be the only app that could run or write to those stores.
   These requirements also apply to intervals with no activity.
   Keep the required all-user cooperation and fresh native activity checks.
   In each new paired report, require `provenance` to be `predecessor` for
   every inherited stage and `candidate` for later stages validated against
   the candidate’s writer proof. Leave the original phase reports unchanged.
3. Obtain fresh independent authorization for the current operation and exact
   fixed-path candidate. Keep the original ordinary verify session unchanged
   inside it and use the current cooperation at the outer level. Use this
   strict schema with exactly the fields shown and an independent SHA-256 pin
   of the complete authorization bytes.

   | Field | Required value |
   | --- | --- |
   | `schema`, `kind` | `3`, `post-upgrade-observation` |
   | `operation`, `nonce` | `remove`, `reinstall` or `restore`, with a fresh nonce of 32 lowercase hexadecimal characters |
   | `home`, `cooperation`, `roots` | Verified account home, current cooperative window and complete original ordered literal root/reason rows |
   | `session` | Original schema-2 `upgrade-session` submitted for ordinary `verify` |
   | `upgrade` | `path`, `identity`, `request_sha256`, `baseline_sha256`, `phases` |
   | `upgrade.phases` | Three entries in prepare, publish, verify order, each with `step_sha256`, `authorization_sha256`, `observation_sha256`, `result_sha256` |
   | `lineage` | `through_prepare` is an array with only the old artifact ID. `handoff_writers` is an empty array. `since_verify_executables` and `since_verify_writers` are arrays each with only the candidate artifact ID. |
   | `removal` | `null` for remove. For reinstall and restore require `path`, `identity`, `nonce`, `request_sha256`, `authorization_sha256`, `observation_sha256`, `result_sha256` of the successful paired remove. |

   Use the original physical directories. Encode each `identity` as the
   two-integer JSON array `[device, inode]`. Pin the raw original request,
   baseline, steps, attempt authorizations, observations and final results
   against independent records. The prepare authorization pin also covers
   the transaction’s top-level `authorization.json`.
   Hash each file exactly as supplied or retained. Keep the original
   authorization formatting and any final LF. Preserve each attempt’s
   `activity.json` alongside its observation. The final result pins come
   from the captured successful command outcomes. A committed
   step, an observation file or a freshly calculated hash of a suspect file
   cannot supply that authority. Preserve the original controls unchanged.
4. Before running any installed command, repeat static admission of the
   exact fixed-path candidate and its external observer. Establish the
   all-user window, unmount normally and complete the manual link and
   Settings checks. Quit normally and let helpers exit. Confirm that every
   workspace is offline and collect fresh downtime evidence.

   Set `OPERATION=remove`, use a fresh empty private `0700` retention directory
   and repeat the original explicit `--root` arguments in order. The output
   directory must neither contain nor be inside the installed app, any STORE,
   the upgrade transaction or the previous removal directory. A busy output
   lock stops the run before it writes there. A busy history lock can stop
   it after output begins. In either case, preserve all evidence and use a
   fresh empty directory for a later authorized observation.

   Use the admitted absolute paths and set `EXPECTED_SHA` to the independent
   authorization digest. Set `STDOUT` to a fresh path in the separate private
   capture location.

   ```sh
   (
     umask 077
     set -C
     /Applications/StallionFS.app/Contents/Resources/Runtime/CPython/bin/python3.13 \
       -I -B -S /external/observer.py "$OPERATION" \
       --authorization /external/paired-session.json --authorization-sha256 "$EXPECTED_SHA" \
       --publisher 4CQS5J4848 --retain /external/new-observation --root /exact/store > "$STDOUT"
   )
   ```

   Require a zero process exit, final `exit_code: 0`,
   `status: no-known-blockers-at-observation`, `cleanup_complete: true` and
   full original root coverage. After a successful paired remove, place the
   exact stdout with its final LF exclusively in that removal directory as
   private `0600` `result.json`. Read it back and independently retain its
   directory identity, remove nonce and raw authorization, request,
   observation and result SHA-256 pins. Preserve the removal directory’s
   original `activity.json` for both restoration operations. Before Finder
   withdrawal, save the independent data and terminal-control baseline from the
   [manual removal steps](#finite-removal-and-restoration-procedure). For a
   same-byte claim, independently record the logical size and full SHA-256
   of every quiescent offline backing with the identity and timestamp checks
   above. Use Finder Move to Trash only for the exact admitted candidate and
   preserve the withdrawn copy.
5. For either reinstall or restore, first apply the target-state table in
   the [manual procedure](#finite-removal-and-restoration-procedure). Keep
   an intact exact candidate. For an absent or partial app, use the authorized
   Finder procedure to restore only that exact candidate. Stop on a different
   or uncertain installation. Repeat static admission at the fixed path
   before any installed code runs. Check Settings, discovery and owned links
   as above. Quit normally and let helpers exit. Each operation gets its
   own fresh authorization and nonce distinct from the removal nonce, and
   independently binds the successful paired remove. Under fresh native
   downtime, repeat the command with that operation, authorization and a
   new empty retention directory. Keep the window free of STORE writes from
   the remove baseline through comparison. Require matching complete root
   reports, including the lifecycle file hashes, for every original row.
   Independently compare the retained data, identities and terminal controls.
   For a same-byte claim, repeat the whole-image SHA-256 and size
   checks on every backing and compare with the pre-withdrawal baseline. Stop
   on any mismatch or missing evidence.

If Python is missing or partial, use the
[no-Python native/static checks](#no-python-admission-and-decision-commands)
under independent exact-candidate authority for software restoration only.
Keep the original transaction and removal evidence. After re-admitting the
fixed-path candidate for reinstall or restore, a paired observation still
requires the original successful removal and fresh authorization. An
interrupted upgrade follows the separate candidate-only repair route.

These source checks cover exact paired histories, including distinct
predecessor and candidate completed stages. Final signed installed removal,
reinstall and restoration trials remain unqualified. The observations leave
`maintenance_clearance` and `store_access_eligible` false. Any later STORE
use or maintenance requires its own qualification and authority.

## No-Python admission and decision commands

Use this branch only to restore executable availability. It is an intermediate
software-only checkpoint for the manual procedure above; it never opens a store.
Native activity checks do not decide artifact history or human cooperation.

Before executing the retained leaf, verify the external release record's bytes
against its independently authenticated expected SHA256, then the exact archive
against that record. Use native `/usr/bin/openssl`, not interpreter scripts such
as `shasum`. The following paths are examples to substitute from the retained
record. Every parent must be physically admitted first: inspect each component
with `/bin/ls -lde` and `/usr/bin/stat -f '%d:%i %u:%Lp %HT'`; require no symlink,
expected owner (root or this UID), no group/other writes, no unsupported ACL, and
match the retained external parent's device/inode. The external root itself is
private 0700. A missing/changed parent requires fresh metadata-only disjointness
admission against the original roots, not an arbitrary new private directory.

```sh
set -eu
RELEASE=/external/final-release.json
ARCHIVE=/external/exact-app.zip
EXPECTED_RELEASE_SHA=INDEPENDENTLY_AUTHENTICATED_64_HEX_DIGEST
line=$(/usr/bin/openssl dgst -sha256 -r "$RELEASE")
[ "${line%% *}" = "$EXPECTED_RELEASE_SHA" ]
line=$(/usr/bin/openssl dgst -sha256 -r "$ARCHIVE")
[ "${line%% *}" = "$(/usr/bin/plutil -extract archive.sha256 raw -expect string "$RELEASE")" ]
/bin/mkdir -m 700 /external/new-extraction
/usr/bin/ditto -x -k "$ARCHIVE" /external/new-extraction
STAGED=/external/new-extraction/StallionFS.app
[ ! -L "$STAGED" ]
[ "$(/usr/bin/stat -f '%Lp' "$STAGED")" = 755 ]
count=$(/usr/bin/plutil -extract signing_roles raw -expect array "$RELEASE")
[ "$count" -gt 2 ]
i=0
while [ "$i" -lt "$count" ]; do
  code=$(/usr/bin/plutil -extract "signing_roles.$i.path" raw -expect string "$RELEASE")
  requirement=$(/usr/bin/plutil -extract "signing_roles.$i.requirement" raw -expect string "$RELEASE")
  /usr/bin/codesign --verify --deep --strict -R "$requirement" "$STAGED/$code"
  i=$((i+1))
done
```

The authenticated mapping's `signing_roles` is generated by final packaging:
outer app, extension, standalone leaf and every Mach-O role, each verified
against the independent expected publisher. A candidate does not supply this
trusted mapping. The archive check binds the exact complete signed app inventory,
including empty directories, file/link types and modes; extraction is from those
already admitted bytes into a fresh private location. Repeat static checks on the
installed fixed path before launching its Python or Host. For a broken installed
app, never run that broken runtime to make these decisions.

Recover a missing external leaf only from the above admitted archive. Copy that
one fixed role exclusively into the already admitted external location, then
check its expected bytes and standalone signature before launch:

```sh
set -eu
LEAF=/external/stallionfs-maintenance
(umask 077; set -C; /bin/cat "$STAGED/Contents/Resources/Maintenance/stallionfs-maintenance" > "$LEAF")
/bin/chmod 700 "$LEAF"
[ ! -L "$LEAF" ]
[ "$(/usr/bin/stat -f '%u:%Lp:%l' "$LEAF")" = "$(/usr/bin/id -u):700:1" ]
/bin/ls -le "$LEAF"
line=$(/usr/bin/openssl dgst -sha256 -r "$LEAF")
[ "${line%% *}" = "$(/usr/bin/plutil -extract artifact.native_sha256 raw -expect string "$RELEASE")" ]
/usr/bin/codesign --verify --strict -R '=anchor apple generic and identifier "com.alvinhhh.stallionfs.maintenance" and certificate leaf[subject.OU] = "4CQS5J4848"' "$LEAF"
```

Require no ACL entries in that small `ls` output. If an external leaf already
exists, do not overwrite it: inspect its existing owner/mode/link/ACL/hash and
signature using the same checks, or use a fresh exclusively created control
name. Only the independently admitted exact leaf may execute.

The following is the actual finite native activity decision command block.
Set `LEAF`, `RETAIN_PARENT`, `OBSERVATION`, and `EXPECTED_PARENT_ID` to the admitted
external leaf, its admitted parent, a **new** child directory, and that parent's
retained `device:inode`. It creates no app/store file. Run it immediately after
all possible users establish/reconfirm the current maintenance window. It has
no hundreds-row manual classification step: the native summary is derived from
the same acquired typed rows, excludes only its stable exact own worker/controller
identities and paths, computes recursive helper descendants, and blocks other
UID sessions or account-lookup uncertainty. No login rows do not prove human
cooperation. All possible users must continue to cooperate, including users
without an active login record.

<!-- native-activity-decision -->
```sh
set -eu
: "${LEAF:?}" "${RETAIN_PARENT:?}" "${OBSERVATION:?}" "${EXPECTED_PARENT_ID:?}"
[ "$(/usr/bin/stat -f '%d:%i' "$RETAIN_PARENT")" = "$EXPECTED_PARENT_ID" ]
[ "$(/usr/bin/stat -f '%u:%Lp' "$RETAIN_PARENT")" = "$(/usr/bin/id -u):700" ]
[ "$(/usr/bin/dirname "$OBSERVATION")" = "$RETAIN_PARENT" ]
/bin/mkdir -m 700 "$OBSERVATION"
if "$LEAF" retain "$OBSERVATION"; then leaf_exit=0; else leaf_exit=$?; fi
[ "$leaf_exit" = 0 ]
C="$OBSERVATION/native-completion.json"
R="$OBSERVATION/native.json"
value() { /usr/bin/plutil -extract "$1" raw -expect "$2" "$3"; }
for file in "$C" "$R"; do
  [ ! -L "$file" ]
  [ "$(/usr/bin/stat -f '%u:%Lp:%l' "$file")" = "$(/usr/bin/id -u):600:1" ]
done
[ "$(value schema integer "$C")" = 1 ]
for flag in complete reaped streams_eof output_readback output_durable directory_bound output_bound cleanup_complete; do
  [ "$(value "$flag" bool "$C")" = true ]
done
for flag in io_error close_errors; do [ "$(value "$flag" bool "$C")" = false ]; done
[ "$(value returncode integer "$C")" = 0 ]
[ "$(value outcome string "$C")" = success ]
[ "$(/usr/bin/stat -f '%z' "$R")" = "$(value output_bytes integer "$C")" ]
line=$(/usr/bin/openssl dgst -sha256 -r "$R")
[ "${line%% *}" = "$(value output_sha256 string "$C")" ]
[ "$(value schema integer "$R")" = 1 ]
[ "$(value scope string "$R")" = global-kernel-snapshot ]
[ "$(value complete bool "$R")" = true ]
[ "$(value uncertainties array "$R")" = 0 ]
[ "$(value processes array "$R")" -gt 0 ]
[ "$(value activity.scope string "$R")" = global-cooperative-snapshot ]
[ "$(value activity.clear_at_observation bool "$R")" = true ]
for count in helpers descendants mounts other_user_sessions; do
  [ "$(value "activity.$count" integer "$R")" = 0 ]
done
[ "$(/usr/sbin/sysctl -n kern.bootsessionuuid)" = "$(value boot_id string "$R")" ]
[ "$(/usr/bin/stat -f '%d:%i' "$RETAIN_PARENT")" = "$EXPECTED_PARENT_ID" ]
printf '%s\n' 'Native activity checks passed'
```

A nonzero command status, lookup/denial/timeout, changed binding, missing output,
current-boot mismatch, known helper/descendant/mount or another UID session means
**stop before Finder replacement**. Keep both files and partial receipts. The
same native snapshot can be complete with an active helper or mount: the summary
must independently pass. Native `clear_at_observation` is a diagnostic snapshot,
not authorization. The current host's unknown live paths still prevent passage.

After this command passes, inspect only the small independent history/cooperation
packet: (1) authenticated artifact/publisher identity survives; (2) last installed
artifact is exactly that record's artifact ID; (3) there is no possible newer or
unknown executable history; (4) all possible users have reconfirmed the current
window/boot and remain stopped; (5) original root request and STORE uncertainties
are preserved, even if unavailable. If any of1-4 is missing, stop; do not choose
an older archive. A lost request in5 can permit **software-only** restoration,
but never STORE access or silent scope reduction. Unknown/mixed STORE mutation
history similarly stays blocked while exact software availability can be restored.

For an interrupted declared upgrade, replace the same-artifact history conditions
2 and 3 with the independently admitted upgrade session and its exact candidate
release mapping: verify the original request and latest step byte digests against
the retained independent pins; preserve the candidate-only exposure/history
classification; exclude any executable outside the admitted predecessor/candidate
pair. Admit the schema-2 pair and current candidate runtime selection from the
retained authenticated release/session packet before the native procedure. This
manual software-only branch may repair only that candidate, never the predecessor.
A missing/torn transaction, unavailable pins, foreign/unknown executable identity,
or inability to establish this limited history stops; no current Python policy
result is invented. Unknown STORE mutations within the admitted pair still block
STORE access. All native/static checks, fresh cooperation and original-scope
preservation remain mandatory.

Only after every applicable check passes may Finder copy the statically admitted
`STAGED` app to `/Applications/StallionFS.app` for the exact absent/partial/known
interrupted same-artifact case or the admitted candidate-only upgrade repair
above. Record cancellation/denial/space/copy failure as
an interruption and reacquire before retry. An intact-wrong target with unknown
or possibly newer history stops. Recheck the installed bytes and static signing
roles.

- For candidate-only repair, record fixed-path admission and preserve the
  original upgrade journal. Stop at software restoration. If follow-up is
  needed, use `upgrade --phase resume` on the original transaction. Even a
  software-only result requires the controller's root and stage checks.
- For same-artifact restoration, complete the applicable Settings and
  discovery checks. Quit the restored app normally and let its helpers exit.
  Run the admitted observer over the original roots for the
  [pre-use checks](#finite-removal-and-restoration-procedure).

Keep exact dormant requests pending for separately qualified recovery.
Reboot or resumed work at any point invalidates the snapshot and requires the
whole fresh activity/boot/cooperation check again.

The owned native fixture tests compile the same retained collector with test-only
fixed typed snapshots, then execute the exact command block above: a positive
snapshot passes; active helper plus descendant, active mount, unknown path,
and other-account session snapshots fail. Additional native tests exercise
truncation, wrong bytes/receipt, deadline, controller loss and close uncertainty.
These are executable no-Python decision tests, not final publisher/installed proof.

## Exact installed layout before any runtime launch

Publisher equality alone is insufficient: another intact same-publisher artifact
must not run in place of the admitted exact artifact. Generate a physical native
`mtree` specification from `STAGED` **after** its archive hash and all static role
checks above. `mtree` on the qualification host supports `sha256digest`; an OS
without that keyword must stop, never substitute a weaker digest. Use a fresh
specification path under the admitted external control parent. Set
`APP_TO_CHECK=/Applications/StallionFS.app` for the actual installed comparison.
Admit all physical parent components first as described above; the target must
be an ordinary directory at that exact fixed path, never an alias/translocation.

<!-- exact-layout-decision -->
```sh
set -eu
: "${STAGED:?}" "${APP_TO_CHECK:?}" "${LAYOUT_SPEC:?}"
[ ! -L "$STAGED" ]
[ ! -L "$APP_TO_CHECK" ]
[ -d "$APP_TO_CHECK" ]
[ "$(/usr/bin/stat -f '%Lp' "$STAGED")" = 755 ]
[ "$(/usr/bin/stat -f '%Lp' "$APP_TO_CHECK")" = 755 ]
(umask 077; set -C; /usr/sbin/mtree -c -P -k type,mode,link,sha256digest,acldigest -p "$STAGED" > "$LAYOUT_SPEC")
comparison=$(/usr/sbin/mtree -P -p "$APP_TO_CHECK" -f "$LAYOUT_SPEC")
[ -z "$comparison" ]
bad=$(/usr/bin/find -P "$APP_TO_CHECK" \( ! -uid 0 -a ! -uid "$(/usr/bin/id -u)" \) -print -quit)
[ -z "$bad" ]
bad=$(/usr/bin/find -P "$APP_TO_CHECK" -type f -links +1 -print -quit)
[ -z "$bad" ]
printf '%s\n' 'Exact app layout checks passed'
```

These are physical, read-only checks of every file/type/mode/link/SHA256/ACL and
all entries, including empty directories. Missing/extra entry reporting stays enabled. Require both a zero command
status and empty comparison output: this native mtree can report an extra entry
while returning zero, so its exit status alone is insufficient. Never add update/remove/ignore flags (`-u`, `-U`, `-r`, `-e`, `-w`)
or follow-link `-L`. A mismatch, inaccessible member, wrong owner, hardlink,
missing/extra member or changed descriptor/interpreter stops before executing
any installed code. Independently repeat the trusted release record's static
publisher-role loop with `STAGED` replaced by the admitted fixed installed path.
Only after **both** exact layout and static role checks pass may the installed
interpreter or Host run. They authenticate no part of their own bootstrap.

For missing/broken-app restoration, the admitted staged artifact can be copied
without executing its Python. Apply the exact-layout and static-role checks to
the installed result before any restored runtime launches. This step precedes
the fresh native activity snapshot, so thousands of file hashes do not consume
that snapshot's freshness window. Later binding changes invalidate both steps;
maintain the cooperative window and repeat after an interruption or restart.
The owned fixture tests execute this exact native `mtree`/`find` block for the
positive layout and changed bytes/mode/link/type, missing empty directory,
extra entry and hardlink refusals. No Documents metadata waiver is implied.
