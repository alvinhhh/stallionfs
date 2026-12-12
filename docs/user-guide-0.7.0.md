# StallionFS 0.7.0 user guide

## Install, upgrade, and remove

The signed installer is not available on `main`. For the command line and
ordinary APFS workspaces, use the [source install](../README.md#installation)
on macOS with Python 3.11+, Xcode Command Line Tools, and APFS workspace
storage. These source instructions do not install or enable the FSKit app.

To replace a source install, stop commands using the old environment. Use the
same source-install steps from the desired checkout in a fresh virtual
environment. If you reuse the same checkout, use a different path such as
`.venv-replacement` in the environment creation, install, and activation
commands. Keep the old environment until `command -v sfs` points to the new
environment's `bin/sfs` and `sfs --help` runs successfully.

To remove a source install, stop editors, shells, and other processes using
its workspaces. With the old CLI, run `sfs unmount WORKSPACE_ID` for each
mounted [APFS disk-image workspace](usage.md#disk-image-workspaces) you own.
For a custom store, use the same `STALLIONFS_HOME` setting or run
`sfs --root STORE_PATH unmount WORKSPACE_ID`. If a volume is busy or you cannot
confirm it unmounted, keep the old CLI available until you resolve the mount state.

Before deactivating and removing the old environment, confirm that your stores
are outside it, including the default `~/Library/Application Support/stallionfs`
and any stores selected with `STALLIONFS_HOME` or `--root`. Preserve those stores.

There is no qualified end-user FSKit app upgrade or uninstall procedure on
`main`. For controlled work on an already installed app, follow the
[exact-artifact removal and restoration procedure](fskit-maintenance.md#finite-removal-and-restoration-procedure).
Keep the authenticated recovery archive and every store. Stop all writers
across users and normally unmount each identified owned workspace through the
admitted app while it is intact. Stop if a workspace is busy or its mount state
is uncertain. Quit normally and check the exact extension's selection and
enablement in File System Extensions settings as directed by the procedure.

If the app copy is incomplete or the app and extension have different product
versions or build numbers, preserve the copies and stores until you can verify
the exact installed artifact. The bundled
`sfs command install` and `sfs command remove` only manage the owned
per-user `~/.local/bin/sfs` link, not the app, extension, or workspace data.

## Check your workspace store

Run `sfs doctor` to test APFS cloning and copy-on-write isolation in your
selected store. It reports the store path, Git and Python versions, and any
remaining staging entries.
It does not verify signatures, the installed app, or extension enablement.

Run `sfs doctor --installation` for a read-only installation report and an
ordered removal plan. Use `sfs --root STORE_PATH --json doctor --installation`
for JSON.

Exit 0 requires Apple silicon and macOS 27 or later for the packaged app.
Doctor checks execute permission and the macOS arm64 Mach-O layout of the
host, FSKit extension and bundled `sfs` launcher. It checks that the declared
segments fit in the file and the entry point lies in a file-backed segment
marked executable.
It does not launch the app or test extension enablement. The app and extension
must match in product version and build number. The app's product version
must match the CLI, and `PATH` must select the owned `sfs` link.
Exit 1 means a check needs attention, such as an unsupported or unverified
platform, a partial copy, or a mixed app and extension build. Developer ID
signature, Gatekeeper status, and store existence are informational.

## Take a snapshot and roll back

### Folders and APFS disk images

Stop all writers, including editors and background processes. For `snapshot`,
`rollback` and `close`, the repository needs standalone Git storage and no
active Git locks. Release all open files and directories on an APFS disk
image so it can detach normally.

```sh
sfs snapshot WORKSPACE_ID --name before-change --quiescent
sfs snapshots WORKSPACE_ID
sfs rollback WORKSPACE_ID SNAPSHOT_ID --quiescent
sfs retained
```

Use the ID in the first column of `sfs snapshots`. A folder snapshot includes
untracked and ignored files. Folders require `--quiescent` for snapshot and
rollback. The flag confirms that you stopped writers. It cannot stop them for
you. [APFS disk images](usage.md#snapshots-and-rollback) can omit the flag for
these two commands.

Rollback leaves the snapshot unchanged. The returned `recovery` ID locates
the previous workspace contents in `recovery/RECOVERY_ID` under the store.
Keep separate backups of work you need.

An interrupted rollback can block purge of unrelated snapshots, recovery
entries and ordinary trash in the same store. Leave all journals in place,
even if the workspace looks usable. Save the store path, any known IDs and
the error for recovery help.

### Native images

Use the snapshot name as the rollback ID. Native snapshots and rollback
recovery entries share a 32-entry catalog **inside the image**. Rollback
needs one free entry and returns the recovery name.

For an [owned native workspace](usage.md#owned-native-workspaces), flush and
stop all writers and release open files and directories. While mounted, use
`--quiescent` for both snapshot and rollback. Each command can briefly
unmount the workspace and then remount it.

- To save a snapshot, run `sfs snapshot WORKSPACE_ID --name before-change --quiescent`.
- To return to that snapshot later, run `sfs rollback WORKSPACE_ID before-change --quiescent`.

To list the catalog, first run `sfs unmount WORKSPACE_ID` if the workspace
is mounted, then run `sfs snapshots WORKSPACE_ID`. Keep
[externally registered images](usage.md#closed-native-images) closed for
snapshot, listing and rollback.

If a native operation fails, save its IDs and diagnostics and check the
outcome before retrying. A snapshot or rollback can commit before a remount
fails. For an owned native snapshot or rollback with `--quiescent`, use the
reported operation ID in `sfs snapshots WORKSPACE_ID --operation OP`.

## Clean up workspaces

### Remove and restore

Stop all users of the workspace. For folders and APFS disk images,
`sfs remove WORKSPACE_ID` moves the workspace to ordinary trash.

An owned native workspace must already be unmounted before removal. If it
is mounted, run `sfs unmount WORKSPACE_ID` first. Removal also requires
enrollment, [seven days of confirmed inactivity](#enable-cleanup) and a free
retention slot. It moves the workspace to **protected trash**. External
native registrations cannot be removed or retired this way.

Use `sfs list trash` to find the workspace ID and `sfs restore WORKSPACE_ID`
to bring it back. Restoring an owned native workspace leaves it unmounted.
If restore reports that the workspace is active but trash protection could
not be updated, resolve the storage error and reopen the workspace at the
reported location.

Removal, restore, retirement and GC refuse a folder workspace with
`workspace.sparseimage` next to `repo/`. The same filename inside `repo/` is
ordinary content. Stop writers, leave both in place and save the workspace
ID and error. Do not use purge to bypass the refusal. Once the image is
detached, a confirmed purge can permanently delete both.

### Enable cleanup

Cleanup is off by default. After all users have stopped, enroll the workspace
and record closure. Enabling cleanup applies to all enrolled workspaces in
the selected store.

```sh
sfs enroll WORKSPACE_ID
sfs close WORKSPACE_ID --quiescent
sfs cleanup --enable
sfs cleanup
sfs cleanup --apply
```

After seven days closed, `sfs cleanup --apply` or a later managed command
can move an eligible workspace to protected trash. Ordinary `sfs run` exit
leaves the workspace open. Folders also support [cooperative session retirement](usage.md#cooperative-session-retirement).
Use `sfs cleanup --disable` to stop future passes.

An enrolled, unmounted owned native workspace can retire even without
`close`. The seven-day period starts when `sfs cleanup --apply` or an
automatic pass first confirms it is idle. A changed image restarts the
clock. Preview never starts it.

Folder and APFS disk-image snapshots, their rollback recovery entries and
protected trash share 32 slots per store. Check `sfs retained` for current
usage. A preview can list a workspace under `would_retire` even when all
slots are full. Check `retired` and `skipped` after applying cleanup.
The store keeps existing data when it runs out of slots.

### Permanently delete data

`sfs gc` previews ordinary trash at least 24 hours old by default.
`sfs gc --yes` deletes eligible entries. GC always skips protected trash.

**Explicit purge has no waiting period.** It can delete ordinary or protected
trash immediately. Purging an owned native workspace also deletes every
snapshot and recovery entry inside its image.

Preview the individual item first. The snapshot and recovery commands below
apply to entries stored separately from the workspace.

```sh
sfs purge trash WORKSPACE_ID
sfs purge snapshots SNAPSHOT_ID
sfs purge recovery RECOVERY_ID
```

Check the selected store and ID and back up anything you need. Add `--yes`
only to the command for the item you intend to delete permanently.
