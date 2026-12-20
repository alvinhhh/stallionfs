"""Cooperative workspace snapshots, recovery, and protected retirement."""
from __future__ import annotations

import contextlib
import fcntl
import math
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
import uuid

RETENTION_COUNT = 32
STALE_SECONDS = 7 * 86400


def replace_json(path, value, *, temporary_dir=None):
    """Replace mutable state atomically; write_json remains create-only."""
    fd, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=temporary_dir or path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            core.json.dump({'format': 1, **value}, stream, sort_keys=True, indent=2, allow_nan=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def identity(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise core.StallionError(f'Unexpected symlink: {path}')
    return [info.st_dev, info.st_ino]


def entry_exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def finite_time(value):
    return (type(value) is int or (type(value) is float and math.isfinite(value))) and value > 0


def _validate_rollback_record(record, workspace):
    fields = {'format', 'id', 'workspace', 'recovery', 'snapshot', 'backend',
              'created', 'old', 'candidate', 'outcome'}
    if (record.keys() != fields or record['workspace'] != workspace or
            record['id'] != record['recovery'] or record['backend'] not in ('folder', 'image') or
            record['old'] == record['candidate'] or not finite_time(record['created'])):
        raise core.StallionError('Uncertain rollback record; retained without changes')
    for key in ('recovery', 'snapshot'):
        core.identifier(record[key], 32)
    for key in ('old', 'candidate'):
        pair = record[key]
        if not isinstance(pair, list) or len(pair) != 2 or any(type(n) is not int or n < 0 for n in pair):
            raise core.StallionError('Uncertain rollback identities; retained without changes')


def _prepare_rollback_journal(journal, published, slot, *, pre_exchange):
    """Under the workspace and retention locks, account for the intent writer's links."""
    prefix = f'.{journal.name}.'
    staged = [p for p in journal.parent.iterdir() if p.name.startswith(prefix)]
    uncertain = f'Uncertain rollback journal links at {journal}; retained without changes'

    def writer_link(path):
        if not core.re.fullmatch('[a-z0-9_]{8}', path.name[len(prefix):]):
            return False
        info = path.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 2 and
                os.path.samestat(published, info) and info.st_ctime_ns == published.st_ctime_ns)

    if staged:
        if (not pre_exchange or len(staged) != 1 or published.st_nlink != 2 or
                not writer_link(staged[0])):
            raise core.StallionError(uncertain)
    elif published.st_nlink != 1:
        # Current writers stage in this recovery slot. Leave that link with the payload.
        if not pre_exchange or published.st_nlink != 2 or not any(
                writer_link(p) for p in slot.iterdir() if p.name.startswith(prefix)):
            raise core.StallionError(uncertain)

    info = journal.lstat()
    if (not stat.S_ISREG(info.st_mode) or not os.path.samestat(published, info) or
            info.st_nlink != published.st_nlink or info.st_ctime_ns != published.st_ctime_ns):
        raise core.StallionError(uncertain)
    if staged:
        staged[0].unlink()
    if pre_exchange:
        # A previous attempt may have unlinked the legacy name and then failed
        # this fence. Keep the canonical intent until the absence is durable.
        core.sync_directory(journal.parent)


class Lifecycle:
    @contextlib.contextmanager
    def _lease(self, workspace):
        core.identifier(workspace, 32)
        path = self.root / 'locks' / f'use-{workspace}'
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise core.StallionError(f'Unsafe workspace lease: {path}')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise core.StallionError(f'Workspace is in managed use: {workspace}') from exc
            yield fd
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def _workspace_lock(self, workspace, *, reconcile=True, native_result=None):
        # Acquisition order: managed-use lease, workspace lock, retention lock.
        try:
            with self._lease(workspace), core.lock(self.root / 'locks' / f'workspace-{workspace}', blocking=False):
                if reconcile:
                    self._reconcile(workspace)
                yield
        except BaseException as error:
            if native_result is not None and native_result[0] is not None:
                try:
                    error.native_image_result = native_result[0]
                except BaseException:
                    pass  # Preserve the original cleanup error; delivery may remain impossible.
            raise

    def _payload(self, path, meta):
        if meta.get('backend') == 'native-image':
            if meta.get('ownership') == 'store-created':
                from ._native import installed_target
                target = installed_target(self, path, meta, confirmed=False)
            else:
                target = core.native_target(meta)
            return Path(target['directory']) / target['component']
        return path / ('workspace.sparseimage' if meta.get('backend') == 'image' else 'repo')

    def _state(self, workspace):
        return self.root / 'lifecycle' / f'{workspace}.json'

    def _open(self, workspace, path, meta, *, enrolled=None, retention_locked=False, retiring=False):
        marker = self._restore_evidence(workspace, path, meta)
        state_path = self._state(workspace)
        previous = core.read_json(state_path) if entry_exists(state_path) else {}
        if meta.get('backend') == 'native-image' and meta.get('ownership') != 'store-created':
            enrolled = False
        elif enrolled is None:
            enrolled = previous.get('enrolled') is True
        state = {'id': workspace, 'generation': uuid.uuid4().hex, 'status': 'open',
                 'enrolled': enrolled,
                 'object': identity(path), 'payload': identity(self._payload(path, meta))}
        if marker is not None and path.parent == self.root / 'workspaces':
            if marker.suffix == '.json':
                # Retirement may have stopped before moving a still-closed
                # workspace. Reopen it with its previous enrollment first.
                replace_json(state_path, {**state, 'enrolled': previous.get('enrolled') is True})
            self._clear_restored_protection(workspace, path, marker, retention_locked=retention_locked)
        if retiring:
            # A returned completion can still be retried at the active identity.
            # Fence even an apparently empty directory before giving it up.
            with self._retention_guard(retention_locked):
                core.sync_directory(self.root / 'protected')
        replace_json(state_path, state)
        if meta.get('backend') == 'native-image':
            core.sync_directory(state_path.parent)
        return state

    def _restore_evidence(self, workspace, path, meta):
        """Validate the record against its sole workspace location under the workspace lock."""
        protection = self.root / 'protected' / f'{workspace}.json'
        pending = protection.with_suffix('.restored')
        retry = entry_exists(pending)
        if meta.get('backend') == 'native-image':
            if retry:
                raise core.StallionError(f'Unexpected restored protection for native workspace: {pending}')
            return None  # Native movement has its own protection schema.
        present = entry_exists(protection)
        if not (retry or present):
            return None
        if retry and present:
            raise core.StallionError(f'Conflicting trash protection records for {workspace}')
        marker = pending if retry else protection
        retired = core.read_json(marker)
        other = 'trash' if path.parent == self.root / 'workspaces' else 'workspaces'
        if (retired.keys() - {'format', 'id', 'object', 'generation', 'retired_at'} or
                retired.get('id') != workspace or retired.get('object') != identity(path) or
                any(type(n) is not int for n in retired['object']) or
                not isinstance(retired.get('generation'), str) or
                not core.re.fullmatch('[0-9a-f]{32}', retired['generation']) or
                ('retired_at' in retired and not finite_time(retired['retired_at'])) or
                entry_exists(self.root / other / workspace)):
            raise core.StallionError(f'Trash protection identity is uncertain: {marker}')
        return marker

    def _clear_restored_protection(self, workspace, path, marker, *, retention_locked=False):
        pending = marker.with_suffix('.restored')
        try:
            core.sync_directory(path.parent)
            core.sync_directory(self.root / 'trash')
            core.sync_directory(self._state(workspace).parent)
            with self._retention_guard(retention_locked):
                if marker != pending:
                    marker.rename(pending)
                # Persist the retry name before unlink. While the workspace stays
                # active a returning name is recoverable. Retirement, deletion
                # and retention-slot reuse fence the unlink before proceeding.
                core.sync_directory(pending.parent)
                pending.unlink()
        except OSError as error:
            raise core.StallionError(
                f'Workspace is active at {path}. Could not finish updating trash protection ({error}). '
                'Reopen the workspace after resolving the storage error.') from error

    def _no_mounts(self, path):
        from ._scan import mounts
        root = path.resolve()
        if any(Path(row['path']).is_relative_to(root) for row in mounts()):
            raise core.StallionError(f'Workspace contains a mounted volume: {path}')

    def _standalone_git(self, repo, *, runtime=None):
        from ._native_create_git import inspect_standalone
        gitdir = repo / '.git'
        if (not gitdir.is_dir() or gitdir.is_symlink() or
                any(os.path.lexists(gitdir / name) for name in
                    ('commondir', 'objects/info/alternates', 'objects/info/http-alternates', 'worktrees', 'modules')) or
                any(gitdir.rglob('*.lock'))):
            raise core.StallionError('Workspace requires standalone Git storage without active Git locks')
        core.validate_tree(gitdir)
        inspect_standalone(repo, branch=True, structure_required=False, runtime=runtime)

    def _closed_payload(self, path, meta, *, quiescent):
        if meta.get('backend') == 'native-image':
            raise core.StallionError('Native image registration does not authorize closure, cleanup or deletion')
        payload = self._payload(path, meta)
        if meta.get('backend') == 'image':
            from . import images
            attached = images.mounted(payload)
            if attached is not None and attached['mountpoint'] != str(path / 'volume'):
                raise core.StallionError('Image is not mounted at its managed mountpoint; unmount it before capture')
            repo = Path(self._mount(path, meta)['path']) if attached is None else path / 'volume' / 'repo'
            validated = False
            try:
                self._standalone_git(repo)
                validated = True
            finally:
                if validated or attached is None:
                    images.detach(payload, path / 'volume')
            images.flush(payload)
            self._no_mounts(path)
            return payload, attached is not None
        if not quiescent:
            raise core.StallionError('Folder capture requires --quiescent after stopping all external writers')
        self._no_mounts(path)
        core.validate_tree(payload)
        self._standalone_git(payload)
        return payload, False

    def _clone_payload(self, source, target, meta):
        if meta.get('backend') == 'image':
            from . import images
            images.clone(source, target)
        else:
            core.clone_tree(source, target)

    def _retention_guard(self, already_locked=False):
        if already_locked:
            return contextlib.nullcontext()
        return core.lock(self.root / 'locks' / 'retention', blocking=False)

    @contextlib.contextmanager
    def _retention(self):
        with self._retention_guard():
            import itertools
            # A restored workspace may have released a slot since the last sync.
            core.sync_directory(self.root / 'protected')
            entries = [p for kind in ('snapshots', 'recovery', 'protected')
                       for p in itertools.islice((self.root / kind).iterdir(), RETENTION_COUNT + 1)]
            if len(entries) >= RETENTION_COUNT:
                raise core.StallionError('Recovery retention limit reached; explicitly purge unneeded retained data')
            yield

    def snapshot(self, workspace, *, quiescent=False, name='', continue_operation=None):
        native_result = [None]
        with self._workspace_lock(workspace, reconcile=continue_operation is None, native_result=native_result):
            path, meta = self.object('workspaces', workspace)
            self._continuation_target(meta, quiescent, continue_operation)
            if meta.get('backend') == 'native-image':
                if meta.get('ownership') == 'store-created':
                    from ._native_recovery import catalog_locked, compound_locked
                    if continue_operation is not None and not name:
                        raise core.StallionError('Continuation requires the original snapshot name')
                    name = self._native_name('snapshot-' + uuid.uuid4().hex if name == '' else name)
                    native_result[0] = (compound_locked(self, path, meta, 'snapshot', name,
                        operation_id=continue_operation) if quiescent else catalog_locked(self, path, meta, 'snapshot', name))
                    return native_result[0]
                name = self._native_name('snapshot-' + uuid.uuid4().hex if name == '' else name)
                response = {'id': name, 'name': name, 'workspace': workspace, 'backend': 'native-image',
                            'native_image_result': None}
                result = core.native_operation(core.native_target(meta), 'snapshot', name)
                native_result[0] = result
                response['native_image_result'] = result
                return response
            if not isinstance(name, str) or len(name) > 128:
                raise core.StallionError('Snapshot name must be at most 128 characters')
            self._open(workspace, path, meta)
            payload, remount = self._closed_payload(path, meta, quiescent=quiescent)
            value = uuid.uuid4().hex
            with self._retention(), self.staging() as stage:
                self._clone_payload(payload, stage / payload.name, meta)
                record = {'id': value, 'workspace': workspace, 'name': name, 'created': time.time(),
                          'backend': meta.get('backend', 'folder'), 'payload': identity(stage / payload.name)}
                core.write_json(stage / 'meta.json', record)
                stage.rename(self.root / 'snapshots' / value)
            if remount:
                self._mount(path, meta)
            return record

    @staticmethod
    def _continuation_target(meta, quiescent, operation_id):
        if operation_id is not None and (not quiescent or meta.get('backend') != 'native-image'
                                        or meta.get('ownership') != 'store-created'):
            raise core.StallionError('Continuation requires an owned native workspace and --quiescent')

    def continue_unmount(self, workspace, operation_id):
        from ._native_recovery import _load_compound, compound_locked
        with self._workspace_lock(workspace, reconcile=False):
            path, meta = self.object('workspaces', workspace)
            self._continuation_target(meta, True, operation_id)
            record, pending = _load_compound(self, path, operation_id)
            if not pending:
                raise core.StallionError('Operation is already complete; withdrawal was not started')
            action = 'snapshot' if record['operation'] == 'native-mounted-snapshot' else 'restore'
            return compound_locked(self, path, meta, action, record['name'], operation_id=operation_id, withdrawal=True)

    def snapshots(self, workspace, *, operation_id=None):
        if operation_id is not None:
            from ._native_recovery import compound_status
            core.identifier(workspace, 32)
            path = self.root / 'workspaces' / workspace
            core.private_directory(path)
            meta = core.read_json(path / 'meta.json')
            if meta.get('id') != workspace:
                raise core.StallionError('Workspace metadata identity changed')
            self._continuation_target(meta, True, operation_id)
            return compound_status(self, path, meta, operation_id, unlocked_status=True)
        _, meta = self.object('workspaces', workspace)
        if meta.get('backend') == 'native-image':
            with self._workspace_lock(workspace):
                path, meta = self.object('workspaces', workspace)
                if meta.get('ownership') == 'store-created':
                    from ._native_recovery import catalog_locked
                    return catalog_locked(self, path, meta, 'snapshots')
                return core.native_operation(core.native_target(meta), 'snapshots')['snapshots']
        core.identifier(workspace, 32)
        result = []
        for path in sorted((self.root / 'snapshots').iterdir()):
            core.private_directory(path)
            record = core.read_json(path / 'meta.json')
            if record.get('workspace') == workspace:
                self._snapshot(record['id'], workspace)
                result.append(record)
        return result

    def _snapshot(self, value, workspace):
        core.identifier(value, 32)
        path = self.root / 'snapshots' / value
        core.private_directory(path)
        record = core.read_json(path / 'meta.json')
        if (record.get('id') != value or record.get('workspace') != workspace or
                record.get('backend') not in ('folder', 'image') or
                identity(self._payload(path, record)) != record.get('payload')):
            raise core.StallionError('Snapshot identity does not match its record')
        return path, record

    def _finish_image_journal(self, journal, completion, *, retention_locked, slot=None):
        # Purge enumerates journals under the retention lock. Serialize the
        # directory entry replacement with that scan, including on restart.
        with self._retention_guard(retention_locked):
            if slot is not None:
                # A crash may strand the temporary file. Keep it with the
                # retained payload so journals contains only published records.
                replace_json(journal, completion, temporary_dir=slot)
            core.sync_directory(journal.parent)
            journal.unlink()

    def _reconcile(self, workspace, *, retention_locked=False):
        journal = self.root / 'journals' / f'{workspace}.json'
        try:
            published = journal.lstat()
        except FileNotFoundError:
            published = None
        record = core.read_json(journal) if published is not None else None
        completed = {'format': 1, 'operation': 'rollback-finalized', 'workspace': workspace}
        registration = self.root / 'workspaces' / workspace / 'meta.json'
        protection = self.root / 'protected' / f'{workspace}.json'
        if entry_exists(protection.with_suffix('.restored')) or (record == completed and entry_exists(protection)):
            kind = 'workspaces' if entry_exists(registration.parent) else 'trash'
            path, meta = self.object(kind, workspace)
            self._restore_evidence(workspace, path, meta)
        if record is None:
            return
        if record == completed:
            # A persisted completion can outlive a deliberate purge of recovery.
            self._finish_image_journal(journal, completed, retention_locked=retention_locked)
            return
        from ._native_recovery import ACTIONS, COMPOUND, validate_intent, pending_message
        if record.get('operation') in COMPOUND:
            raise core.StallionError(pending_message(record))
        if record.get('operation') in ACTIONS:
            validate_intent(workspace, record)
            return  # Explicit current admission; never replay catalog or move mutations.
        if record.get('operation') in ('native-create', 'native-mount', 'native-unmount'):
            if entry_exists(registration):
                metadata = core.read_json(registration)
                if metadata.get('backend') == 'native-image' and metadata.get('ownership') == 'store-created':
                    from ._native import check_pending
                    check_pending(workspace, record)
                    return  # Explicit mount/unmount observes recovery; never replay here.
            if record.get('operation') == 'native-create':
                raise core.StallionError(f'Native candidate intent retained without reconciliation: {journal}')
            raise core.StallionError('Native operation intent has no installed owned workspace')
        if entry_exists(registration) and core.read_json(registration).get('backend') == 'native-image':
            raise core.StallionError('Unexpected exchange journal for a native image registration; retained unchanged')
        with self._retention_guard(retention_locked):
            self._reconcile_rollback(workspace, journal, published, record, completed)

    def _reconcile_rollback(self, workspace, journal, published, record, completed):
        _validate_rollback_record(record, workspace)
        path, meta = self.object('workspaces', workspace)
        self._restore_evidence(workspace, path, meta)
        if record['outcome'] != 'intent' or record['backend'] != meta.get('backend', 'folder'):
            raise core.StallionError('Uncertain rollback journal; retained without changes')
        slot = self.root / 'recovery' / record['recovery']
        core.private_directory(slot)
        saved = core.read_json(slot / 'meta.json')
        _validate_rollback_record(saved, workspace)
        current = self._payload(path, meta)
        recovery = self._payload(slot, record)
        image = record['backend'] == 'image'
        info = recovery.lstat()
        expected_type = stat.S_ISREG if image else stat.S_ISDIR
        if not expected_type(info.st_mode):
            raise core.StallionError('Uncertain rollback payload type; retained without changes')
        if image and (info.st_uid != os.getuid() or info.st_nlink != 1):
            raise core.StallionError('Expected an owned recovery image without hard links')
        pair = [identity(current), [info.st_dev, info.st_ino]]
        if pair == [record['old'], record['candidate']]:
            outcome = 'not-exchanged'
        elif pair == [record['candidate'], record['old']]:
            outcome = 'exchanged'
        else:
            raise core.StallionError('Uncertain rollback identities; current and recovery retained without changes')
        finalized = {**record, 'outcome': outcome}
        if saved != record and saved != finalized:
            raise core.StallionError(f'Conflicting rollback evidence at {slot}; retained without changes')
        _prepare_rollback_journal(journal, published, slot, pre_exchange=outcome == 'not-exchanged')
        if image and outcome == 'exchanged':
            core.sync_directory(current.parent)
            core.sync_directory(slot)
        replace_json(slot / 'meta.json', finalized)
        self._open(workspace, path, meta, retention_locked=True)
        if image:
            # Keep the intent until both recovery and lifecycle records are durable.
            core.sync_directory(slot)
            core.sync_directory(slot.parent)
            core.sync_directory(self._state(workspace).parent)
            # Keep the same name visible to purge and cleanup until the original
            # intent can no longer reappear. Only the inert completion may return.
            self._finish_image_journal(journal, completed, retention_locked=True, slot=slot)
        else:
            journal.unlink()

    def rollback(self, workspace, snapshot, *, quiescent=False, continue_operation=None):
        native_result = [None]
        with self._workspace_lock(workspace, reconcile=continue_operation is None, native_result=native_result):
            path, meta = self.object('workspaces', workspace)
            self._continuation_target(meta, quiescent, continue_operation)
            if meta.get('backend') == 'native-image':
                if meta.get('ownership') == 'store-created':
                    from ._native_recovery import catalog_locked, compound_locked
                    snapshot = self._native_name(snapshot)
                    native_result[0] = (compound_locked(self, path, meta, 'restore', snapshot,
                        operation_id=continue_operation) if quiescent else catalog_locked(self, path, meta, 'restore', snapshot))
                    return native_result[0]
                snapshot = self._native_name(snapshot)
                recovery = 'recovery-' + uuid.uuid4().hex
                response = {'workspace': workspace, 'snapshot': snapshot, 'recovery': recovery,
                            'backend': 'native-image', 'native_image_result': None}
                result = core.native_operation(core.native_target(meta), 'restore', snapshot, recovery)
                native_result[0] = result
                response['native_image_result'] = result
                return response
            source, saved = self._snapshot(snapshot, workspace)
            if saved['backend'] != meta.get('backend', 'folder'):
                raise core.StallionError('Snapshot backend does not match workspace')
            self._open(workspace, path, meta)
            payload, remount = self._closed_payload(path, meta, quiescent=quiescent)
            recovery = uuid.uuid4().hex
            slot = self.root / 'recovery' / recovery
            with self._retention():
                source, saved = self._snapshot(snapshot, workspace)
                slot.mkdir(mode=0o700)
                candidate = slot / payload.name
                # This permanent slot must never enter staging's automatic deleter.
                self._clone_payload(self._payload(source, saved), candidate, saved)
                record = {'id': recovery, 'workspace': workspace, 'recovery': recovery,
                          'snapshot': snapshot, 'backend': saved['backend'], 'created': time.time(),
                          'old': identity(payload), 'candidate': identity(candidate), 'outcome': 'intent'}
                journal = self.root / 'journals' / f'{workspace}.json'
                try:
                    image = saved['backend'] == 'image'
                    if image:
                        from . import images
                        images.flush(candidate)
                    core.write_json(slot / 'meta.json', record)
                    if image:
                        core.sync_directory(slot)
                        core.sync_directory(slot.parent)
                    core.write_json(journal, record, temporary_dir=slot)
                    if image:
                        core.sync_directory(journal.parent)
                    from ._scan import move
                    move(payload, candidate, exchange=True)
                    self._reconcile(workspace, retention_locked=True)
                except BaseException as original:
                    try:
                        self._reconcile(workspace, retention_locked=True)
                    except BaseException as recovery_error:
                        original.add_note(f'Rollback reconciliation failed; retain {slot}: {recovery_error}')
                    raise
            if remount:
                self._mount(path, meta)
            return {'workspace': workspace, 'snapshot': snapshot, 'recovery': recovery}

    def enroll(self, workspace, *, enabled=True):
        with self._workspace_lock(workspace):
            path, meta = self.object('workspaces', workspace)
            if meta.get('backend') == 'native-image':
                if meta.get('ownership') != 'store-created':
                    raise core.StallionError('External native images cannot be enrolled for cleanup')
                from ._native_recovery import ready
                ready(self, path, meta)
            return self._open(workspace, path, meta, enrolled=enabled)

    @staticmethod
    def _native_name(name):
        if not isinstance(name, str):
            raise core.StallionError('Snapshot name must be text')
        try:
            raw = os.fsencode(name)
        except UnicodeError as error:
            raise core.StallionError('Snapshot name cannot be represented as filesystem bytes') from error
        if not raw or len(raw) > 255 or raw in (b'.', b'..') or b'/' in raw or b'\0' in raw:
            raise core.StallionError('Snapshot name must be one component of 1–255 bytes')
        return name

    def close(self, workspace, *, quiescent=False):
        if not quiescent:
            raise core.StallionError('Close requires --quiescent after stopping all writers')
        with self._workspace_lock(workspace):
            path, meta = self.object('workspaces', workspace)
            if meta.get('backend') == 'native-image' and meta.get('ownership') == 'store-created':
                from ._native_recovery import closed_baseline
                return closed_baseline(self, path, meta)
            state = self._open(workspace, path, meta)
            self._closed_payload(path, meta, quiescent=True)
            state.update(status='closed', closed_at=time.time(), payload=identity(self._payload(path, meta)))
            replace_json(self._state(workspace), state)
            return state

    def run(self, workspace, command, *, auto_retire=False, stdout=None):
        if not command:
            raise core.StallionError('Supply a command after --')
        if auto_retire and not self.cleanup_config()['enabled']:
            raise core.StallionError('Enable cleanup before using --auto-retire')
        generation = None
        native_access = None
        try:
            with self._lease(workspace) as lease_fd:
                with core.lock(self.root / 'locks' / f'workspace-{workspace}', blocking=False):
                    if auto_retire:
                        self._no_pending_recovery(workspace)
                    else:
                        self._reconcile(workspace)
                    path, meta = self.object('workspaces', workspace)
                    if auto_retire:
                        if meta.get('backend', 'folder') != 'folder':
                            raise core.StallionError('--auto-retire supports folder workspaces only')
                        previous = core.read_json(self._state(workspace))
                        if not self._valid_state(workspace, path, meta, previous, time.time()):
                            raise core.StallionError('--auto-retire requires valid cleanup enrollment')
                    if meta.get('backend') == 'native-image' and meta.get('ownership') == 'store-created':
                        # Finish the producer's installation before publishing a new use generation.
                        from ._native import recover_install
                        recover_install(self, path, meta)
                        meta = core.read_json(path / 'meta.json')
                    state = self._open(workspace, path, meta)
                    if auto_retire:
                        state['auto_retire'] = {'generation': state['generation']}
                        replace_json(self._state(workspace), state)
                        generation = state['generation']
                    access = self._mount(path, meta)
                    if meta.get('backend') == 'native-image':
                        native_access = access
                    repo = access['path']
                options = {'pass_fds': (lease_fd,)}
                if auto_retire:
                    options['env'] = {
                        **os.environ, 'STALLIONFS_LEASE_FD': str(lease_fd),
                        'STALLIONFS_LEASE_GENERATION': generation}
                result = subprocess.run(command, cwd=repo, stdout=stdout, **options)
        except BaseException as error:
            if native_access is not None:
                try:
                    error.native_image_result = native_access
                except (AttributeError, MemoryError):
                    pass
            raise
        finally:
            # Closing our descriptor must not unlock the shared lease held by descendants.
            if generation is not None:
                self._observe_idle(workspace, generation)
        return {'workspace': workspace, 'returncode': result.returncode}

    def _policy(self):
        path = self.root / 'cleanup.json'
        value = core.read_json(path) if path.exists() else {'enabled': False}
        cursor = value.get('cursor')
        if (type(value.get('enabled')) is not bool or
                (cursor is not None and (not isinstance(cursor, str) or not core.re.fullmatch('[0-9a-f]{32}', cursor)))):
            raise core.StallionError('Invalid cleanup setting')
        return value

    def cleanup_config(self, *, enabled=None):
        with core.lock(self.root / '.lock', blocking=enabled is not None):
            value = self._policy()
            if enabled is not None:
                value = {**value, 'enabled': bool(enabled)}
                replace_json(self.root / 'cleanup.json', value)
            return value

    def _no_pending_recovery(self, workspace):
        if entry_exists(self.root / 'journals' / f'{workspace}.json'):
            raise core.StallionError('Pending rollback requires an explicit workspace operation')
        self._no_pending_restore(workspace)
        if entry_exists(self.root / 'protected' / f'{workspace}.json'):
            raise core.StallionError('Existing protection requires explicit restore or purge')

    def _no_pending_restore(self, workspace):
        if entry_exists(self.root / 'protected' / f'{workspace}.restored'):
            raise core.StallionError('Pending restore requires an explicit workspace operation')

    def _valid_state(self, workspace, path, meta, state, now):
        if (not finite_time(now) or state.get('id') != workspace or state.get('enrolled') is not True or
                state.get('status') not in ('open', 'closed') or
                not isinstance(state.get('generation'), str) or
                not core.re.fullmatch('[0-9a-f]{32}', state['generation']) or
                state.get('object') != identity(path) or state.get('payload') != identity(self._payload(path, meta))):
            return False
        if state['status'] == 'closed':
            closed = state.get('closed_at')
            return ('auto_retire' not in state and finite_time(closed) and closed <= now)
        if 'closed_at' in state:
            return False
        if 'auto_retire' in state:
            session = state['auto_retire']
            if (meta.get('backend', 'folder') != 'folder' or not isinstance(session, dict) or
                    session.get('generation') != state['generation']):
                return False
            if 'idle_since' in session and (not finite_time(session['idle_since']) or session['idle_since'] > now):
                return False
        return True

    def _eligible(self, workspace, now, *, observe=False, generation=None):
        path, meta = self.object('workspaces', workspace)
        if meta.get('backend') == 'native-image':
            if meta.get('ownership') != 'store-created':
                return None  # Registration never authorizes retirement of external data.
            from ._native_recovery import eligible
            state = core.read_json(self._state(workspace))
            if generation is not None and state.get('generation') != generation:
                return None
            return eligible(self, path, meta, state, now, observe=observe)
        self._guard_workspace_transition(path, meta)
        state = core.read_json(self._state(workspace))
        if not self._valid_state(workspace, path, meta, state, now):
            return None
        if generation is not None and state['generation'] != generation:
            return None
        if state['status'] == 'closed':
            since = state['closed_at']
        else:
            session = state.get('auto_retire')
            if session is None:
                return None
            since = session.get('idle_since')
            if since is None:
                if not observe:
                    return None
                self._no_mounts(path)
                state['auto_retire'] = {**session, 'idle_since': now}
                replace_json(self._state(workspace), state)
                since = now
        if now - since < STALE_SECONDS:
            return None
        self._no_mounts(path)
        if meta.get('backend') == 'image':
            from . import images
            if images.mounted(self._payload(path, meta)) is not None:
                return None
        return path, meta, state

    def _observe_idle(self, workspace, generation):
        try:
            with core.lock(self.root / '.lock', shared=True, blocking=False):
                if not self._policy()['enabled']:
                    return
                with self._workspace_lock(workspace, reconcile=False):
                    self._no_pending_recovery(workspace)
                    self._eligible(workspace, time.time(), observe=True, generation=generation)
        except (core.StallionError, OSError, ValueError, TypeError):
            pass  # A later apply can observe the exact still-enrolled session.

    def _advance_cursor(self, observed, last):
        with core.lock(self.root / '.lock', blocking=False):
            current = self._policy()
            if current['enabled'] and current.get('cursor') == observed:
                replace_json(self.root / 'cleanup.json', {**current, 'cursor': last})

    def cleanup(self, *, apply=False, limit=None):
        result = {'retired' if apply else 'would_retire': [], 'skipped': []}
        policy = self.cleanup_config()
        if not policy['enabled']:
            result['enabled'] = False
            return result
        names = sorted(p.name for p in (self.root / 'workspaces').iterdir()
                       if core.re.fullmatch('[0-9a-f]{32}', p.name))
        cursor = policy.get('cursor')
        if limit is not None:
            if cursor is not None:
                names = [name for name in names if name > cursor] + [name for name in names if name <= cursor]
            names = names[:limit]
        for workspace in names:
            try:
                with core.lock(self.root / '.lock', shared=True, blocking=False):
                    if not self._policy()['enabled']:
                        result['enabled'] = False
                        return result
                    with self._workspace_lock(workspace, reconcile=False):
                        self._no_pending_recovery(workspace)
                        now = time.time()
                        eligible = self._eligible(workspace, now, observe=apply)
                        if eligible is None:
                            continue
                        path, meta, state = eligible
                        if apply and meta.get('backend') == 'native-image':
                            from ._native_recovery import move_locked
                            moved = move_locked(self, workspace, selected=eligible)
                            if moved is None:
                                continue
                        elif apply:
                            with self._retention():
                                protection = self.root / 'protected' / f'{workspace}.json'
                                core.write_json(protection, {'id': workspace, 'object': identity(path),
                                                            'generation': state['generation'], 'retired_at': now})
                                # Persist protection before a rename can expose the object to GC.
                                core.sync_directory(protection.parent)
                                from ._scan import move
                                move(path, self.root / 'trash' / workspace)
                                core.sync_directory(path.parent)
                                core.sync_directory(self.root / 'trash')
                        result['retired' if apply else 'would_retire'].append(workspace)
            except (core.StallionError, OSError, ValueError, TypeError) as error:
                result['skipped'].append({'id': workspace, 'reason': str(error)})
        if apply and limit is not None and names:
            self._advance_cursor(cursor, names[-1])
        return result

    def opportunistic_cleanup(self):
        try:
            return self.cleanup(apply=True, limit=8)
        except (core.StallionError, OSError, ValueError, TypeError):
            return None  # A successful requested operation stays successful if maintenance cannot run.

    def retained(self):
        with core.lock(self.root / 'locks' / 'retention', shared=True):
            return {kind: [p.name for p in (self.root / kind).iterdir()]
                    for kind in ('snapshots', 'recovery', 'protected')}

    def _check_purge_journals(self):
        from ._native import check_pending
        for journal in (self.root / 'journals').iterdir():
            try:
                record = core.read_json(journal)
                if record.get('operation') != 'native-create':
                    raise core.StallionError('Journal may protect retained data')
                check_pending(journal.stem, record)
                stage = Path(record['stage'])
                candidate = stage / 'owned'
                final = self.root / 'workspaces' / journal.stem
                if (str(stage) != record['stage'] or '..' in stage.parts
                        or stage.parent != self.root / 'staging'
                        or record['candidate'] != str(candidate)
                        or record['final'] != str(final) or entry_exists(final)):
                    raise core.StallionError('Native creation locations are uncertain')
                core.private_directory(stage)
                core.private_directory(candidate)
                if identity(stage) != record['stage_identity'] or identity(candidate) != record['object']:
                    raise core.StallionError('Native creation identities changed')
                # This unpublished candidate is confined to staging. Keep its
                # intent and data while allowing unrelated retained data to be purged.
            except (core.StallionError, OSError, ValueError, KeyError, TypeError) as error:
                raise core.StallionError('Resolve pending rollback or uncertain native creation before purging retained data') from error

    def purge(self, kind, value, *, yes=False):
        if kind not in ('snapshots', 'recovery', 'trash'):
            raise core.StallionError('Purge accepts snapshots, recovery, or trash')
        core.identifier(value, 32)
        path = self.root / kind / value
        # Purge is explicit permanent deletion, never called by automatic maintenance.
        native_result = [None]
        workspace_lock = self._workspace_lock(value, reconcile=False, native_result=native_result) if kind == 'trash' else contextlib.nullcontext()
        from ._native_purge import MAX_INTENT_BYTES
        bounded = core.json_read_limit(MAX_INTENT_BYTES) if kind == 'trash' else contextlib.nullcontext()
        try:
            with bounded, core.lock(self.root / '.lock'), workspace_lock, core.lock(self.root / 'locks' / 'retention'):
                if kind == 'trash':
                    self._no_pending_restore(value)
                    journal = self.root / 'journals' / (value + '.json')
                    pending = core.read_json(journal) if entry_exists(journal) else {}
                    state_path = self._state(value)
                    state = core.read_json(state_path) if entry_exists(state_path) else {}
                    metadata = core.read_json(path / 'meta.json') if entry_exists(path) else {}
                    if (metadata.get('backend') == 'native-image'
                            or pending.get('operation') in ('native-purge', 'native-retire', 'native-return')
                            or state.get('operation') == 'native-purge-complete'):
                        from ._native_purge import purge_locked
                        native_result[0] = purge_locked(self, value, yes=yes)
                        return native_result[0]
                    if entry_exists(path):
                        if metadata.get('id') != value:
                            raise core.StallionError(f'Metadata ID mismatch: {path}')
                        self._restore_evidence(value, path, metadata)
                    self._reconcile(value, retention_locked=True)
                if not entry_exists(path):
                    raise core.StallionError('Retained object not found: ' + value)
                core.private_directory(path)
                self._guard_native_tree(path)
                self._check_purge_journals()
                self._no_mounts(path)
                image = path / 'workspace.sparseimage'
                if entry_exists(image):
                    from . import images
                    if images.mounted(image) is not None:
                        raise core.StallionError('Retained image is still attached')
                if yes:
                    if kind == 'trash':
                        # Even an absent completion may have an outstanding unlink.
                        core.sync_directory(self.root / 'protected')
                    with self.staging() as stage:
                        expired = stage / 'expired'
                        path.rename(expired)
                        if kind == 'trash':
                            protection = self.root / 'protected' / f'{value}.json'
                            if entry_exists(protection):
                                # Keep GC protection until the relocation can survive restart.
                                core.sync_directory(stage)
                                core.sync_directory(stage.parent)
                                core.sync_directory(path.parent)
                                protection.unlink()
                                core.sync_directory(protection.parent)
                        core.remove_tree(expired)
                        stage.rmdir()
                return {'deleted' if yes else 'would_delete': str(path)}
        except BaseException as error:
            if native_result[0] is not None:
                try: error.native_image_result = native_result[0]
                except BaseException: pass
            raise



# Store imports this class; defer the helper module until the class is defined.
from . import core
