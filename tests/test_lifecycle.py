"""Small owned-folder tests for managed recovery and cooperative retirement."""
import contextlib
import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from stallionfs import core, lifecycle, _scan
from stallionfs.core import Store, StallionError, git, read_json, write_json


class RollbackEvidenceTests(unittest.TestCase):
    def workspace_fixture(self, backend):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        store = Store(base / 'store')
        workspace = 'a' * 32
        path = store.root / 'workspaces' / workspace
        path.mkdir(mode=0o700)
        if backend == 'image':
            (path / 'volume').mkdir(mode=0o700)
            current = path / 'workspace.sparseimage'
            before = current
        else:
            current = path / 'repo'
            current.mkdir()
            before = current / 'file'
        before.write_bytes(b'old workspace')
        meta = {'id': workspace, 'commit': 'c' * 40, 'backend': backend}
        write_json(path / 'meta.json', meta)
        store._open(workspace, path, meta)
        return store, workspace, current

    def pending_exchange(self, backend, *, exchanged=True):
        store, workspace, current = self.workspace_fixture(backend)
        recovery = 'b' * 32
        slot = store.root / 'recovery' / recovery
        slot.mkdir(mode=0o700)
        candidate = slot / current.name
        if backend == 'image':
            after = candidate
        else:
            candidate.mkdir()
            after = candidate / 'file'
        after.write_bytes(b'snapshot clone')
        record = dict(format=1, id=recovery, workspace=workspace, recovery=recovery,
                      snapshot='d' * 32, backend=backend, created=1,
                      old=lifecycle.identity(current), candidate=lifecycle.identity(candidate), outcome='intent')
        journal = store.root / 'journals' / f'{workspace}.json'
        retained = slot / 'meta.json'
        write_json(journal, record)
        write_json(retained, record)
        if exchanged:
            temporary = slot / 'exchange-temp'
            current.rename(temporary)
            candidate.rename(current)
            temporary.rename(candidate)
        return store, journal, retained, current, candidate, record

    def assert_exchanged_payloads(self, current, candidate, record):
        for path, key, content in ((current, 'candidate', b'snapshot clone'),
                                   (candidate, 'old', b'old workspace')):
            self.assertEqual(lifecycle.identity(path), record[key])
            payload = path / 'file' if record['backend'] == 'folder' else path
            self.assertEqual(payload.read_bytes(), content)

    def test_legacy_rollback_link_is_fenced_before_releasing_intent(self):
        for backend in ('folder', 'image'):
            with self.subTest(backend=backend):
                store, journal, retained, current, candidate, record = self.pending_exchange(backend, exchanged=False)
                hidden = journal.with_name(f'.{journal.name}.a9_012bc')
                journal.rename(hidden)
                os.link(hidden, journal, follow_symlinks=False)
                self.assertEqual(hidden.lstat().st_nlink, 2)
                workspace = record['workspace']
                state = store._state(workspace)
                evidence = {p: (p.read_bytes(), lifecycle.identity(p)) for p in (journal, retained, state)}
                other = store.root / 'snapshots' / ('e' * 32)
                other.mkdir(mode=0o700)
                repo = other / 'repo'
                repo.mkdir()
                write_json(other / 'meta.json', {'workspace': 'f' * 32, 'id': other.name, 'backend': 'folder',
                                                 'payload': lifecycle.identity(repo)})
                sync = core.sync_directory

                def fail_fence(directory):
                    if directory == journal.parent:
                        self.assertFalse(os.path.lexists(hidden))
                        self.assertEqual(journal.lstat().st_nlink, 1)
                        with self.assertRaises(BlockingIOError):
                            with core.lock(store.root / 'locks' / 'retention', blocking=False):
                                self.fail('Legacy journal unlink raced purge')
                        raise OSError(errno.EIO, 'legacy journal sync failed')
                    sync(directory)

                with (patch.object(_scan, 'move', side_effect=AssertionError('unexpected exchange')),
                      patch.object(_scan, 'mounts', return_value=[])):
                    with patch.object(core, 'sync_directory', side_effect=fail_fence):
                        for _ in range(2):
                            with self.assertRaisesRegex(OSError, 'legacy journal sync failed'):
                                Store(store.root).enroll(workspace)
                            self.assertEqual({p: (p.read_bytes(), lifecycle.identity(p)) for p in evidence}, evidence)
                            with self.assertRaisesRegex(StallionError, 'pending rollback'):
                                Store(store.root).purge('snapshots', other.name, yes=True)
                    if backend == 'image':
                        os.link(journal, hidden)  # The undurable unlink may roll back.
                    Store(store.root).enroll(workspace)
                    self.assertEqual(list(journal.parent.iterdir()), [])
                    self.assertEqual(read_json(retained), {**record, 'outcome': 'not-exchanged'})
                    self.assertEqual(Store(store.root).purge('snapshots', other.name, yes=True),
                                     {'deleted': str(other)})
                    self.assertFalse(other.exists())
                    for path, key, content in ((current, 'old', b'old workspace'),
                                               (candidate, 'candidate', b'snapshot clone')):
                        self.assertEqual(lifecycle.identity(path), record[key])
                        self.assertEqual((path / 'file' if backend == 'folder' else path).read_bytes(), content)

    def test_current_rollback_link_in_recovery_slot_is_preserved(self):
        for backend in ('folder', 'image'):
            with self.subTest(backend=backend):
                store, journal, retained, current, candidate, record = self.pending_exchange(backend, exchanged=False)
                hidden = retained.parent / f'.{journal.name}.a9_012bc'
                os.link(journal, hidden)
                original = lifecycle.identity(journal)
                with patch.object(_scan, 'move', side_effect=AssertionError('unexpected exchange')):
                    Store(store.root).enroll(record['workspace'])
                    finalized = retained.read_bytes(), lifecycle.identity(retained)
                    with patch.object(core, 'sync_directory', wraps=core.sync_directory) as sync:
                        Store(store.root).enroll(record['workspace'])
                        sync.assert_not_called()
                self.assertEqual((retained.read_bytes(), lifecycle.identity(retained)), finalized)
                self.assertEqual(list(journal.parent.iterdir()), [])
                self.assertEqual(lifecycle.identity(hidden), original)
                self.assertEqual(read_json(hidden), record)
                self.assertEqual(read_json(retained), {**record, 'outcome': 'not-exchanged'})
                self.assertEqual([lifecycle.identity(current), lifecycle.identity(candidate)],
                                 [record['old'], record['candidate']])

    def test_legacy_rollback_link_requires_unambiguous_evidence(self):
        for case in ('copy', 'symlink', 'canonical-symlink', 'third-link', 'foreign-link', 'second-attempt',
                     'wrong-suffix', 'exchanged', 'slot-exchanged', 'linked-image',
                     'changed-payload', 'conflicting-slot', 'orphan'):
            with self.subTest(case=case):
                store, journal, retained, current, candidate, record = self.pending_exchange(
                    'image' if case == 'linked-image' else 'folder',
                    exchanged=case in ('exchanged', 'slot-exchanged'))
                hidden = journal.with_name(f'.{journal.name}.a9_012bc')
                if case == 'copy':
                    hidden.write_bytes(journal.read_bytes())
                elif case == 'symlink':
                    hidden.symlink_to(journal)
                elif case == 'canonical-symlink':
                    journal.rename(hidden)
                    journal.symlink_to(hidden)
                elif case == 'foreign-link':
                    os.link(journal, retained.parent / 'other')
                elif case == 'slot-exchanged':
                    os.link(journal, retained.parent / hidden.name)
                else:
                    os.link(journal, hidden)
                    if case == 'third-link':
                        os.link(hidden, retained.parent / 'third')
                    elif case == 'linked-image':
                        current.chmod(0o600)
                        candidate.chmod(0o600)
                        os.link(candidate, retained.parent / 'other-image')
                    elif case == 'second-attempt':
                        other = journal.with_name(f'.{journal.name}.new_try2')
                        write_json(other, {**record, 'recovery': 'e' * 32, 'id': 'e' * 32})
                    elif case == 'wrong-suffix':
                        hidden.rename(hidden.with_suffix('.extra'))
                    elif case == 'changed-payload':
                        candidate.rename(retained.parent / 'original')
                        candidate.mkdir()
                    elif case == 'conflicting-slot':
                        lifecycle.replace_json(retained, {**record, 'snapshot': 'e' * 32})
                    elif case == 'orphan':
                        journal.unlink()

                def evidence():
                    result = {}
                    for p in (*journal.parent.iterdir(), *retained.parent.iterdir(), current):
                        info = p.lstat()
                        contents = None
                        if p.is_symlink():
                            contents = os.readlink(p)
                        elif p.is_file():
                            contents = p.read_bytes()
                        result[p] = info.st_dev, info.st_ino, info.st_nlink, contents
                    return result

                before = evidence()
                with patch.object(_scan, 'move', side_effect=AssertionError('unexpected exchange')):
                    if case == 'orphan':
                        Store(store.root).enroll(record['workspace'])
                    elif case in ('slot-exchanged', 'linked-image'):
                        expected = 'journal links' if case == 'slot-exchanged' else 'recovery image without hard links'
                        state = store._state(record['workspace'])
                        original = state.read_bytes(), lifecycle.identity(state)
                        with self.assertRaisesRegex(StallionError, expected):
                            Store(store.root).enroll(record['workspace'])
                        self.assertEqual((state.read_bytes(), lifecycle.identity(state)), original)
                    else:
                        with self.assertRaises(StallionError):
                            Store(store.root).enroll(record['workspace'])
                    self.assertEqual(evidence(), before)
                    with self.assertRaisesRegex(StallionError, 'pending rollback'):
                        Store(store.root).purge('recovery', retained.parent.name, yes=True)
                    self.assertEqual(evidence(), before)

    def test_legacy_rollback_link_rechecks_published_identity(self):
        store, journal, retained, _, _, record = self.pending_exchange('folder', exchanged=False)
        hidden = journal.with_name(f'.{journal.name}.a9_012bc')
        os.link(journal, hidden)
        replacement = store.root.parent / 'replacement'
        replacement.write_bytes(journal.read_bytes())
        expected = lifecycle.identity(replacement)
        self.assertNotEqual(expected, lifecycle.identity(journal))

        lstat = Path.lstat
        observed = []

        def swap_after_lookup(path):
            info = lstat(path)
            if path == hidden and not observed:
                # The temporary name has already been sampled. Only a fresh
                # check of the canonical name can see the replacement now.
                observed.append(hidden)
                replacement.replace(journal)
                hidden.unlink()
                os.link(journal, hidden)
            elif path == journal and observed:
                observed.append(journal)
            return info

        with patch.object(Path, 'lstat', swap_after_lookup):
            with self.assertRaisesRegex(StallionError, 'Uncertain rollback journal links'):
                Store(store.root).enroll(record['workspace'])
        self.assertEqual(observed[:2], [hidden, journal])
        self.assertEqual(lifecycle.identity(journal), expected)
        self.assertEqual(lifecycle.identity(hidden), expected)
        self.assertEqual(hidden.lstat().st_nlink, 2)
        self.assertEqual(read_json(retained), record)

    def test_image_rollback_sync_failure_blocks_purge_across_restarts(self):
        from stallionfs import images
        store, journal, retained, current, old, record = self.pending_exchange('image')
        workspace = record['workspace']
        original = journal.read_bytes()
        store.cleanup_config(enabled=True)
        real_sync = core.sync_directory

        def fail_journals(directory):
            if directory == journal.parent:
                with self.assertRaises(BlockingIOError):
                    with core.lock(store.root / 'locks' / 'retention', blocking=False):
                        self.fail('Journal publication raced retained-data purge')
                raise OSError(errno.EIO, 'journal directory sync')
            real_sync(directory)

        with (patch.object(_scan, 'move', side_effect=AssertionError('unexpected exchange')),
              patch.object(images, 'mounted', return_value=None),
              patch.object(_scan, 'mounts', return_value=[])):
            with patch.object(core, 'sync_directory', side_effect=fail_journals):
                for _ in range(2):
                    with self.assertRaisesRegex(OSError, 'journal directory sync'):
                        Store(store.root).enroll(workspace)
                meta_bytes = retained.read_bytes()
                meta_identity = lifecycle.identity(retained)
                for yes in (False, True):
                    with self.assertRaisesRegex(StallionError, 'pending rollback'):
                        Store(store.root).purge('recovery', record['recovery'], yes=yes)
                    result = Store(store.root).cleanup(apply=yes)
                    self.assertEqual([item['id'] for item in result['skipped']], [workspace])
                    self.assertEqual(retained.read_bytes(), meta_bytes)
                    self.assertEqual(lifecycle.identity(retained), meta_identity)
                    self.assert_exchanged_payloads(current, old, record)
                self.assertEqual(read_json(retained), {**record, 'outcome': 'exchanged'})
                completion = journal.read_bytes()
                active = current.parent
                trash = store.root / 'trash' / workspace
                active.rename(trash)
                for yes in (False, True):
                    self.assertEqual(Store(store.root).gc(older_than=0, yes=yes), [])
                    self.assertEqual(journal.read_bytes(), completion)
                    self.assert_exchanged_payloads(trash / current.name, old, record)
                trash.rename(active)
                journal.write_bytes(original)  # Old name contents after an undurable replacement.
                with self.assertRaisesRegex(StallionError, 'pending rollback'):
                    Store(store.root).purge('recovery', record['recovery'], yes=True)
                with self.assertRaisesRegex(OSError, 'journal directory sync'):
                    Store(store.root).enroll(workspace)
                self.assert_exchanged_payloads(current, old, record)

            self.assertTrue(Store(store.root).enroll(workspace)['enrolled'])
            self.assertFalse(journal.exists())
            with patch.object(core, 'sync_directory') as sync:
                Store(store.root).enroll(workspace)
                sync.assert_not_called()
            self.assertEqual(Store(store.root).purge('recovery', record['recovery'], yes=True),
                             {'deleted': str(retained.parent)})
            self.assertFalse(retained.parent.exists())

            # A crash after marker unlink may return only this completion, even
            # after the operator has intentionally disposed of the recovery slot.
            journal.write_bytes(completion)
            self.assertTrue(Store(store.root).enroll(workspace)['enrolled'])
            self.assertFalse(journal.exists())
            self.assertFalse(retained.parent.exists())
            self.assertEqual((current.read_bytes(), lifecycle.identity(current)),
                             (b'snapshot clone', record['candidate']))

    def test_interrupted_image_completion_keeps_journals_purgeable_after_retry(self):
        from stallionfs import images
        # Exit inside the real writer so its finally block cannot remove the file.
        child = """import os, sys
from pathlib import Path
from unittest.mock import patch
from stallionfs import core, _scan

root, workspace, boundary = sys.argv[1:]
journal = Path(root) / 'journals' / f'{workspace}.json'
dump, replace = core.json.dump, os.replace

def interrupt_dump(record, stream, **kwargs):
    if boundary == 'partial' and record.get('operation') == 'rollback-finalized':
        stream.write('{')
        stream.flush()
        os._exit(71)
    return dump(record, stream, **kwargs)

def interrupt_replace(source, target):
    if boundary == 'before-replace' and target == journal:
        os._exit(72)
    return replace(source, target)

with (patch.object(core.json, 'dump', interrupt_dump),
      patch.object(os, 'replace', interrupt_replace),
      patch.object(_scan, 'move', side_effect=AssertionError('unexpected exchange'))):
    core.Store(root).enroll(workspace)
"""
        for boundary, exit_code in (('partial', 71), ('before-replace', 72)):
            with self.subTest(boundary=boundary):
                store, journal, retained, current, old, record = self.pending_exchange('image')
                slot = retained.parent
                workspace = record['workspace']
                other = store.root / 'snapshots' / ('e' * 32)
                other.mkdir(mode=0o700)
                (other / 'repo').mkdir()
                (other / 'repo/file').write_bytes(b'unrelated snapshot')
                write_json(other / 'meta.json', {
                    'id': other.name, 'workspace': 'f' * 32, 'backend': 'folder',
                    'payload': lifecycle.identity(other / 'repo')})

                result = subprocess.run([sys.executable, '-c', child, str(store.root), workspace, boundary],
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, exit_code, result.stderr)
                self.assertEqual(list(journal.parent.iterdir()), [journal])
                self.assertEqual(read_json(journal), record)
                self.assertEqual(read_json(retained), {**record, 'outcome': 'exchanged'})
                temporary, = set(slot.iterdir()) - {retained, old}
                if boundary == 'partial':
                    self.assertEqual(temporary.read_bytes(), b'{')
                else:
                    self.assertEqual(read_json(temporary), {'format': 1, 'operation': 'rollback-finalized',
                                                           'workspace': workspace})
                self.assert_exchanged_payloads(current, old, record)
                restarted = Store(store.root)
                with (patch.object(_scan, 'move', side_effect=AssertionError('unexpected exchange')),
                      patch.object(images, 'mounted', return_value=None),
                      patch.object(_scan, 'mounts', return_value=[])):
                    with self.assertRaisesRegex(StallionError, 'pending rollback'):
                        restarted.purge('snapshots', other.name, yes=True)
                    self.assertTrue(restarted.enroll(workspace)['enrolled'])
                    self.assertEqual(list(journal.parent.iterdir()), [])
                    self.assert_exchanged_payloads(current, old, record)
                    self.assertEqual(restarted.purge('recovery', slot.name, yes=True), {'deleted': str(slot)})
                    self.assertFalse(slot.exists())
                    self.assertEqual((other / 'repo/file').read_bytes(), b'unrelated snapshot')
                    self.assertEqual(restarted.purge('snapshots', other.name, yes=True), {'deleted': str(other)})
                    self.assertFalse(other.exists())
                    self.assertEqual((lifecycle.identity(current), current.read_bytes()),
                                     (record['candidate'], b'snapshot clone'))

    def test_purge_preserves_recovered_image_on_inconclusive_lookup(self):
        from stallionfs import images
        store, journal, retained, current, old, record = self.pending_exchange('image')
        Store(store.root).enroll(record['workspace'])
        self.assertFalse(journal.exists())
        finalized = retained.read_bytes(), lifecycle.identity(retained)
        self.assertEqual(read_json(retained), {**record, 'outcome': 'exchanged'})

        # Only the image lookup fails. The enclosing slot remains movable.
        probes = [(retained / old.name, errno.ENOTDIR)]
        if os.geteuid() != 0:
            denied = store.root.parent / 'denied-probe'
            denied.mkdir(mode=0o700)
            (denied / old.name).touch()
            self.addCleanup(denied.chmod, 0o700)
            denied.chmod(0)
            probes.append((denied / old.name, errno.EACCES))
        fspath = Path.__fspath__

        for probe, expected in probes:
            def lookup(path):
                return fspath(probe if path == old else path)

            with (self.subTest(error=expected), patch.object(Path, '__fspath__', lookup),
                  patch.object(_scan, 'mounts', return_value=[]),
                  patch.object(images, 'mounted') as mounted):
                for yes in (False, True):
                    with self.assertRaises(OSError) as refused:
                        Store(store.root).purge('recovery', record['recovery'], yes=yes)
                    self.assertEqual(refused.exception.errno, expected)
                mounted.assert_not_called()
            self.assertEqual((retained.read_bytes(), lifecycle.identity(retained)), finalized)
            self.assert_exchanged_payloads(current, old, record)
            self.assertEqual(list((store.root / 'staging').iterdir()), [])

    def test_folder_gc_refuses_reserved_image_at_trash_root(self):
        from stallionfs import images
        for kind in ('file', 'dangling symlink'):
            with self.subTest(kind=kind):
                store, workspace, repo = self.workspace_fixture('folder')
                (repo / 'workspace.sparseimage').write_bytes(b'user payload')
                store.move(workspace)
                trash = store.root / 'trash' / workspace
                repo = trash / 'repo'
                image = trash / 'workspace.sparseimage'
                if kind == 'file':
                    image.write_bytes(b'stray image')
                    image.chmod(0o644)
                else:
                    image.symlink_to('missing-image')

                paths = (trash, repo, repo / 'file', repo / 'workspace.sparseimage', image)
                identities = {path: path.lstat() for path in paths}
                staging = store.root / 'staging'
                with (patch.object(images, 'mounted', side_effect=AssertionError('unexpected image probe')),
                      patch.object(_scan, 'mounts', return_value=[])):
                    for yes in (False, True):
                        with self.assertRaisesRegex(StallionError, 'Unexpected workspace[.]sparseimage'):
                            store.gc(older_than=0, yes=yes)
                        for path, original in identities.items():
                            self.assertTrue(os.path.samestat(path.lstat(), original), path)
                        self.assertEqual((repo / 'file').read_bytes(), b'old workspace')
                        self.assertEqual((repo / 'workspace.sparseimage').read_bytes(), b'user payload')
                        if kind == 'file':
                            self.assertEqual(image.read_bytes(), b'stray image')
                        else:
                            self.assertEqual(os.readlink(image), 'missing-image')
                        self.assertEqual(list(staging.iterdir()), [])

                    image.unlink()
                    self.assertEqual(store.gc(older_than=0), [workspace])
                    self.assertEqual((repo / 'workspace.sparseimage').read_bytes(), b'user payload')
                    self.assertEqual(store.gc(older_than=0, yes=True), [workspace])
                    self.assertFalse(os.path.lexists(trash))
                    self.assertEqual(list(staging.iterdir()), [])

    def test_folder_gc_stops_on_inconclusive_image_lookup(self):
        store, workspace, _ = self.workspace_fixture('folder')
        store.move(workspace)
        trash = store.root / 'trash' / workspace
        image = trash / 'workspace.sparseimage'
        image.write_bytes(b'stray image')
        original = trash.stat(), image.stat()
        fspath = Path.__fspath__

        def lookup(path):
            if path == image:
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), fspath(path))
            return fspath(path)

        for yes in (False, True):
            with (self.subTest(yes=yes), patch.object(Path, '__fspath__', lookup),
                  patch.object(_scan, 'mounts', return_value=[])):
                with self.assertRaises(PermissionError) as refused:
                    store.gc(older_than=0, yes=yes)
                self.assertEqual(refused.exception.errno, errno.EACCES)
            self.assertTrue(os.path.samestat(trash.stat(), original[0]))
            self.assertTrue(os.path.samestat(image.stat(), original[1]))
            self.assertEqual(image.read_bytes(), b'stray image')
            self.assertEqual((trash / 'repo/file').read_bytes(), b'old workspace')
            self.assertEqual(list((store.root / 'staging').iterdir()), [])

    @contextlib.contextmanager
    def folder_with_unexpected_image(self, store, source, destination, *, symlink=False):
        from stallionfs import images
        image = source / 'workspace.sparseimage'
        if symlink:
            image.symlink_to('missing-image')
        else:
            image.write_bytes(b'stray image')
        state = store._state(source.name)
        protected = store.root / 'protected'

        def records():
            return {p: (lifecycle.identity(p), p.read_bytes()) for p in (state, *protected.iterdir())}

        before = records()
        original = source.stat()
        image_stat = image.lstat()
        with (patch.object(_scan, 'mounts', return_value=[]),
              patch.object(images, 'mounted', side_effect=AssertionError('unexpected image probe'))):
            yield image
        self.assertEqual(records(), before)
        self.assertTrue(os.path.samestat(source.stat(), original))
        self.assertEqual(source.stat().st_mtime_ns, original.st_mtime_ns)
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual((source / 'repo/file').read_bytes(), b'old workspace')
        self.assertTrue(os.path.samestat(image.lstat(), image_stat))
        if symlink:
            self.assertEqual(os.readlink(image), 'missing-image')
        else:
            self.assertEqual(image.read_bytes(), b'stray image')
        self.assertEqual([item['path'] for item in store.list(source.parent.name)], [str(source / 'repo')])
        image.unlink()

    def test_folder_remove_and_restore_refuse_unexpected_image(self):
        store, workspace, repo = self.workspace_fixture('folder')
        active = repo.parent
        trash = store.root / 'trash' / workspace
        metadata = read_json(active / 'meta.json')
        del metadata['backend']  # Older folder workspaces omit the backend.
        lifecycle.replace_json(active / 'meta.json', metadata)

        for source, destination, restore in ((active, trash, False), (trash, active, True)):
            with self.subTest(restore=restore):
                with self.folder_with_unexpected_image(store, source, destination, symlink=restore) as image:
                    with self.assertRaisesRegex(StallionError, 'Unexpected workspace[.]sparseimage') as refused:
                        store.move(workspace, restore=restore)
                    self.assertIn(str(image), str(refused.exception))
                self.assertEqual(store.move(workspace, restore=restore)['path'], str(destination / 'repo'))
                self.assertEqual((destination / 'repo/file').read_bytes(), b'old workspace')

    def test_folder_move_preserves_pending_rollback_and_protection_with_unexpected_image(self):
        store, journal, retained, current, old, record = self.pending_exchange('folder')
        workspace = record['workspace']
        active = current.parent
        trash = store.root / 'trash' / workspace
        state = store._state(workspace)
        metadata = read_json(active / 'meta.json')
        del metadata['backend']
        lifecycle.replace_json(active / 'meta.json', metadata)
        marker = store.root / 'protected' / f'{workspace}.json'
        object_id = lifecycle.identity(active)
        write_json(marker, {'id': workspace, 'object': object_id, 'generation': read_json(state)['generation']})
        image = active / 'workspace.sparseimage'
        image.write_bytes(b'stray image')
        files = (journal, retained, state, marker, image, current / 'file', old / 'file')

        def evidence():
            return {p: (lifecycle.identity(p), p.read_bytes()) for p in files}

        before = evidence()
        with self.assertRaisesRegex(StallionError, 'Unexpected workspace[.]sparseimage') as refused:
            store.move(workspace)
        self.assertIn(str(image), str(refused.exception))
        self.assertEqual(evidence(), before)
        self.assertEqual(lifecycle.identity(active), object_id)
        self.assert_exchanged_payloads(current, old, record)
        self.assertFalse(os.path.lexists(marker.with_suffix('.restored')))
        self.assertFalse(os.path.lexists(trash))

        image.unlink()
        self.assertEqual(store.move(workspace)['path'], str(trash / 'repo'))
        self.assertEqual(lifecycle.identity(trash), object_id)
        self.assertFalse(os.path.lexists(active))
        self.assert_exchanged_payloads(trash / 'repo', old, record)
        self.assertEqual(read_json(retained), {**record, 'outcome': 'exchanged'})
        self.assertFalse(os.path.lexists(journal))
        self.assertEqual(list(marker.parent.iterdir()), [])
        self.assertEqual(read_json(state)['payload'], record['candidate'])

    def test_folder_cleanup_and_protected_restore_refuse_unexpected_image(self):
        store, workspace, repo = self.workspace_fixture('folder')
        active = repo.parent
        trash = store.root / 'trash' / workspace
        state = store._state(workspace)
        lifecycle.replace_json(state, {**read_json(state), 'status': 'closed', 'enrolled': True,
                                       'closed_at': time.time() - lifecycle.STALE_SECONDS - 10})
        store.cleanup_config(enabled=True)

        with self.folder_with_unexpected_image(store, active, trash, symlink=True) as image:
            for apply, key in ((False, 'would_retire'), (True, 'retired')):
                result = store.cleanup(apply=apply)
                self.assertEqual(result[key], [])
                self.assertEqual([item['id'] for item in result['skipped']], [workspace])
                self.assertIn(str(image), result['skipped'][0]['reason'])
        with patch.object(_scan, 'mounts', return_value=[]):
            self.assertEqual(store.cleanup()['would_retire'], [workspace])
            self.assertEqual(store.cleanup(apply=True)['retired'], [workspace])

        marker = store.root / 'protected' / f'{workspace}.json'
        self.assertTrue(marker.is_file())
        with self.folder_with_unexpected_image(store, trash, active) as image:
            with self.assertRaisesRegex(StallionError, 'Unexpected workspace[.]sparseimage') as refused:
                store.move(workspace, restore=True)
            self.assertIn(str(image), str(refused.exception))
        self.assertEqual(store.move(workspace, restore=True)['path'], str(repo))
        self.assertEqual((repo / 'file').read_bytes(), b'old workspace')
        self.assertEqual(list(marker.parent.iterdir()), [])

    def test_folder_trash_purge_refuses_attached_unmounted_image(self):
        from stallionfs import images
        store, workspace, _ = self.workspace_fixture('folder')
        store.move(workspace)
        trash = store.root / 'trash' / workspace
        image = trash / 'workspace.sparseimage'
        image.write_bytes(b'stray image')
        image.chmod(0o600)
        attached = {'image-path': str(image), 'owner-uid': os.getuid(),
                    'system-entities': [{'dev-entry': '/dev/disk999'}]}
        with (patch.object(_scan, 'mounts', return_value=[]),
              patch.object(images, '_plist', return_value={'images': [attached]}) as inventory):
            for yes in (False, True):
                with self.assertRaisesRegex(StallionError, 'Retained image is still attached'):
                    store.purge('trash', workspace, yes=yes)
                inventory.assert_called_once_with('/usr/bin/hdiutil', 'info', '-plist')
                inventory.reset_mock()
                self.assertEqual(image.read_bytes(), b'stray image')
                self.assertEqual((trash / 'repo/file').read_bytes(), b'old workspace')
                self.assertEqual(list((store.root / 'staging').iterdir()), [])

    def test_restored_protection_blocks_cleanup_gc_and_purge_until_synced(self):
        store, workspace, repo = self.workspace_fixture('folder')
        active = repo.parent
        trash = store.root / 'trash' / workspace
        protection = store.root / 'protected' / f'{workspace}.json'
        active.rename(trash)
        original = lifecycle.identity(trash)
        write_json(protection, {'id': workspace, 'object': original, 'generation': 'd' * 32})
        metadata = protection.read_bytes()
        store.cleanup_config(enabled=True)
        sync = core.sync_directory

        def fail_protected(directory):
            if directory == protection.parent:
                raise OSError(errno.EIO, 'protection directory sync')
            sync(directory)

        with patch.object(core, 'sync_directory', side_effect=fail_protected):
            with self.assertRaisesRegex(StallionError, 'protection directory sync'):
                Store(store.root).move(workspace, restore=True)
            for operation in ('mount', 'enroll'):
                with self.assertRaisesRegex(StallionError, 'protection directory sync'):
                    getattr(Store(store.root), operation)(workspace)
            for apply in (False, True):
                result = Store(store.root).cleanup(apply=apply)
                self.assertEqual([item['id'] for item in result['skipped']], [workspace])
            with self.assertRaisesRegex(StallionError, 'Pending restore'):
                Store(store.root).run(workspace, ['unused'], auto_retire=True)
            pending = protection.with_suffix('.restored')
            self.assertEqual(pending.read_bytes(), metadata)
            active.rename(trash)  # Exercise every trash consumer with only the retry name visible.
            for yes in (False, True):
                self.assertEqual(Store(store.root).gc(older_than=0, yes=yes), [])
                with self.assertRaisesRegex(StallionError, 'Pending restore'):
                    Store(store.root).purge('trash', workspace, yes=yes)
                self.assertEqual(lifecycle.identity(trash), original)
                self.assertEqual((trash / 'repo' / 'file').read_bytes(), b'old workspace')
                self.assertEqual(pending.read_bytes(), metadata)
            pending.rename(protection)  # The original name can return before the sync succeeds.

        Store(store.root).move(workspace, restore=True)
        self.assertFalse(protection.exists())
        self.assertFalse(pending.exists())
        self.assertEqual(lifecycle.identity(active), original)
        self.assertEqual((repo / 'file').read_bytes(), b'old workspace')
        with patch.object(core, 'sync_directory') as no_sync:
            Store(store.root).enroll(workspace)
            no_sync.assert_not_called()

    def test_unknown_or_foreign_completion_records_are_retained(self):
        store, workspace, repo = self.workspace_fixture('folder')
        journal = store.root / 'journals' / f'{workspace}.json'
        pending = store.root / 'protected' / f'{workspace}.restored'
        state = store._state(workspace)
        payload = repo / 'file'
        untouched = {p: (p.read_bytes(), lifecycle.identity(p)) for p in (state, payload)}
        for path, records in (
            (journal, [{'operation': 'rollback-finalized', 'workspace': 'b' * 32},
                       {'operation': 'rollback-finalized', 'workspace': workspace, 'unknown': 1}]),
            (pending, [{'id': workspace, 'object': [0, 0], 'generation': 'd' * 32},
                       {'id': workspace, 'object': lifecycle.identity(repo.parent), 'generation': 'invalid'}]),
        ):
            for record in records:
                with self.subTest(record=record):
                    write_json(path, record)
                    original = path.read_bytes()
                    with self.assertRaises(StallionError):
                        Store(store.root).enroll(workspace)
                    self.assertEqual(path.read_bytes(), original)
                    self.assertEqual({p: (p.read_bytes(), lifecycle.identity(p)) for p in untouched}, untouched)
                    path.unlink()
            path.write_bytes(b'{incomplete')
            with self.assertRaises(StallionError):
                Store(store.root).enroll(workspace)
            self.assertEqual(path.read_bytes(), b'{incomplete')
            self.assertEqual({p: (p.read_bytes(), lifecycle.identity(p)) for p in untouched}, untouched)
            path.unlink()

    def test_foreign_restore_evidence_preserves_unenrolled_or_absent_state(self):
        from stallionfs import images
        for existing_state in (False, True):
            with self.subTest(existing_state=existing_state):
                store, workspace, image = self.workspace_fixture('image')
                root, active = store.root, image.parent
                state = store._state(workspace)
                if existing_state:
                    self.assertIs(read_json(state)['enrolled'], False)
                else:
                    state.unlink()
                state_before = (state.read_bytes(), lifecycle.identity(state)) if existing_state else None
                protected = root / 'protected'
                foreign = protected / ('b' * 32 + '.restored')
                wrong = {'id': workspace, 'object': lifecycle.identity(root), 'generation': 'd' * 32}
                write_json(foreign, {**wrong, 'id': foreign.stem})
                pending = protected / f'{workspace}.restored'
                original = pending.with_suffix('.json')
                write_json(pending, wrong)
                trash = root / 'trash' / workspace
                object_id, payload_id = lifecycle.identity(active), lifecycle.identity(image)

                def evidence():
                    return {p.name: (p.read_bytes(), lifecycle.identity(p)) for p in protected.iterdir()}

                def assert_refused(operation, location, error):
                    before = evidence()
                    with self.assertRaisesRegex(StallionError, error):
                        operation(Store(root))
                    self.assertEqual(evidence(), before)
                    self.assertEqual((state.read_bytes(), lifecycle.identity(state)) if state.exists() else None,
                                     state_before)
                    self.assertEqual(lifecycle.identity(location), object_id)
                    payload = location / image.name
                    self.assertEqual((lifecycle.identity(payload), payload.read_bytes()), (payload_id, b'old workspace'))

                with patch.object(images, 'detach', side_effect=AssertionError('detach before validation')):
                    for operation in (lambda st: st.enroll(workspace), lambda st: st.mount(workspace),
                                      lambda st: st.move(workspace), lambda st: st.close(workspace, quiescent=True)):
                        assert_refused(operation, active, 'protection identity')
                    write_json(original, {**wrong, 'object': object_id})
                    assert_refused(lambda st: st.enroll(workspace), active, 'Conflicting trash protection')
                    original.unlink()
                    active.rename(trash)
                    assert_refused(lambda st: st.move(workspace, restore=True), trash, 'protection identity')
                    assert_refused(lambda st: st.purge('trash', workspace, yes=True), trash, 'Pending restore')
                    pending.rename(original)
                    assert_refused(lambda st: st.purge('trash', workspace, yes=True), trash, 'protection identity')
                    self.assertEqual(Store(root).gc(older_than=0, yes=True), [])

    def test_matching_symlink_evidence_preserves_unenrolled_or_absent_state(self):
        for existing_state in (False, True):
            for kind in ('restored', 'protection', 'rollback-finalized'):
                with self.subTest(existing_state=existing_state, kind=kind):
                    store, workspace, repo = self.workspace_fixture('folder')
                    root, active = store.root, repo.parent
                    state = store._state(workspace)
                    if existing_state:
                        self.assertIs(read_json(state)['enrolled'], False)
                    else:
                        state.unlink()
                    journal = root / 'journals' / f'{workspace}.json'
                    completion = {'operation': 'rollback-finalized', 'workspace': workspace}
                    marker = root / 'protected' / f'{workspace}.json'
                    object_id = lifecycle.identity(active)
                    record = {'id': workspace, 'generation': 'd' * 32, 'object': object_id}
                    if kind == 'restored':
                        marker = marker.with_suffix('.restored')
                    elif kind == 'protection':
                        write_json(journal, completion)
                    else:
                        marker, record = journal, completion
                    target = root.parent / 'valid-record.json'
                    write_json(target, record)
                    marker.symlink_to(target)
                    link_id = marker.lstat()
                    files = [target, repo / 'file']
                    if existing_state:
                        files.append(state)
                    if kind == 'protection':
                        files.append(journal)
                    before = {p: (p.read_bytes(), lifecycle.identity(p)) for p in files}
                    real_is_symlink = Path.is_symlink

                    def suppressed_check(path):
                        return False if path == marker else real_is_symlink(path)

                    # Python 3.14 path predicates can report False on a metadata error.
                    with patch.object(Path, 'is_symlink', suppressed_check):
                        with self.assertRaisesRegex(StallionError, 'unsafe metadata'):
                            Store(root).enroll(workspace)
                    self.assertEqual(marker.readlink(), target)
                    self.assertTrue(os.path.samestat(marker.lstat(), link_id))
                    self.assertEqual({p: (p.read_bytes(), lifecycle.identity(p)) for p in files}, before)
                    self.assertEqual(os.path.lexists(state), existing_state)
                    self.assertEqual(lifecycle.identity(active), object_id)
                    self.assertFalse(os.path.lexists(root / 'trash' / workspace))

    def test_failed_restore_metadata_checks_preserve_rollback_intent(self):
        for boundary in ('lstat', 'open', 'fstat', 'wrong-type', 'different-file'):
            with self.subTest(boundary=boundary):
                store, journal, retained, current, candidate, record = self.pending_exchange('folder')
                workspace = record['workspace']
                marker = store.root / 'protected' / f'{workspace}.restored'
                write_json(marker, {'id': workspace, 'generation': 'c' * 32,
                                    'object': lifecycle.identity(current.parent)})
                files = (marker, journal, retained, store._state(workspace))
                before = {p: (p.read_bytes(), lifecycle.identity(p)) for p in files}
                real_lstat, real_open, real_fstat = Path.lstat, os.open, os.fstat
                failure = (KeyboardInterrupt('interrupted fstat') if boundary == 'fstat'
                           else OSError(errno.EIO, 'failed metadata check'))
                descriptor = None

                def check_entry(path):
                    if path == marker and boundary == 'lstat':
                        raise failure
                    return real_lstat(path)

                def open_entry(path, flags, *args, **kwargs):
                    nonlocal descriptor
                    if path != marker:
                        return real_open(path, flags, *args, **kwargs)
                    required = os.O_NOFOLLOW | os.O_NONBLOCK
                    self.assertEqual(flags & required, required)
                    if boundary == 'open':
                        raise failure
                    descriptor = real_open(path, flags, *args, **kwargs)
                    return descriptor

                def check_descriptor(fd):
                    if fd == descriptor:
                        if boundary == 'fstat':
                            raise failure
                        if boundary == 'wrong-type':
                            return real_lstat(current.parent)
                        if boundary == 'different-file':
                            return real_lstat(retained)
                    return real_fstat(fd)

                with (patch.object(Path, 'lstat', check_entry), patch.object(os, 'open', open_entry),
                      patch.object(os, 'fstat', check_descriptor)):
                    if boundary in ('wrong-type', 'different-file'):
                        with self.assertRaisesRegex(StallionError, 'Unsafe metadata'):
                            Store(store.root).enroll(workspace)
                    else:
                        with self.assertRaises(type(failure)) as caught:
                            Store(store.root).enroll(workspace)
                        self.assertIs(caught.exception, failure)
                if descriptor is not None:
                    with self.assertRaises(OSError) as closed:
                        real_fstat(descriptor)
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                self.assertEqual({p: (p.read_bytes(), lifecycle.identity(p)) for p in files}, before)
                self.assert_exchanged_payloads(current, candidate, record)
                self.assertTrue(Store(store.root).enroll(workspace)['enrolled'])
                self.assertFalse(os.path.lexists(marker))
                self.assertFalse(os.path.lexists(journal))
                self.assertEqual(read_json(retained), {**record, 'outcome': 'exchanged'})

    def test_uncertain_lifecycle_lookup_keeps_valid_restore_marker(self):
        for existing_state in (False, True):
            with self.subTest(existing_state=existing_state):
                store, workspace, repo = self.workspace_fixture('folder')
                state = store._state(workspace)
                if not existing_state:
                    state.unlink()
                marker = store.root / 'protected' / f'{workspace}.restored'
                write_json(marker, {'id': workspace, 'generation': 'd' * 32,
                                    'object': lifecycle.identity(repo.parent)})
                files = (marker, state) if existing_state else (marker,)
                before = {p: (p.read_bytes(), lifecycle.identity(p)) for p in files}
                real_lstat = Path.lstat

                def unavailable(path):
                    if path == state:
                        raise OSError(errno.EIO, 'lifecycle lookup')
                    return real_lstat(path)

                with patch.object(Path, 'lstat', unavailable):
                    with self.assertRaisesRegex(OSError, 'lifecycle lookup'):
                        Store(store.root).enroll(workspace)
                self.assertEqual({p: (p.read_bytes(), lifecycle.identity(p)) for p in files}, before)
                self.assertEqual(os.path.lexists(state), existing_state)
                self.assertTrue(Store(store.root).enroll(workspace)['enrolled'])
                self.assertFalse(os.path.lexists(marker))

    def test_fifo_protection_is_refused_before_open_on_restore_and_purge(self):
        store, workspace, repo = self.workspace_fixture('folder')
        trash = store.root / 'trash' / workspace
        repo.parent.rename(trash)
        marker = store.root / 'protected' / f'{workspace}.json'
        os.mkfifo(marker, 0o600)
        original = marker.lstat()
        state = store._state(workspace)
        before = state.read_bytes(), lifecycle.identity(state)
        real_open = os.open

        def open_entry(path, *args, **kwargs):
            self.assertNotEqual(path, marker, 'opening a known FIFO')
            return real_open(path, *args, **kwargs)

        with patch.object(os, 'open', open_entry):
            for operation in (lambda st: st.move(workspace, restore=True),
                              lambda st: st.purge('trash', workspace, yes=True)):
                with self.assertRaisesRegex(StallionError, 'unsafe metadata'):
                    operation(Store(store.root))
                self.assertTrue(os.path.samestat(original, marker.lstat()))
                self.assertEqual((state.read_bytes(), lifecycle.identity(state)), before)
                self.assertEqual((trash / 'repo/file').read_bytes(), b'old workspace')
                self.assertFalse(os.path.lexists(repo.parent))

    def test_invalid_restore_evidence_precedes_rollback_reconciliation(self):
        for completed in (False, True):
            with self.subTest(completed=completed):
                store, journal, retained, current, candidate, record = self.pending_exchange('image')
                workspace = record['workspace']
                if completed:
                    lifecycle.replace_json(journal, {'operation': 'rollback-finalized', 'workspace': workspace})
                marker = store.root / 'protected' / f'{workspace}.restored'
                write_json(marker, {'id': workspace, 'generation': 'c' * 32, 'object': [0, 0]})
                evidence = {p: (p.read_bytes(), lifecycle.identity(p))
                            for p in (marker, journal, retained, store._state(workspace))}
                with self.assertRaisesRegex(StallionError, 'protection identity'):
                    Store(store.root).enroll(workspace)
                self.assertEqual({p: (p.read_bytes(), lifecycle.identity(p)) for p in evidence}, evidence)
                self.assert_exchanged_payloads(current, candidate, record)

    def test_restore_unlink_is_fenced_before_retirement_slot_reuse_and_trash_deletion(self):
        for retirement, disposal in (('manual', 'purge'), ('manual', 'gc'), ('cleanup', 'purge')):
            with self.subTest(retirement=retirement, disposal=disposal):
                store, workspace, repo = self.workspace_fixture('folder')
                root, active = store.root, repo.parent
                trash = root / 'trash' / workspace
                protection = root / 'protected' / f'{workspace}.json'
                pending = protection.with_suffix('.restored')
                foreign = protection.with_name('f' * 32 + '.restored')
                write_json(foreign, {'unknown': 'unrelated evidence'})
                untouched = (foreign.read_bytes(), lifecycle.identity(foreign))
                active.rename(trash)
                original = lifecycle.identity(trash)
                # Older stores could return the retry name after manual retirement.
                marker = pending if disposal == 'gc' else protection
                write_json(marker, {'id': workspace, 'object': original, 'generation': 'd' * 32})
                store.cleanup_config(enabled=True)
                sync = core.sync_directory
                durable = {}
                failing = False

                def sync_collection(directory):
                    if directory == protection.parent:
                        with self.assertRaises(BlockingIOError):
                            with core.lock(root / 'locks' / 'retention', blocking=False):
                                self.fail('Protection sync outside retention lock')
                        if failing:
                            raise OSError(errno.EIO, 'protected directory unavailable')
                        sync(directory)
                        durable.clear()
                        durable.update((p.name, p.read_bytes()) for p in directory.iterdir())
                    else:
                        sync(directory)

                def dispose():
                    fresh = Store(root)
                    if disposal == 'purge':
                        return fresh.purge('trash', workspace, yes=True)
                    return fresh.gc(older_than=0, yes=True)

                with (patch.object(core, 'sync_directory', side_effect=sync_collection),
                      patch.object(_scan, 'mounts', return_value=[]),
                      patch.object(lifecycle, 'RETENTION_COUNT', 2)):
                    journal = root / 'journals' / f'{workspace}.json'
                    write_json(journal, {'operation': 'rollback-finalized', 'workspace': workspace})
                    Store(root).move(workspace, restore=True)
                    self.assertFalse(journal.exists())
                    self.assertFalse(pending.exists())
                    self.assertEqual(lifecycle.identity(active), original)
                    # Model a crash after the acknowledged restore, before a
                    # later protected-directory sync makes its unlink durable.
                    pending.write_bytes(durable[pending.name])
                    before = store._state(workspace).read_bytes()
                    failing = True
                    for _ in range(2):
                        with self.assertRaisesRegex(StallionError, 'protected directory unavailable'):
                            Store(root).enroll(workspace)
                        self.assertEqual(store._state(workspace).read_bytes(), before)
                        self.assertEqual(pending.read_bytes(), durable[pending.name])
                    failing = False
                    with self.assertRaisesRegex(StallionError, 'retention limit'):
                        with Store(root)._retention():
                            self.fail('Returning completion lost its charge')
                    Store(root).enroll(workspace)
                    state = read_json(store._state(workspace))
                    lifecycle.replace_json(store._state(workspace), {**state, 'status': 'closed', 'closed_at': 1})
                    closed = store._state(workspace).read_bytes()
                    failing = True
                    for _ in range(2):
                        result = Store(root).cleanup(apply=True)
                        self.assertEqual(result['retired'], [])
                        self.assertIn('protected directory unavailable', result['skipped'][0]['reason'])
                        self.assertFalse(protection.exists())
                        with self.assertRaisesRegex(OSError, 'protected directory unavailable'):
                            Store(root).move(workspace)
                        self.assertFalse(trash.exists())
                        self.assertEqual((repo / 'file').read_bytes(), b'old workspace')
                        self.assertEqual(store._state(workspace).read_bytes(), closed)

                    failing = False
                    if retirement == 'manual':
                        Store(root).move(workspace)
                        self.assertEqual(set(durable), {foreign.name})
                    else:
                        self.assertEqual(Store(root).cleanup(apply=True)['retired'], [workspace])
                        self.assertEqual(set(durable), {foreign.name, protection.name})
                    failing = True
                    for _ in range(2):
                        with self.assertRaisesRegex(OSError, 'protected directory unavailable'):
                            dispose()
                        self.assertEqual(lifecycle.identity(trash), original)
                        self.assertEqual((trash / 'repo/file').read_bytes(), b'old workspace')
                        self.assertEqual(list((root / 'staging').iterdir()), [])
                    failing = False
                    self.assertEqual(dispose(), {'deleted': str(trash)} if disposal == 'purge' else [workspace])
                    self.assertFalse(trash.exists())
                    self.assertEqual(set(durable), {foreign.name})
                    self.assertEqual(Store(root).retained()['protected'], [foreign.name])
                    with Store(root)._retention():
                        self.assertEqual((foreign.read_bytes(), lifecycle.identity(foreign)), untouched)

    def test_restart_refuses_corrupt_or_conflicting_rollback_evidence(self):
        for backend in ('folder', 'image'):
            for corruption in ('malformed-copy', 'duplicate-journal-key', 'wrong-outcome', 'different-snapshot'):
                with self.subTest(backend=backend, corruption=corruption):
                    store, journal, retained, current, candidate, record = self.pending_exchange(backend)
                    if corruption == 'malformed-copy':
                        retained.write_bytes(b'{"format": 1,')
                    elif corruption == 'duplicate-journal-key':
                        journal.write_text('{"workspace": "other", ' + json.dumps(record)[1:])
                    elif corruption == 'wrong-outcome':
                        retained.write_text(json.dumps({**record, 'outcome': 'not-exchanged'}))
                    else:
                        retained.write_text(json.dumps({**record, 'snapshot': 'e' * 32}))
                    state = store._state(record['workspace'])
                    evidence = {p: p.read_bytes() for p in (journal, retained, state)}
                    with self.assertRaisesRegex(StallionError, 'Invalid metadata|Conflicting rollback evidence'):
                        Store(store.root).enroll(record['workspace'])
                    self.assertEqual({p: p.read_bytes() for p in evidence}, evidence)
                    self.assert_exchanged_payloads(current, candidate, record)

    def test_restart_admits_already_finalized_rollback_with_pending_journal(self):
        for backend in ('folder', 'image'):
            with self.subTest(backend=backend):
                store, journal, retained, current, candidate, record = self.pending_exchange(backend)
                finalized = {**record, 'outcome': 'exchanged'}
                retained.write_text(json.dumps(finalized))
                restarted = Store(store.root)
                restarted.enroll(record['workspace'])
                self.assertFalse(journal.exists())
                self.assertEqual(read_json(retained), finalized)
                self.assert_exchanged_payloads(current, candidate, record)

    def test_image_rollback_does_not_exchange_before_intent_sync(self):
        from stallionfs import images
        store, workspace, current = self.workspace_fixture('image')
        snapshot = 'd' * 32
        source = store.root / 'snapshots' / snapshot
        source.mkdir(mode=0o700)
        saved = source / current.name
        saved.write_bytes(b'snapshot clone')
        write_json(source / 'meta.json', {'id': snapshot, 'workspace': workspace,
                                         'backend': 'image', 'payload': lifecycle.identity(saved)})
        journal = store.root / 'journals' / f'{workspace}.json'
        events = []

        def clone(source_image, candidate):
            self.assertEqual(source_image, saved)
            candidate.write_bytes(saved.read_bytes())

        def sync(directory):
            events.append(('sync', directory))
            if directory == journal.parent and journal.exists():
                raise OSError(errno.EIO, 'journal sync refused')

        link = os.link

        def publish(source, destination, **kwargs):
            if destination == journal:
                slot, = (store.root / 'recovery').iterdir()
                self.assertEqual(Path(source).parent, slot)
                self.assertEqual(read_json(Path(source)), read_json(slot / 'meta.json'))
                self.assertNotEqual(lifecycle.identity(Path(source)), lifecycle.identity(slot / 'meta.json'))
                events.append(('publish', journal))
            return link(source, destination, **kwargs)

        with (patch.object(os, 'link', side_effect=publish),
              patch.object(store, '_closed_payload', return_value=(current, False)),
              patch.object(images, 'clone', side_effect=clone),
              patch.object(images, 'flush', side_effect=lambda candidate: events.append(('flush', candidate))),
              patch.object(core, 'sync_directory', side_effect=sync),
              patch.object(_scan, 'move', side_effect=AssertionError('exchange reached before intent was synced')) as move):
            with self.assertRaisesRegex(OSError, 'journal sync refused'):
                store.rollback(workspace, snapshot)
            move.assert_not_called()
        slot, = (store.root / 'recovery').iterdir()
        candidate = slot / current.name
        self.assertEqual(events[:6], [('sync', store.root / 'protected'), ('flush', candidate),
                                      ('sync', slot), ('sync', slot.parent),
                                      ('publish', journal), ('sync', journal.parent)])
        self.assertEqual(current.read_bytes(), b'old workspace')
        self.assertEqual(candidate.read_bytes(), b'snapshot clone')
        self.assertEqual(saved.read_bytes(), b'snapshot clone')

    def test_image_rollback_keeps_intent_until_recovery_is_synced(self):
        for exchanged in (False, True):
            with self.subTest(exchanged=exchanged):
                store, journal, retained, current, candidate, record = self.pending_exchange('image', exchanged=exchanged)
                workspace = record['workspace']
                state = store._state(workspace)
                outcome = 'exchanged' if exchanged else 'not-exchanged'
                expected = {**record, 'outcome': outcome}
                events = []
                refuse = True

                def sync(directory):
                    events.append((directory, read_json(retained)['outcome'], journal.exists()))
                    if directory == state.parent and refuse:
                        raise OSError(errno.EIO, 'lifecycle sync refused')

                with (patch.object(_scan, 'move') as move,
                      patch.object(core, 'sync_directory', side_effect=sync)):
                    with self.assertRaisesRegex(OSError, 'lifecycle sync refused'):
                        Store(store.root).enroll(workspace)
                    self.assertEqual(read_json(journal), record)
                    self.assertEqual(read_json(retained), expected)
                    final_syncs = [(directory, outcome, True)
                                   for directory in (retained.parent, retained.parent.parent, state.parent)]
                    exchange_syncs = ([(directory, 'intent', True)
                                       for directory in (current.parent, candidate.parent)] if exchanged else [])
                    intent_syncs = [] if exchanged else [(journal.parent, 'intent', True)]
                    self.assertEqual(events, intent_syncs + exchange_syncs + final_syncs)
                    refuse = False
                    events.clear()
                    Store(store.root).enroll(workspace)
                    self.assertEqual(events[-1], (journal.parent, outcome, True))
                    move.assert_not_called()
                self.assertFalse(journal.exists())
                self.assertEqual(read_json(retained), expected)
                self.assertTrue(read_json(state)['enrolled'])
                if exchanged:
                    self.assert_exchanged_payloads(current, candidate, record)
                else:
                    self.assertEqual(lifecycle.identity(current), record['old'])
                    self.assertEqual(lifecycle.identity(candidate), record['candidate'])
                    self.assertEqual(current.read_bytes(), b'old workspace')
                    self.assertEqual(candidate.read_bytes(), b'snapshot clone')


@unittest.skipUnless(sys.platform == 'darwin', 'requires native private-directory admission')
class NativeReferenceTests(unittest.TestCase):
    """Managed metadata/lease boundaries; real image behavior is tested through installed sfs."""
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix='stallionfs-native-reference-')).resolve()
        self.store = Store(self.base / 'store')
        self.parent = self.base / 'native'
        self.parent.mkdir(mode=0o700)
        self.image = self.parent / 'image.sfs'
        with os.fdopen(os.open(self.image, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(b'owned external fixture')
        self.calls = []
        self.real_native_operation = core.native_operation
        self.bridge = patch.object(core, 'native_operation', side_effect=self.operation)
        self.bridge.start()
        self.addCleanup(self.bridge.stop)
        self.addCleanup(core.remove_tree, self.base)
        self.registration = self.store.register_native_image(self.image, name='Native image')
        self.workspace = self.registration['id']

    def operation(self, target, action, *names):
        self.calls.append((target.copy(), action, names))
        if action == 'inspect':
            info = self.image.stat()
            return {'identity': {'file': [info.st_dev, info.st_ino], 'uuid': '12' * 16}}
        with self.assertRaises(BlockingIOError):
            with core.lock(self.store.root / 'locks' / f'use-{self.workspace}', blocking=False):
                self.fail('native operation did not hold its managed lease')
        if action == 'snapshots':
            return {'snapshots': [{'id': 'before', 'name': 'before', 'view': 1, 'backend': 'native-image'}]}
        return {'ok': True, 'committed': True, 'operation': action, 'receipt': {'generation': 2}}

    def test_registration_is_external_reference_and_native_commands_share_lease(self):
        metadata = read_json(self.store.root / 'workspaces' / self.workspace / 'meta.json')
        self.assertNotIn('commit', metadata)
        self.assertEqual(metadata['ownership'], 'external-reference')
        self.assertEqual(metadata['native_image']['directory'], str(self.parent))
        self.assertEqual(self.store.list()[0]['path'], str(self.image))
        self.assertEqual(self.store.snapshot(self.workspace, name='before')['id'], 'before')
        self.assertEqual(self.store.snapshots(self.workspace)[0]['id'], 'before')
        restored = self.store.rollback(self.workspace, 'before')
        self.assertTrue(restored['recovery'].startswith('recovery-'))
        self.assertEqual(self.calls[-1][1:], ('restore', ('before', restored['recovery'])))
        self.assertEqual(list((self.store.root / 'snapshots').iterdir()), [])
        self.assertEqual(list((self.store.root / 'recovery').iterdir()), [])
        self.assertEqual(list((self.store.root / 'journals').iterdir()), [])
        self.assertEqual(self.image.read_bytes(), b'owned external fixture')

    def test_active_lease_and_native_cleanup_authority_are_refused(self):
        with self.store._lease(self.workspace):
            with self.assertRaises(StallionError):
                self.store.snapshot(self.workspace, name='blocked')
        for operation in (lambda: self.store.enroll(self.workspace),
                          lambda: self.store.close(self.workspace, quiescent=True),
                          lambda: self.store.move(self.workspace),
                          lambda: self.store.mount(self.workspace),
                          lambda: self.store.unmount(self.workspace)):
            with self.assertRaises(StallionError):
                operation()
        self.store.cleanup_config(enabled=True)
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        self.assertEqual(self.image.read_bytes(), b'owned external fixture')
        self.assertFalse((self.store.root / 'trash' / self.workspace).exists())

    def test_names_and_unexpected_exchange_journal_fail_without_core_operation(self):
        for name in ('', '.', '..', 'a/b', 'a\0b', 'a' * 256, None):
            with self.assertRaises(StallionError):
                self.store.rollback(self.workspace, name)
        before = len(self.calls)
        journal = self.store.root / 'journals' / f'{self.workspace}.json'
        write_json(journal, {'unexpected': True})
        original = journal.read_bytes()
        with self.assertRaisesRegex(StallionError, 'Unexpected exchange journal'):
            self.store.snapshot(self.workspace, name='before')
        self.assertEqual(journal.read_bytes(), original)
        self.assertEqual(len(self.calls), before)

    def test_intermediate_alias_allowed_final_symlink_refused_and_registration_failure_preserves_image(self):
        alias = self.base / 'alias'
        alias.symlink_to(self.parent, target_is_directory=True)
        registered = self.store.register_native_image(alias / 'image.sfs')
        self.assertEqual(registered['native_image']['directory'], str(self.parent))
        link = self.parent / 'link.sfs'
        link.symlink_to(self.image)
        with self.assertRaises(StallionError):
            self.store.register_native_image(link)
        with patch.object(core, 'write_json', side_effect=OSError(errno.ENOSPC, 'full')):
            with self.assertRaises(OSError):
                self.store.register_native_image(self.image)
        self.assertEqual(self.image.read_bytes(), b'owned external fixture')

    def test_native_holds_precede_gc_move_forget_and_purge(self):
        shapes = ('native-create', 'repo/owned/image.sfs', 'repo/owned/native-create.json', 'reference')
        for index, shape in enumerate(shapes):
            for collection, width in (('trash', 32), ('workspaces', 32), ('seeds', 64), ('recovery', 32)):
                with self.subTest(shape=shape, collection=collection):
                    value = f'{index + 100:0{width}x}'
                    path = self.store.root / collection / value
                    path.mkdir(mode=0o700)
                    (path / 'repo').mkdir(mode=0o700)
                    write_json(path / 'meta.json', {'id': value, 'commit': 'a' * 40})
                    payload = path / (shape if shape != 'reference' else 'repo/private/arbitrary-name.bin')
                    payload.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    payload.write_bytes(b'malformed or partial native material')
                    registration = None
                    if shape == 'reference':
                        original = self.image
                        self.image = payload
                        try:
                            registration = self.store.register_native_image(payload)['id']
                        finally:
                            self.image = original
                    before = (path.stat().st_ino, payload.stat().st_ino, payload.read_bytes())
                    for apply in (False, True):
                        with self.assertRaises(StallionError):
                            if collection == 'trash':
                                self.store.gc(older_than=0, yes=apply, jobs=1)
                            elif collection == 'workspaces':
                                self.store.move(value)
                            elif collection == 'seeds':
                                self.store.forget(value, yes=apply)
                            else:
                                self.store.purge('recovery', value, yes=apply)
                        self.assertEqual((path.stat().st_ino, payload.stat().st_ino, payload.read_bytes()), before)
                    # Remove only this test registration to keep later cases independent.
                    if registration is not None:
                        core.remove_tree(self.store.root / 'workspaces' / registration)
                    core.remove_tree(path)

    def test_changed_external_reference_blocks_generic_collection(self):
        path = self.store.root / 'trash' / ('c1' * 16)
        path.mkdir(mode=0o700)
        (path / 'repo').mkdir(mode=0o700)
        write_json(path / 'meta.json', {'id': path.name, 'commit': 'a' * 40})
        original_inode = path.stat().st_ino
        self.image.rename(self.parent / 'held-original')
        self.image.write_bytes(b'replacement')
        for apply in (False, True):
            with self.assertRaisesRegex(StallionError, 'Changed native reference'):
                self.store.gc(older_than=0, yes=apply, jobs=1)
            self.assertEqual(path.stat().st_ino, original_inode)
        self.assertEqual((self.parent / 'held-original').read_bytes(), b'owned external fixture')

    def test_native_marked_nested_staging_is_never_generically_removed(self):
        for shape in ('native-create', 'native-create.json', 'owned/image.sfs', 'expired/owned/image.sfs'):
            with self.subTest(shape=shape):
                retained = None
                with self.assertRaises(StallionError):
                    with self.store.staging() as stage:
                        retained = stage
                        target = stage / shape
                        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        target.write_bytes(b'')
                self.assertTrue(retained.exists())
                self.assertTrue((retained / shape).exists())

    def test_direct_purge_refuses_native_metadata_and_partial_owned_payload(self):
        for index, shape in enumerate(('meta.json', 'owned/image.sfs', 'native-create')):
            value = f'{index + 1:032x}'
            path = self.store.root / 'recovery' / value
            path.mkdir(mode=0o700)
            if shape == 'meta.json':
                write_json(path / shape, {'backend': 'native-image', 'ownership': 'external-reference'})
            else:
                target = path / shape
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.write_bytes(b'partial')
            with self.assertRaisesRegex(StallionError, 'native'):
                self.store.purge('recovery', value, yes=True)
            self.assertTrue(path.exists())
        self.assertEqual(self.image.read_bytes(), b'owned external fixture')

    def test_unknown_native_intent_blocks_reference_publication(self):
        value = 'ab' * 16
        journal = self.store.root / 'journals' / (value + '.json')
        write_json(journal, {'operation': 'native-create', 'workspace': value,
                            'creation_attempted': True, 'native_image': {'file': None}})
        original = journal.read_bytes()
        with self.assertRaisesRegex(StallionError, 'uncertain native creation'):
            self.store.register_native_image(self.image)
        with self.assertRaisesRegex(StallionError, 'without reconciliation'):
            self.store._reconcile(value)
        self.assertEqual(journal.read_bytes(), original)
        self.assertEqual(self.image.read_bytes(), b'owned external fixture')

    def test_fallback_receipts_and_captured_signal_are_reported_by_cli(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from stallionfs.__main__ import main
        for exception_type, status in ((MemoryError, 1), (KeyboardInterrupt, 130)):
            details = {'ok': False, 'committed': True, 'outcome': 'committed', 'operation': 'restore',
                       'receipt': {'status': 0, 'fence_succeeded': 3, 'committed_end': 65536, 'physical_end': 69632},
                       'close_receipt': {'status': 0}}
            error = exception_type('response interrupted')
            error.native_image_carrier = {'data': bytearray(json.dumps(details).encode() + b'\0'),
                                          'snapshot': 'before', 'recovery': 'prior-current'}
            with patch.object(core, 'native_operation', side_effect=error), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                result = main(['--root', str(self.store.root), '--json', 'rollback', self.workspace, 'before'])
            self.assertEqual(result, status)
            self.assertEqual(out.getvalue(), '')
            observed = json.loads(err.getvalue())
            self.assertTrue(observed['native_image_result']['committed'])
            self.assertEqual(observed['native_image_result']['recovery'], 'prior-current')
            self.assertEqual(observed['native_image_result']['receipt']['physical_end'], 69632)
            self.assertIn('committed', observed['error'])

    def test_native_recovery_error_reports_safe_backup_option(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from types import SimpleNamespace
        import stallionfs
        from stallionfs.__main__ import main

        args = ['--root', str(self.store.root), '--json']
        catalog = [{'id': 'before', 'name': 'before', 'view': 1, 'backend': 'native-image'}]
        module = SimpleNamespace(snapshots=lambda *_args: {'ok': True, 'snapshots': catalog})
        with patch.object(core, 'native_operation', self.real_native_operation):
            with patch.object(stallionfs, '_image', module, create=True), \
                    redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(main(args + ['snapshots', self.workspace]), 0)
            self.assertEqual(json.loads(out.getvalue()), catalog)
            self.assertEqual(err.getvalue(), '')

            for branch, operation, status, error_code in (
                    (['snapshots', self.workspace], 'snapshots', 7, errno.EIO),
                    (['snapshots', self.workspace], 'snapshots', 2, errno.EIO),
                    (['rollback', self.workspace, 'missing'], 'restore', 10, errno.ENOENT),
                    (['snapshots', self.workspace], 'snapshots', None, errno.EIO)):
                with self.subTest(operation=operation, status=status, error_code=error_code):
                    receipt = None if status is None else {'status': status, 'system_errno': 0}
                    result = dict(ok=False, operation=operation, error_code=error_code, receipt=receipt,
                                  committed=False, commit_attempted=False, outcome='not_committed')
                    module = SimpleNamespace(**{operation: lambda *_args: result})
                    with patch.object(stallionfs, '_image', module, create=True), \
                            redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                        self.assertEqual(main(args + branch), 1)
                    self.assertEqual(out.getvalue(), '')
                    report = json.loads(err.getvalue())
                    self.assertEqual(report['native_image_result'], result)
                    if status == 7:
                        self.assertIn('Image recovery is required. Keep this backing file unchanged.', report['error'])
                        self.assertIn('verified intact backup, register a separate closed copy in a fresh store.',
                                      report['error'])
                    else:
                        self.assertEqual(report['error'], f'Native image {operation} failed: {os.strerror(error_code)}')
        self.assertEqual(self.image.read_bytes(), b'owned external fixture')
        self.assertFalse(list((self.store.root / 'journals').iterdir()))

    def test_response_exists_before_mutation_and_error_format_oom_retains_returned_receipts(self):
        import inspect
        from types import SimpleNamespace
        import stallionfs
        response_ids = []
        result = {'ok': True, 'committed': True, 'receipt': {'status': 0, 'fence_succeeded': 3}}
        def observe_response(*_args):
            # The mocked boundary observes the response before mutation starts.
            frame = inspect.currentframe().f_back
            while frame.f_code.co_name not in ('snapshot', 'rollback'):
                frame = frame.f_back
            response = frame.f_locals['response']
            self.assertIsNone(response['native_image_result'])
            response_ids.append(id(response))
            return result
        with patch.object(core, 'native_operation', side_effect=observe_response):
            snapshot = self.store.snapshot(self.workspace, name='before')
            restored = self.store.rollback(self.workspace, 'before')
        self.assertEqual(response_ids, [id(snapshot), id(restored)])
        self.assertIs(snapshot['native_image_result'], result)
        self.assertIs(restored['native_image_result'], result)
        failed = {'ok': False, 'committed': True, 'outcome': 'committed', 'operation': 'restore',
                  'error_code': errno.EIO, 'recovery': 'prior-current', 'receipt': result['receipt'],
                  'close_receipt': {'status': 1, 'system_errno': errno.EIO}}
        module = SimpleNamespace(restore=lambda *_args: failed)
        with patch.object(stallionfs, '_image', module, create=True), patch.object(core.os, 'strerror', side_effect=MemoryError('format')):
            with self.assertRaises(MemoryError) as raised:
                self.real_native_operation(self.registration['native_image'], 'restore', 'before', 'prior-current')
        self.assertIs(core.native_failure_details(raised.exception), failed)

    def test_managed_close_errors_and_post_native_signal_preserve_original_result(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from itertools import product
        from stallionfs.__main__ import main
        for action, outcome in product(('snapshot', 'rollback'), ('committed', 'unknown')):
            for boundary, exception_type in (('workspace', OSError), ('use', OSError),
                                             ('workspace', KeyboardInterrupt)):
                for delivery in ('direct', 'json', 'text'):
                    with self.subTest(action=action, boundary=boundary,
                                      exception=exception_type.__name__, delivery=delivery, outcome=outcome):
                        original = (OSError(errno.EIO, 'managed descriptor close failed')
                                    if exception_type is OSError else KeyboardInterrupt('post-native signal'))
                        opened, injected, returned = [], [], []
                        real_open, real_close = os.open, os.close
                        def track_open(path, *args, **kwargs):
                            fd = real_open(path, *args, **kwargs)
                            if not opened and Path(path).name == f'{boundary}-{self.workspace}':
                                opened.append(fd)
                            return fd
                        def fail_after_close(fd):
                            real_close(fd)
                            if opened == [fd] and not injected:
                                injected.append(fd)
                                raise original
                        def mutate(_target, operation, *names):
                            result = {'ok': outcome == 'committed', 'committed': outcome == 'committed', 'outcome': outcome,
                                      'operation': operation, 'snapshot': names[0],
                                      'recovery': names[1] if operation == 'restore' else None,
                                      'receipt': {'status': 0 if outcome == 'committed' else 1,
                                                  'generation': 2, 'fence_succeeded': 3 if outcome == 'committed' else 1},
                                      'opened_receipt': {'status': 0, 'generation': 1},
                                      'staged_receipt': {'status': 0, 'transaction_active': True},
                                      'abort_receipt': {'status': 0, 'transaction_active': False},
                                      'close_receipt': {'status': 0}}
                            returned.append(result)
                            if outcome == 'unknown':
                                error = StallionError('unknown final fence outcome')
                                error.native_image_result = result
                                raise error
                            return result
                        with patch.object(os, 'open', side_effect=track_open), \
                                patch.object(os, 'close', side_effect=fail_after_close), \
                                patch.object(core, 'native_operation', side_effect=mutate):
                            if delivery != 'direct':
                                argv = (['snapshot', self.workspace, '--name', 'before'] if action == 'snapshot'
                                        else ['rollback', self.workspace, 'before'])
                                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                                    status = main(['--root', str(self.store.root),
                                                   *(['--json'] if delivery == 'json' else []), *argv])
                                self.assertEqual(status, 130 if exception_type is KeyboardInterrupt else 1)
                                self.assertEqual(out.getvalue(), '')
                                self.assertIn('the image change committed' if outcome == 'committed'
                                              else 'image publication outcome is unknown', err.getvalue())
                                if delivery == 'json':
                                    observed = json.loads(err.getvalue())
                                    self.assertEqual(observed['native_image_result'], returned[0])
                                    if action == 'rollback':
                                        self.assertIn('Recovery snapshot name: ' + returned[0]['recovery'], observed['notes'])
                                elif action == 'rollback':
                                    self.assertIn('Recovery snapshot name: ' + returned[0]['recovery'], err.getvalue())
                            else:
                                with self.assertRaises(exception_type) as raised:
                                    if action == 'snapshot':
                                        self.store.snapshot(self.workspace, name='before')
                                    else:
                                        self.store.rollback(self.workspace, 'before')
                                self.assertIs(raised.exception, original)
                                self.assertIs(core.native_failure_details(raised.exception), returned[0])
                        self.assertEqual(len(returned), 1)  # Cleanup failure never retries native mutation.
                        self.assertEqual(injected, opened)
                        self.assertEqual(len(injected), 1)


class ImageRollbackStateTests(unittest.TestCase):
    def test_unmounted_synthetic_error_preserves_open_state_until_explicit_recovery(self):
        from stallionfs import images
        with tempfile.TemporaryDirectory(prefix='image-rollback-state-mock-') as temporary:
            store = Store(Path(temporary).resolve() / 'store')
            workspace, snapshot = 'a' * 32, 'b' * 32
            path, saved = store.root / 'workspaces' / workspace, store.root / 'snapshots' / snapshot
            path.mkdir(mode=0o700); saved.mkdir(mode=0o700)
            image, backup, point = path / 'workspace.sparseimage', saved / 'workspace.sparseimage', path / 'volume'
            image.write_bytes(b'current synthetic image'); image.chmod(0o600)
            backup.write_bytes(b'saved synthetic image'); backup.chmod(0o600)
            point.mkdir(mode=0o700)
            meta = {'id': workspace, 'commit': 'c' * 40, 'branch': f'stallionfs/{workspace}', 'backend': 'image'}
            write_json(path / 'meta.json', meta)
            write_json(path / 'ready.json', {'id': workspace})
            write_json(saved / 'meta.json', {'id': snapshot, 'workspace': workspace, 'backend': 'image',
                                           'payload': lifecycle.identity(backup)})
            identities = lifecycle.identity(image), lifecycle.identity(backup)
            mounted = {'image': str(image), 'device': '/dev/disk999', 'mountpoint': str(point),
                       'volume_device': '/dev/disk1000s1'}
            state, commands = {'attached': True}, []
            primary = StallionError('eject busy')
            primary.returncode = errno.EBUSY
            def inventory(actual):
                self.assertEqual(actual, image)
                return mounted.copy() if state['attached'] else None
            def command(*args):
                self.assertEqual(args, ('/usr/sbin/diskutil', 'eject', '/dev/disk999'))
                commands.append(args)
                if len(commands) == 1:
                    mounted.update(mountpoint=None, volume_device=None)
                    raise primary
                state['attached'] = False
                return b''
            def attach(*args):
                self.assertEqual(args, ('/usr/sbin/diskutil', 'image', 'attach', '--nobrowse', '--plist',
                    '--mountOptions', 'owners', '--mountPoint', point, image))
                state['attached'] = True
                mounted.update(mountpoint=str(point), volume_device='/dev/disk1000s1')
                return {}
            with patch.object(images, 'mounted', side_effect=inventory), \
                    patch.object(images, '_device_identity', return_value=(2, 100, 20, 0o60600)), \
                    patch.object(images, '_no_graph_mounts'), \
                    patch.object(images, '_command', side_effect=command), \
                    patch.object(images, '_plist', side_effect=attach) as attaching, \
                    patch.object(images, '_require_supported'), \
                    patch.object(images.os.path, 'ismount', return_value=False), \
                    patch.object(_scan, 'mounts', return_value=[]), \
                    patch.object(images, 'flush') as flush, patch.object(images, 'clone') as clone, \
                    patch.object(_scan, 'move') as exchange, patch.object(store, '_standalone_git'), \
                    patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected subprocess')):
                store.enroll(workspace); store.cleanup_config(enabled=True)
                with self.assertRaises(StallionError) as caught:
                    store.rollback(workspace, snapshot)
                self.assertIs(caught.exception, primary)
                self.assertEqual(caught.exception.returncode, errno.EBUSY)
                self.assertEqual(len(commands), 1)
                self.assertEqual(read_json(store._state(workspace))['status'], 'open')
                self.assertIsNone(images.mounted(image)['mountpoint'])
                self.assertEqual((lifecycle.identity(image), lifecycle.identity(backup)), identities)
                for name in ('recovery', 'journals', 'trash'):
                    self.assertEqual(list((store.root / name).iterdir()), [])
                flush.assert_not_called(); clone.assert_not_called(); exchange.assert_not_called()
                self.assertEqual(store.cleanup(apply=True)['retired'], [])
                self.assertEqual(len(commands), 1)
                with self.assertRaisesRegex(StallionError, 'already attached'):
                    store.mount(workspace)
                attaching.assert_not_called()
                self.assertEqual(len(commands), 1)
                # A later explicit caller action is separate from the failed rollback.
                self.assertEqual(store.unmount(workspace), {'unmounted': workspace})
                self.assertEqual(len(commands), 2); self.assertIsNone(images.mounted(image))
                self.assertEqual(store.mount(workspace)['path'], str(point / 'repo'))
                attaching.assert_called_once()
                self.assertEqual(read_json(store._state(workspace))['status'], 'open')
                self.assertEqual(len(commands), 2)
                flush.assert_not_called(); clone.assert_not_called(); exchange.assert_not_called()


@unittest.skipUnless(sys.platform == 'darwin', 'requires native APFS clone and exchange')
class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self._prior_failures = len(self._outcome.result.failures) + len(self._outcome.result.errors)
        self.base = Path(tempfile.mkdtemp(prefix='stallionfs-lifecycle-test-')).resolve()
        self.store = Store(self.base / 'store')
        self.workspace = 'a' * 32
        self.path = self.store.root / 'workspaces' / self.workspace
        self.path.mkdir(mode=0o700)
        self.repo = self.path / 'repo'
        self.repo.mkdir()
        git(self.repo, 'init', '-b', 'main')
        (self.repo / 'file').write_text('original\n')
        (self.repo / '.gitignore').write_text('ignored\n')
        git(self.repo, 'add', '.')
        git(self.repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'Fixture')
        self.meta = {'id': self.workspace, 'commit': git(self.repo, 'rev-parse', 'HEAD'), 'branch': 'main'}
        write_json(self.path / 'meta.json', self.meta)

    def tearDown(self):
        result = self._outcome.result
        if len(result.failures) + len(result.errors) > self._prior_failures:
            print(f'Lifecycle fixture retained at {self.base}', file=sys.stderr)
        else:
            core.remove_tree(self.base)

    def snapshot(self):
        return self.store.snapshot(self.workspace, quiescent=True)['id']

    def stale(self):
        self.store.enroll(self.workspace)
        state = self.store.close(self.workspace, quiescent=True)
        state['closed_at'] = time.time() - lifecycle.STALE_SECONDS - 10
        lifecycle.replace_json(self.store._state(self.workspace), state)
        self.store.cleanup_config(enabled=True)
        return state

    def test_git_state_and_metadata_are_independent(self):
        git(self.repo, 'checkout', '-b', 'edited-branch')
        (self.repo / 'file').write_text('staged\n')
        git(self.repo, 'add', 'file')
        (self.repo / 'file').write_text('unstaged\n')
        (self.repo / 'untracked').write_text('untracked\n')
        (self.repo / 'ignored').write_text('ignored\n')
        (self.repo / 'executable').write_text('script\n')
        (self.repo / 'executable').chmod(0o751)
        subprocess.run(['/usr/bin/xattr', '-w', 'com.stallionfs.test', 'metadata', self.repo / 'executable'], check=True)
        os.link(self.repo / 'untracked', self.repo / 'linked')
        before = git(self.repo, 'status', '--porcelain', '--untracked-files=all')
        snapshot = self.snapshot()
        saved = self.store.root / 'snapshots' / snapshot / 'repo'
        self.assertEqual((saved / 'untracked').stat().st_ino, (saved / 'linked').stat().st_ino)
        self.assertNotEqual((saved / 'untracked').stat().st_ino, (self.repo / 'untracked').stat().st_ino)
        (self.repo / 'file').write_text('later\n')
        (self.repo / 'ignored').unlink()
        git(self.repo, 'checkout', '-b', 'later-branch')
        result = self.store.rollback(self.workspace, snapshot, quiescent=True)
        self.assertEqual(git(self.repo, 'status', '--porcelain', '--untracked-files=all'), before)
        self.assertEqual(git(self.repo, 'branch', '--show-current'), 'edited-branch')
        self.assertEqual(git(self.repo, 'show', ':file'), 'staged')
        self.assertEqual((self.repo / 'file').read_text(), 'unstaged\n')
        self.assertEqual((self.repo / 'ignored').read_text(), 'ignored\n')
        self.assertEqual((self.repo / 'executable').stat().st_mode & 0o777, 0o751)
        self.assertEqual(subprocess.check_output(['/usr/bin/xattr', '-p', 'com.stallionfs.test', self.repo / 'executable']).strip(), b'metadata')
        previous = self.store.root / 'recovery' / result['recovery'] / 'repo'
        self.assertEqual((previous / 'file').read_text(), 'later\n')
        self.assertEqual(git(previous, 'branch', '--show-current'), 'later-branch')
        (self.repo / 'file').write_text('independent\n')
        self.assertEqual((saved / 'file').read_text(), 'unstaged\n')

    def test_requires_quiescence_and_exclusive_lease(self):
        with self.assertRaisesRegex(StallionError, 'quiescent'):
            self.store.snapshot(self.workspace)
        with self.assertRaisesRegex(StallionError, 'quiescent'):
            self.store.close(self.workspace)
        with self.store._lease(self.workspace):
            with self.assertRaisesRegex(StallionError, 'managed use'):
                self.snapshot()
        self.assertEqual(self.store.snapshots(self.workspace), [])

    def test_exchange_then_interrupt_reconciles_actual_old_workspace(self):
        snapshot = self.snapshot()
        (self.repo / 'file').write_text('current\n')
        old_identity = lifecycle.identity(self.repo)
        native_move = _scan.move
        def interrupted(*args, **kwargs):
            native_move(*args, **kwargs)
            raise KeyboardInterrupt()
        with patch.object(_scan, 'move', side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.store.rollback(self.workspace, snapshot, quiescent=True)
        slots = list((self.store.root / 'recovery').iterdir())
        self.assertEqual(len(slots), 1)
        self.assertEqual(lifecycle.identity(slots[0] / 'repo'), old_identity)
        self.assertEqual((slots[0] / 'repo/file').read_text(), 'current\n')
        self.assertEqual((self.repo / 'file').read_text(), 'original\n')
        self.assertEqual(read_json(slots[0] / 'meta.json')['outcome'], 'exchanged')
        self.assertEqual(list((self.store.root / 'journals').iterdir()), [])

    def test_intent_publication_interrupt_does_not_exchange(self):
        snapshot = self.snapshot()
        (self.repo / 'file').write_text('current\n')
        writer = core.write_json
        def interrupted(path, record, **kwargs):
            writer(path, record, **kwargs)
            if path.parent.name == 'journals':
                raise KeyboardInterrupt()
        with patch.object(core, 'write_json', side_effect=interrupted), patch.object(_scan, 'move') as exchange:
            with self.assertRaises(KeyboardInterrupt):
                self.store.rollback(self.workspace, snapshot, quiescent=True)
        exchange.assert_not_called()
        self.assertEqual((self.repo / 'file').read_text(), 'current\n')
        slot = next((self.store.root / 'recovery').iterdir())
        self.assertEqual(read_json(slot / 'meta.json')['outcome'], 'not-exchanged')

    def test_failed_finalization_is_reconciled_before_next_mutation(self):
        snapshot = self.snapshot()
        (self.repo / 'file').write_text('current\n')
        replace = lifecycle.replace_json
        def fail(path, record):
            if path.name == 'meta.json' and path.parent.parent.name == 'recovery':
                raise OSError(errno.ENOSPC, 'full')
            return replace(path, record)
        with patch.object(lifecycle, 'replace_json', side_effect=fail):
            with self.assertRaises(OSError):
                self.store.rollback(self.workspace, snapshot, quiescent=True)
        self.assertEqual(len(list((self.store.root / 'journals').iterdir())), 1)
        self.store.enroll(self.workspace)
        self.assertEqual(list((self.store.root / 'journals').iterdir()), [])
        self.assertEqual((self.repo / 'file').read_text(), 'original\n')
        slot = next((self.store.root / 'recovery').iterdir())
        self.assertEqual((slot / 'repo/file').read_text(), 'current\n')

    def test_recovery_metadata_fsync_enospc_reconciles_before_next_mutation(self):
        self._check_real_writer_rollback_fault('fsync')

    def test_recovery_metadata_replace_interrupt_reconciles_before_next_mutation(self):
        self._check_real_writer_rollback_fault('replace')

    def _check_real_writer_rollback_fault(self, boundary):
        snapshot = self.snapshot()
        (self.repo / 'file').write_text('current\n')
        journal = self.store.root / 'journals' / f'{self.workspace}.json'
        captured = {}
        native_move = _scan.move
        real_fsync, real_replace = os.fsync, os.replace
        faults = []

        def exchange(current, candidate, **kwargs):
            self.assertEqual(current, self.repo)
            self.assertEqual(kwargs, {'exchange': True})
            captured.update(slot=candidate.parent,
                            old=lifecycle.identity(current),
                            candidate=lifecycle.identity(candidate),
                            current_contents=(current / 'file').read_bytes(),
                            candidate_contents=(candidate / 'file').read_bytes(),
                            intent=(candidate.parent / 'meta.json').read_bytes(),
                            journal=journal.read_bytes())
            self.assertNotEqual(captured['old'], captured['candidate'])
            self.assertEqual(captured['current_contents'], b'current\n')
            self.assertEqual(captured['candidate_contents'], b'original\n')
            native_move(current, candidate, **kwargs)

        def fail_fsync(fd):
            if 'slot' in captured:
                info = os.fstat(fd)
                for temporary in captured['slot'].glob('.meta.json.*'):
                    if lifecycle.identity(temporary) == [info.st_dev, info.st_ino]:
                        self.assertEqual(journal.read_bytes(), captured['journal'])
                        faults.append(boundary)
                        raise OSError(errno.ENOSPC, 'recovery metadata full')
            return real_fsync(fd)

        def interrupt_replace(source, destination):
            real_replace(source, destination)
            if 'slot' in captured and destination == captured['slot'] / 'meta.json':
                self.assertEqual(journal.read_bytes(), captured['journal'])
                faults.append(boundary)
                raise KeyboardInterrupt('recovery metadata published')

        fault = (patch.object(lifecycle.os, 'fsync', side_effect=fail_fsync)
                 if boundary == 'fsync' else
                 patch.object(lifecycle.os, 'replace', side_effect=interrupt_replace))
        with patch.object(_scan, 'move', side_effect=exchange) as move:
            # Keep the fault active through rollback's automatic reconciliation retry.
            with fault:
                with self.assertRaises(OSError if boundary == 'fsync' else KeyboardInterrupt) as raised:
                    self.store.rollback(self.workspace, snapshot, quiescent=True)
                if boundary == 'fsync':
                    self.assertEqual(raised.exception.errno, errno.ENOSPC)
                self.assertEqual(faults, [boundary, boundary])
                slot = captured['slot']
                intent = json.loads(captured['intent'])
                self.assertEqual(json.loads(captured['journal']), intent)
                self.assertEqual(intent['backend'], 'folder')
                self.assertEqual(intent['outcome'], 'intent')
                self.assertEqual(intent['id'], slot.name)
                self.assertEqual(intent['recovery'], slot.name)
                self.assertEqual(intent['workspace'], self.workspace)
                self.assertEqual(intent['snapshot'], snapshot)
                self.assertEqual(intent['old'], captured['old'])
                self.assertEqual(intent['candidate'], captured['candidate'])
                completed = {**intent, 'outcome': 'exchanged'}
                self.assertEqual(journal.read_bytes(), captured['journal'])
                if boundary == 'fsync':
                    self.assertEqual((slot / 'meta.json').read_bytes(), captured['intent'])
                else:
                    self.assertEqual(read_json(slot / 'meta.json'), completed)
                self.assertEqual(lifecycle.identity(self.repo), captured['candidate'])
                self.assertEqual(lifecycle.identity(slot / 'repo'), captured['old'])
                self.assertEqual((self.repo / 'file').read_bytes(), captured['candidate_contents'])
                self.assertEqual((slot / 'repo/file').read_bytes(), captured['current_contents'])
                self.assertEqual(list((self.store.root / 'recovery').iterdir()), [slot])
                self.assertEqual(list((self.store.root / 'journals').iterdir()), [journal])
                move.assert_called_once_with(self.repo, slot / 'repo', exchange=True)
            self.store.enroll(self.workspace)
            move.assert_called_once_with(self.repo, slot / 'repo', exchange=True)
            self.assertEqual(read_json(slot / 'meta.json'), completed)
            self.assertEqual(list((self.store.root / 'journals').iterdir()), [])
            self.assertEqual(lifecycle.identity(self.repo), captured['candidate'])
            self.assertEqual(lifecycle.identity(slot / 'repo'), captured['old'])
            self.assertEqual((self.repo / 'file').read_bytes(), captured['candidate_contents'])
            self.assertEqual((slot / 'repo/file').read_bytes(), captured['current_contents'])
            self.assertEqual(list((self.store.root / 'recovery').iterdir()), [slot])

    def test_missing_or_changed_identity_blocks_reconciliation(self):
        snapshot = self.snapshot()
        replace = lifecycle.replace_json
        def fail(path, record):
            if path.name == 'meta.json' and path.parent.parent.name == 'recovery':
                raise OSError('metadata failure')
            return replace(path, record)
        with patch.object(lifecycle, 'replace_json', side_effect=fail):
            with self.assertRaises(OSError):
                self.store.rollback(self.workspace, snapshot, quiescent=True)
        self.repo.rename(self.path / 'retained-repo')
        self.repo.mkdir()
        with self.assertRaisesRegex(StallionError, 'Uncertain rollback'):
            self.store.enroll(self.workspace)
        self.assertTrue((self.path / 'retained-repo/file').exists())
        self.assertTrue(list((self.store.root / 'journals').iterdir()))

    def test_clone_and_exchange_failures_preserve_both_sources(self):
        snapshot = self.snapshot()
        (self.repo / 'file').write_text('current\n')
        for operation in ('clone', 'exchange'):
            with self.subTest(operation=operation):
                target, attribute = (core, 'clone_tree') if operation == 'clone' else (_scan, 'move')
                with patch.object(target, attribute, side_effect=OSError(errno.ENOSPC, 'full')):
                    with self.assertRaises(OSError):
                        self.store.rollback(self.workspace, snapshot, quiescent=True)
                self.assertEqual((self.repo / 'file').read_text(), 'current\n')
                saved = self.store.root / 'snapshots' / snapshot / 'repo/file'
                self.assertEqual(saved.read_text(), 'original\n')
                # Incomplete recovery is explicit retained data, never an automatic retry target.
                for slot in list((self.store.root / 'recovery').iterdir()):
                    self.store.purge('recovery', slot.name, yes=True)

    def test_cleanup_is_opt_in_and_protected_from_gc(self):
        self.assertFalse(self.store.cleanup(apply=True)['enabled'])
        self.stale()
        self.assertEqual(self.store.cleanup()['would_retire'], [self.workspace])
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [self.workspace])
        trash = self.store.root / 'trash' / self.workspace
        self.assertTrue((trash / 'repo/file').exists())
        self.assertEqual(self.store.gc(older_than=0, yes=True), [])
        self.assertTrue(trash.exists())
        self.store.move(self.workspace, restore=True)
        self.assertEqual(read_json(self.store._state(self.workspace))['status'], 'open')
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])

    def test_protected_restore_keeps_marker_until_active_location_is_synced(self):
        self.stale()
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [self.workspace])
        root = self.store.root
        trash = root / 'trash' / self.workspace
        protection = root / 'protected' / f'{self.workspace}.json'
        marker = protection.read_bytes()
        original = lifecycle.identity(trash)
        contents = (trash / 'repo/file').read_bytes()
        failed = OSError(errno.EIO, 'restore collection failed to sync')
        sync = core.sync_directory

        def fail_sync(directory):
            if directory == self.path.parent:
                raise failed
            sync(directory)

        with patch.object(core, 'sync_directory', side_effect=fail_sync):
            error = None
            try:
                self.store.move(self.workspace, restore=True)
            except StallionError as reported:
                error = reported
            self.assertTrue(protection.exists(), 'restore cleared protection before syncing the active location')
            self.assertEqual(protection.read_bytes(), marker)
            self.assertIn(str(self.path), str(error))
            self.assertFalse(trash.exists())
            self.assertEqual(lifecycle.identity(self.path), original)
            self.assertEqual((self.repo / 'file').read_bytes(), contents)
            with self.assertRaisesRegex(StallionError, 'restore collection failed to sync'):
                Store(root).enroll(self.workspace)
            self.assertEqual(protection.read_bytes(), marker)

        self.path.rename(trash)  # Model the old namespace after interrupted synchronization.
        self.assertEqual(Store(root).gc(older_than=0), [])
        self.assertEqual(lifecycle.identity(trash), original)
        events = []

        def record_sync(directory):
            events.append((directory, protection.exists()))
            sync(directory)

        with patch.object(core, 'sync_directory', side_effect=record_sync):
            Store(root).move(self.workspace, restore=True)
        self.assertEqual(events, [(root / 'workspaces', True), (root / 'trash', True),
                                  (root / 'lifecycle', True), (root / 'protected', False)])
        self.assertFalse(protection.exists())
        self.assertEqual(lifecycle.identity(self.path), original)
        self.assertEqual((self.repo / 'file').read_bytes(), contents)
        self.assertEqual(read_json(self.store._state(self.workspace))['status'], 'open')

    def test_cleanup_skips_open_unknown_clock_corrupt_identity_and_mounts(self):
        state = self.stale()
        cases = ({'status': 'open'}, {'status': 'unknown'}, {'generation': 'old'}, {'enrolled': False},
                 {'closed_at': time.time() + 86400}, {'closed_at': float('nan')},
                 {'closed_at': float('inf')}, {'object': [0, 0]}, {'payload': [0, 0]})
        for changes in cases:
            with self.subTest(changes=changes):
                self.store._state(self.workspace).write_text(json.dumps({'format': 1, **state, **changes}))
                self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        self.store._state(self.workspace).write_text('{broken')
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        lifecycle.replace_json(self.store._state(self.workspace), state)
        with patch.object(_scan, 'mounts', return_value=[{'path': str(self.repo / 'nested')} ]):
            self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        with self.store._lease(self.workspace):
            self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        self.store._state(self.workspace).unlink()
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        self.assertTrue(self.repo.exists())

    def test_retirement_rename_interrupt_already_has_protection(self):
        self.stale()
        native_move = _scan.move
        def interrupted(*args, **kwargs):
            native_move(*args, **kwargs)
            raise KeyboardInterrupt()
        with patch.object(_scan, 'move', side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.store.cleanup(apply=True)
        self.assertEqual(self.store.gc(older_than=0, yes=True), [])
        self.assertTrue((self.store.root / 'trash' / self.workspace / 'repo/file').exists())

    def test_retirement_protection_sync_failure_stops_before_move(self):
        self.stale()
        protection = self.store.root / 'protected' / f'{self.workspace}.json'
        sync_directory = core.sync_directory

        def fail_publication(directory):
            if protection.exists():
                raise OSError('protection sync failed')
            sync_directory(directory)

        with patch.object(core, 'sync_directory', side_effect=fail_publication) as sync:
            with patch.object(_scan, 'move') as move:
                result = self.store.cleanup(apply=True)
        self.assertEqual(result['retired'], [])
        self.assertEqual(result['skipped'], [{'id': self.workspace, 'reason': 'protection sync failed'}])
        self.assertEqual([call.args for call in sync.call_args_list], [(protection.parent,)] * 2)
        move.assert_not_called()
        self.assertEqual((self.repo / 'file').read_text(), 'original\n')
        self.assertTrue(protection.exists())
        self.assertFalse((self.store.root / 'trash' / self.workspace).exists())

    def test_retirement_syncs_protection_before_move_and_collections_before_success(self):
        self.stale()
        events = []
        sync = core.sync_directory
        move = _scan.move

        def record_sync(path):
            sync(path)
            events.append(('sync', path))

        def record_move(source, destination):
            self.assertEqual(events, [('sync', self.store.root / 'protected')] * 2)
            move(source, destination)
            events.append(('move', source, destination))

        with patch.object(core, 'sync_directory', side_effect=record_sync):
            with patch.object(_scan, 'move', side_effect=record_move):
                result = self.store.cleanup(apply=True)
        trash = self.store.root / 'trash' / self.workspace
        self.assertEqual(result['retired'], [self.workspace])
        self.assertEqual(events, [('sync', self.store.root / 'protected'),
                                  ('sync', self.store.root / 'protected'),
                                  ('move', self.path, trash),
                                  ('sync', self.store.root / 'workspaces'),
                                  ('sync', self.store.root / 'trash')])
        self.assertEqual(self.store.gc(older_than=0, yes=True), [])
        self.assertEqual((trash / 'repo/file').read_text(), 'original\n')

    def test_retirement_collection_sync_failure_keeps_protected_restorable_trash(self):
        for failed_collection in ('workspaces', 'trash'):
            with self.subTest(collection=failed_collection):
                self.stale()
                sync = core.sync_directory

                def fail_sync(path):
                    if path == self.store.root / failed_collection:
                        raise OSError('collection sync failed')
                    sync(path)

                with patch.object(core, 'sync_directory', side_effect=fail_sync):
                    result = self.store.cleanup(apply=True)
                self.assertEqual(result['retired'], [])
                self.assertEqual(result['skipped'], [{'id': self.workspace, 'reason': 'collection sync failed'}])
                self.assertFalse(self.path.exists())
                self.assertTrue((self.store.root / 'protected' / f'{self.workspace}.json').exists())
                self.assertEqual(self.store.gc(older_than=0, yes=True), [])
                trash = self.store.root / 'trash' / self.workspace
                self.assertEqual((trash / 'repo/file').read_text(), 'original\n')
                self.store.move(self.workspace, restore=True)
                self.assertEqual((self.repo / 'file').read_text(), 'original\n')
                self.assertEqual(read_json(self.store._state(self.workspace))['status'], 'open')

    def test_failed_retirement_rename_preserves_current_and_protection(self):
        self.stale()
        with patch.object(_scan, 'move', side_effect=OSError('rename failed')):
            self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        self.assertTrue(self.repo.exists())
        self.assertTrue((self.store.root / 'protected' / f'{self.workspace}.json').exists())
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        self.store.enroll(self.workspace)
        self.assertFalse((self.store.root / 'protected' / f'{self.workspace}.json').exists())
        self.assertTrue(self.repo.exists())

    def test_command_completion_or_released_lease_never_closes(self):
        self.stale()
        result = self.store.run(self.workspace, [sys.executable, '-c', 'raise SystemExit(7)'])
        self.assertEqual(result['returncode'], 7)
        self.assertEqual(read_json(self.store._state(self.workspace))['status'], 'open')
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        with self.store._lease(self.workspace):
            pass
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])

    def test_retention_limit_stops_without_eviction(self):
        snapshot = self.snapshot()
        with patch.object(lifecycle, 'RETENTION_COUNT', 1):
            with self.assertRaisesRegex(StallionError, 'retention limit'):
                self.snapshot()
        self.assertEqual(self.store.snapshots(self.workspace)[0]['id'], snapshot)
        self.assertTrue(self.repo.exists())

    def test_image_snapshot_git_lock_preserves_prior_mount_state(self):
        from stallionfs import images
        image = self.path / 'workspace.sparseimage'
        image.write_bytes(b'original image')
        image.chmod(0o600)
        point = self.path / 'volume'
        point.mkdir(mode=0o700)
        repo = point / 'repo'
        self.repo.rename(repo)
        (repo / '.git' / 'index.lock').touch()
        lifecycle.replace_json(self.path / 'meta.json', {**self.meta, 'backend': 'image'})
        for attached in (None, {'mountpoint': str(point)}):
            with self.subTest(attached=attached is not None), \
                    patch.object(images, 'mounted', return_value=attached), \
                    patch.object(images, 'detach') as detach, \
                    patch.object(self.store, '_mount', return_value={'path': str(repo)}) as mount:
                with self.assertRaisesRegex(StallionError, 'without active Git locks'):
                    self.store.snapshot(self.workspace, name='locked')
                if attached is None:
                    mount.assert_called_once()
                    detach.assert_called_once_with(image, point)
                else:
                    mount.assert_not_called()
                    detach.assert_not_called()
                self.assertEqual(self.store.snapshots(self.workspace), [])

    def test_image_capture_uses_detach_flush_clone_and_preserves_remount_failure(self):
        from stallionfs import images
        import shutil
        image = self.path / 'workspace.sparseimage'
        image.write_bytes(b'original image')
        image.chmod(0o600)
        (self.path / 'volume').mkdir(mode=0o700)
        lifecycle.replace_json(self.path / 'meta.json', {**self.meta, 'backend': 'image'})
        attached = {'mountpoint': str(self.path / 'volume'), 'device': '/dev/disk999'}
        calls = []
        def clone(source, target):
            calls.append('clone')
            shutil.copy2(source, target)
        with patch.object(images, 'mounted', return_value=attached), \
             patch.object(images, 'detach', side_effect=lambda *args: calls.append('detach')), \
             patch.object(images, 'flush', side_effect=lambda *args: calls.append('flush')), \
             patch.object(images, 'clone', side_effect=clone), \
             patch.object(self.store, '_mount'), patch.object(self.store, '_standalone_git'):
            snapshot = self.store.snapshot(self.workspace)['id']
            self.assertEqual(calls, ['detach', 'flush', 'clone'])
            image.write_bytes(b'current image')
            with patch.object(self.store, '_mount', side_effect=OSError('remount failed')):
                with self.assertRaisesRegex(OSError, 'remount failed'):
                    self.store.rollback(self.workspace, snapshot)
        self.assertEqual(image.read_bytes(), b'original image')
        slot = next((self.store.root / 'recovery').iterdir())
        self.assertEqual((slot / 'workspace.sparseimage').read_bytes(), b'current image')
        self.assertEqual((self.store.root / 'snapshots' / snapshot / 'workspace.sparseimage').read_bytes(), b'original image')

    def test_image_unknown_busy_and_flush_failure_never_close_or_clone(self):
        from stallionfs import images
        image = self.path / 'workspace.sparseimage'
        image.write_bytes(b'keep image')
        image.chmod(0o600)
        (self.path / 'volume').mkdir(mode=0o700)
        lifecycle.replace_json(self.path / 'meta.json', {**self.meta, 'backend': 'image'})
        for failure in ('mounted', 'detach', 'flush'):
            with self.subTest(failure=failure), \
                 patch.object(images, 'mounted', return_value=None), \
                 patch.object(images, 'detach'), patch.object(images, 'flush'), \
                 patch.object(images, 'clone') as clone, \
                 patch.object(images, failure, side_effect=StallionError('unavailable')), \
                 patch.object(self.store, '_mount', return_value={'path': str(self.repo)}), \
                 patch.object(self.store, '_standalone_git'):
                with self.assertRaises(StallionError):
                    self.store.close(self.workspace, quiescent=True)
                self.assertEqual(read_json(self.store._state(self.workspace))['status'], 'open')
                with self.assertRaises(StallionError):
                    self.store.snapshot(self.workspace)
                clone.assert_not_called()
                self.assertEqual(image.read_bytes(), b'keep image')

    def test_closed_image_flush_rejects_attachment_or_changed_identity(self):
        from stallionfs import images
        image = self.base / 'closed.sparseimage'
        image.write_bytes(b'keep image')
        image.chmod(0o600)
        with patch.object(images, 'mounted', return_value={'device': '/dev/disk999'}), \
             patch.object(images.fcntl, 'fcntl') as flush:
            with self.assertRaises(StallionError):
                images.flush(image)
            flush.assert_not_called()
        def changed(*args):
            image.rename(self.base / 'retained.sparseimage')
            image.write_bytes(b'replacement')
        with patch.object(images, 'mounted', return_value=None), \
             patch.object(images.fcntl, 'fcntl', side_effect=changed):
            with self.assertRaisesRegex(StallionError, 'changed while flushing'):
                images.flush(image)
        self.assertEqual((self.base / 'retained.sparseimage').read_bytes(), b'keep image')

    def test_remove_detaches_image_before_scanning_its_mount_directory(self):
        from stallionfs import images
        image = self.path / 'workspace.sparseimage'
        image.write_bytes(b'keep image')
        point = self.path / 'volume'
        point.mkdir(mode=0o700)
        events = point / '.fseventsd'
        events.mkdir()
        lifecycle.replace_json(self.path / 'meta.json', {**self.meta, 'backend': 'image'})
        target = self.store.root / 'trash' / self.workspace
        scandir = os.scandir

        def scan(path):
            if path == str(events):
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
            return scandir(path)

        with patch.object(core.os, 'scandir', side_effect=scan):
            with patch.object(images, 'detach', side_effect=StallionError('image is busy')) as detach:
                with self.assertRaisesRegex(StallionError, 'image is busy'):
                    self.store.move(self.workspace)
                detach.assert_called_once_with(image, point)
            self.assertEqual([item['id'] for item in self.store.list()], [self.workspace])
            self.assertFalse(target.exists())
            self.assertEqual(image.read_bytes(), b'keep image')
            self.assertTrue(events.is_dir())

            with patch.object(images, 'detach', side_effect=lambda *_: events.rmdir()) as detach:
                result = self.store.move(self.workspace)
                detach.assert_called_once_with(image, point)
            self.assertEqual(self.store.list(), [])
            self.assertEqual([item['id'] for item in self.store.list('trash')], [self.workspace])
            self.assertEqual(Path(result['path']), target / image.name)
            self.assertEqual(Path(result['path']).read_bytes(), b'keep image')

    def test_external_git_storage_and_config_references_are_rejected(self):
        gitdir = self.repo / '.git'
        cases = ('alternates', 'include', 'commondir', 'worktrees')
        for case in cases:
            with self.subTest(case=case):
                if case == 'include':
                    git(self.repo, 'config', '--local', 'include.path', str(self.base / 'external-config'))
                else:
                    target = gitdir / {'alternates': 'objects/info/alternates', 'commondir': 'commondir', 'worktrees': 'worktrees'}[case]
                    target.write_text(str(self.base / 'external'))
                with self.assertRaisesRegex(StallionError, 'standalone Git|external worktree'):
                    self.snapshot()
                if case == 'include':
                    git(self.repo, 'config', '--local', '--unset', 'include.path')
                else:
                    target.unlink()
        gitdir.rename(self.base / 'external-git')
        gitdir.write_text(f'gitdir: {self.base / "external-git"}\n')
        with self.assertRaisesRegex(StallionError, 'standalone Git'):
            self.snapshot()
        self.assertTrue((self.base / 'external-git' / 'HEAD').exists())
        self.assertEqual(self.store.snapshots(self.workspace), [])

    def test_git_validation_rejects_unreadable_subtrees(self):
        def unreadable(*args, **kwargs):
            kwargs['onerror'](PermissionError('unreadable Git metadata'))
            return iter(())
        with patch.object(core.os, 'walk', side_effect=unreadable):
            with self.assertRaisesRegex(PermissionError, 'unreadable Git metadata'):
                self.store._standalone_git(self.repo)
        self.assertTrue((self.repo / '.git/HEAD').exists())
        self.assertEqual(self.store.snapshots(self.workspace), [])

    def test_abandoned_process_lease_does_not_imply_closed(self):
        self.stale()
        script = """import os, sys
from stallionfs.core import Store
store = Store(sys.argv[1])
with store._lease(sys.argv[2]):
    path, meta = store.object('workspaces', sys.argv[2])
    store._open(sys.argv[2], path, meta)
    os._exit(17)
"""
        child = subprocess.run([sys.executable, '-c', script, str(self.store.root), self.workspace])
        self.assertEqual(child.returncode, 17)
        with self.store._lease(self.workspace):
            pass
        self.assertEqual(read_json(self.store._state(self.workspace))['status'], 'open')
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [])

    def test_large_sparse_payload_has_no_logical_size_quota(self):
        large = self.repo / 'large'
        with large.open('wb') as stream:
            stream.truncate(80 * 1024 ** 3)
        snapshot = self.snapshot()
        with large.open('r+b') as stream:
            stream.write(b'changed')
        self.store.rollback(self.workspace, snapshot, quiescent=True)
        self.assertEqual(large.stat().st_size, 80 * 1024 ** 3)
        with large.open('rb') as stream:
            self.assertEqual(stream.read(7), b'\0' * 7)

    def test_uncertain_protection_survives_gc_and_restore(self):
        self.store.move(self.workspace)
        protection = self.store.root / 'protected' / f'{self.workspace}.json'
        protection.write_text('{incomplete')
        self.assertEqual(self.store.gc(older_than=0, yes=True), [])
        state = self.store._state(self.workspace).read_bytes()
        for operation in (lambda: self.store.move(self.workspace, restore=True),
                          lambda: self.store.purge('trash', self.workspace, yes=True)):
            with self.assertRaisesRegex(StallionError, 'Invalid metadata'):
                operation()
            self.assertEqual(protection.read_text(), '{incomplete')
            self.assertEqual(self.store._state(self.workspace).read_bytes(), state)
            self.assertEqual((self.store.root / 'trash' / self.workspace / 'repo/file').read_text(), 'original\n')

    def test_purge_honors_use_lease_and_unknown_rollback_journal(self):
        self.store.move(self.workspace)
        with self.store._lease(self.workspace):
            with self.assertRaisesRegex(StallionError, 'managed use'):
                self.store.purge('trash', self.workspace, yes=True)
        journal = self.store.root / 'journals' / ('b' * 32 + '.json')
        for entry in (journal, journal.with_name(f'.{journal.name}.unknown')):
            with self.subTest(entry=entry.name):
                entry.write_text('{incomplete')
                with self.assertRaisesRegex(StallionError, 'pending rollback'):
                    self.store.purge('trash', self.workspace, yes=True)
                self.assertEqual(entry.read_text(), '{incomplete')
                self.assertTrue((self.store.root / 'trash' / self.workspace / 'repo/file').exists())
                entry.unlink()

    def test_interrupted_purge_keeps_partial_deletion_out_of_snapshots(self):
        first, second = self.snapshot(), self.snapshot()
        def interrupted(path, **kwargs):
            (path / 'meta.json').unlink()
            raise KeyboardInterrupt()
        with patch.object(core, 'remove_tree', side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt) as raised:
                self.store.purge('snapshots', first, yes=True)
        self.assertEqual([item['id'] for item in self.store.snapshots(self.workspace)], [second])
        stage = next((self.store.root / 'staging').iterdir())
        self.assertEqual((stage / 'expired/repo/file').read_text(), 'original\n')
        self.assertTrue(any(str(stage) in note for note in raised.exception.__notes__))

    def test_protected_purge_retains_marker_until_relocation_is_durable(self):
        self.stale()
        self.assertEqual(self.store.cleanup(apply=True)['retired'], [self.workspace])
        trash = self.store.root / 'trash' / self.workspace
        protection = self.store.root / 'protected' / f'{self.workspace}.json'
        marker = protection.read_bytes()
        original = lifecycle.identity(trash)
        rename = Path.rename

        def refuse_rename(source, destination):
            if source == trash:
                raise OSError(errno.EIO, 'fixture purge rename failed')
            return rename(source, destination)

        with patch.object(Path, 'rename', refuse_rename), \
                patch.object(core, 'remove_tree', side_effect=AssertionError('delete before relocation')):
            with self.assertRaisesRegex(OSError, 'fixture purge rename failed'):
                self.store.purge('trash', self.workspace, yes=True)
        self.assertEqual(lifecycle.identity(trash), original)
        self.assertEqual((trash / 'repo/file').read_text(), 'original\n')
        self.assertTrue(protection.is_file(), 'failed relocation discarded trash protection')
        self.assertEqual(protection.read_bytes(), marker)
        self.assertEqual(self.store.gc(older_than=0), [])

        sync = core.sync_directory
        staging = self.store.root / 'staging'

        def refuse_stage_sync(directory):
            if directory.parent == staging:
                self.assertEqual(protection.read_bytes(), marker)
                raise OSError(errno.EIO, 'fixture purge staging sync failed')
            return sync(directory)

        with patch.object(core, 'sync_directory', side_effect=refuse_stage_sync), \
                patch.object(core, 'remove_tree', side_effect=AssertionError('delete before durable relocation')):
            with self.assertRaisesRegex(OSError, 'fixture purge staging sync failed'):
                self.store.purge('trash', self.workspace, yes=True)
        self.assertFalse(trash.exists())
        retained, = staging.glob('*/expired')
        self.assertEqual(lifecycle.identity(retained), original)
        self.assertEqual((retained / 'repo/file').read_text(), 'original\n')
        self.assertEqual(protection.read_bytes(), marker)
        self.assertEqual(self.store.gc(older_than=0), [])

    def test_interrupted_protected_purge_does_not_orphan_protection(self):
        self.stale()
        self.store.cleanup(apply=True)
        protection = self.store.root / 'protected' / f'{self.workspace}.json'
        self.assertTrue(protection.exists())
        with patch.object(core, 'remove_tree', side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                self.store.purge('trash', self.workspace, yes=True)
        self.assertFalse(protection.exists())
        self.assertFalse((self.store.root / 'trash' / self.workspace).exists())
        stage = next((self.store.root / 'staging').iterdir())
        self.assertEqual((stage / 'expired/repo/file').read_text(), 'original\n')

    def test_cli_snapshot_run_and_cleanup_controls(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from stallionfs.__main__ import main
        subprocess.run([sys.executable, '-c', 'import stallionfs.lifecycle; from stallionfs.core import Store'], check=True)
        def command(*args):
            output = StringIO()
            with redirect_stdout(output):
                status = main(['--root', str(self.store.root), '--json', *args])
            return status, json.loads(output.getvalue())
        status, snapshot = command('snapshot', self.workspace, '--quiescent')
        self.assertEqual(status, 0)
        self.assertEqual(command('snapshots', self.workspace)[1][0]['id'], snapshot['id'])
        status, result = command('run', self.workspace, '--', sys.executable, '-c', 'raise SystemExit(9)')
        self.assertEqual(status, 9)
        self.assertEqual(result['returncode'], 9)
        self.assertFalse(command('cleanup')[1]['enabled'])
        self.assertTrue(command('cleanup', '--enable')[1]['enabled'])
        self.assertEqual(command('cleanup', '--apply')[1]['retired'], [])
        self.assertFalse(command('cleanup', '--disable')[1]['enabled'])

    def test_cli_run_reports_signaled_child_as_shell_status(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from stallionfs.__main__ import main
        output = StringIO()
        with redirect_stdout(output):
            status = main(['--root', str(self.store.root), '--json', 'run', self.workspace, '--',
                           sys.executable, '-c', 'import os, signal; os.kill(os.getpid(), signal.SIGTERM)'])
        self.assertEqual(status, 128 + signal.SIGTERM)
        self.assertEqual(json.loads(output.getvalue())['returncode'], -signal.SIGTERM)

    def test_snapshot_metadata_failure_retains_unpublished_clone(self):
        original = core.write_json
        def fail(path, record):
            if path.name == 'meta.json' and path.parent.parent.name == 'staging':
                raise OSError(errno.ENOSPC, 'snapshot metadata failed')
            return original(path, record)
        with patch.object(core, 'write_json', side_effect=fail):
            with self.assertRaises(OSError):
                self.snapshot()
        self.assertEqual(self.store.snapshots(self.workspace), [])
        stage = next((self.store.root / 'staging').iterdir())
        self.assertEqual((stage / 'repo/file').read_text(), 'original\n')
        self.assertEqual((self.repo / 'file').read_text(), 'original\n')

    def test_maintenance_skips_held_store_lock(self):
        self.stale()
        with core.lock(self.store.root / '.lock'):
            self.assertIsNone(self.store.opportunistic_cleanup())
        self.assertTrue(self.repo.exists())

    def arm_session(self):
        self.store.enroll(self.workspace)
        self.store.cleanup_config(enabled=True)
        state = read_json(self.store._state(self.workspace))
        state['auto_retire'] = {'generation': state['generation']}
        lifecycle.replace_json(self.store._state(self.workspace), state)
        return state

    def wait_for(self, predicate, description):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.01)
        self.fail(f'Timed out waiting for owned fixture: {description}')

    def lease_is_free(self):
        try:
            with self.store._lease(self.workspace):
                return True
        except StallionError:
            return False

    def writer_script(self):
        script = self.base / 'owned-writer.py'
        script.write_text("""import os, pathlib, sys, time
ready, release, done, output = map(pathlib.Path, sys.argv[1:])
fd = int(os.environ['STALLIONFS_LEASE_FD'])
os.fstat(fd)
ready.write_text(str(os.getpid()))
deadline = time.monotonic() + 15
while not release.exists() and time.monotonic() < deadline:
    time.sleep(0.01)
output.write_text('writer finished')
os.close(fd)
done.write_text('done')
""")
        return script

    def test_run_passes_the_managed_lease_without_enabling_retirement(self):
        self.store.enroll(self.workspace)
        self.store.cleanup_config(enabled=True)
        command = ['fixture-command']
        lease = self.store.root / 'locks' / f'use-{self.workspace}'
        for auto_retire in (False, True):
            with self.subTest(auto_retire=auto_retire):
                inherited = []

                def child(argv, *, cwd, stdout, **options):
                    self.assertEqual((argv, cwd, stdout), (command, str(self.repo), None))
                    self.assertIn('pass_fds', options)
                    descriptor, = options['pass_fds']
                    self.assertTrue(os.path.samestat(os.fstat(descriptor), lease.stat()))
                    if auto_retire:
                        environment = options['env']
                        self.assertEqual(environment['STALLIONFS_LEASE_FD'], str(descriptor))
                        self.assertEqual(environment['STALLIONFS_LEASE_GENERATION'],
                                         read_json(self.store._state(self.workspace))['generation'])
                    else:
                        self.assertNotIn('env', options)
                    inherited.append(os.dup(descriptor))
                    return subprocess.CompletedProcess(argv, 7)

                try:
                    with patch.object(lifecycle.subprocess, 'run', side_effect=child) as launch:
                        self.assertEqual(self.store.run(self.workspace, command, auto_retire=auto_retire),
                                         {'workspace': self.workspace, 'returncode': 7})
                    launch.assert_called_once()
                    self.assertFalse(self.lease_is_free())
                    state = read_json(self.store._state(self.workspace))
                    self.assertEqual(state['status'], 'open')
                    if auto_retire:
                        self.assertEqual(state['auto_retire'], {'generation': state['generation']})
                    else:
                        self.assertNotIn('auto_retire', state)
                finally:
                    for descriptor in inherited:
                        os.close(descriptor)
                self.assertTrue(self.lease_is_free())

    def test_killed_ordinary_run_wrapper_leaves_writer_lease_held(self):
        snapshot = self.snapshot()
        payload = self.repo / 'file'
        payload.write_text('live edit\n')
        closed = self.stale()
        cli = [sys.executable, '-m', 'stallionfs', '--root', str(self.store.root)]
        cleanup_commands = ((('cleanup',), 'would_retire'), (('cleanup', '--apply'), 'retired'))

        def command(*args, status=0):
            result = subprocess.run([*cli, '--json', *args], capture_output=True, text=True, timeout=8)
            self.assertEqual(result.returncode, status, result.stderr or result.stdout)
            return json.loads(result.stderr if status else result.stdout)

        self.assertEqual(command('cleanup')['would_retire'], [self.workspace])
        state_path = self.store._state(self.workspace)
        identities = (lifecycle.identity(self.path), lifecycle.identity(self.repo))
        ready = self.base / 'writer-ready'
        writer = """import pathlib, sys
pathlib.Path(sys.argv[1]).touch()
if sys.stdin.buffer.read(1) == b'W':
    pathlib.Path('file').write_text('writer finished\\n')
"""
        release = None
        wrapper = subprocess.Popen([*cli, 'run', self.workspace, '--', sys.executable, '-c', writer, str(ready)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.wait_for(ready.exists, 'ordinary run writer readiness')
            opened = state_path.read_bytes()
            state = json.loads(opened)
            self.assertEqual(state['status'], 'open')
            self.assertIs(state['enrolled'], True)
            self.assertNotEqual(state['generation'], closed['generation'])
            self.assertNotIn('closed_at', state)
            self.assertNotIn('auto_retire', state)
            wrapper.kill()
            self.assertEqual(wrapper.wait(timeout=5), -signal.SIGKILL)
            self.assertFalse(self.lease_is_free())

            managed_use = f'Workspace is in managed use: {self.workspace}'
            for args, key in cleanup_commands:
                result = command(*args)
                self.assertEqual(result[key], [])
                self.assertEqual(result['skipped'], [{'id': self.workspace, 'reason': managed_use}])

            for args in (('close', self.workspace, '--quiescent'), ('remove', self.workspace),
                         ('rollback', self.workspace, snapshot, '--quiescent')):
                self.assertEqual(command(*args, status=1)['error'], managed_use, args[0])
            self.assertEqual(state_path.read_bytes(), opened)
            self.assertEqual((lifecycle.identity(self.path), lifecycle.identity(self.repo)), identities)
            self.assertEqual(payload.read_text(), 'live edit\n')
            for name in ('journals', 'recovery', 'trash', 'protected'):
                self.assertEqual(list((self.store.root / name).iterdir()), [])
            release = b'W'
        finally:
            # The surviving writer inherits stdin. EOF on failure cancels its write.
            with wrapper.stdin, wrapper.stdout, wrapper.stderr:
                try:
                    _, errors = wrapper.communicate(input=release, timeout=8)
                except subprocess.TimeoutExpired:
                    if wrapper.poll() is None:
                        wrapper.kill()
                    wrapper.communicate(timeout=8)
                    raise
            self.wait_for(self.lease_is_free, 'ordinary run writer lease release')

        self.assertEqual(payload.read_text(), 'writer finished\n', errors)
        for args, key in cleanup_commands:
            result = command(*args)
            self.assertEqual(result[key], [])
            self.assertEqual(result['skipped'], [])
        self.assertEqual(state_path.read_bytes(), opened)
        rolled_back = command('rollback', self.workspace, snapshot, '--quiescent')
        previous = self.store.root / 'recovery' / rolled_back['recovery'] / 'repo'
        self.assertEqual(lifecycle.identity(previous), identities[1])
        self.assertEqual((previous / 'file').read_text(), 'writer finished\n')
        self.assertEqual(payload.read_text(), 'original\n')

    def test_auto_retire_normal_and_nonzero_exit_observe_exact_session(self):
        self.store.enroll(self.workspace)
        self.store.cleanup_config(enabled=True)
        generations = []
        for status in (0, 9):
            command = [sys.executable, '-c',
                       "import os; os.fstat(int(os.environ['STALLIONFS_LEASE_FD'])); "
                       f"assert len(os.environ['STALLIONFS_LEASE_GENERATION']) == 32; raise SystemExit({status})"]
            result = self.store.run(self.workspace, command, auto_retire=True)
            self.assertEqual(result['returncode'], status)
            state = read_json(self.store._state(self.workspace))
            self.assertEqual(state['status'], 'open')
            self.assertEqual(state['auto_retire']['generation'], state['generation'])
            self.assertTrue(lifecycle.finite_time(state['auto_retire']['idle_since']))
            generations.append(state['generation'])
        self.assertNotEqual(*generations)

    def test_auto_retire_parent_close_does_not_unlock_inherited_child(self):
        self.store.enroll(self.workspace)
        self.store.cleanup_config(enabled=True)
        ready, release, done = (self.base / name for name in ('ready', 'release', 'done'))
        writer = self.writer_script()
        launcher = self.base / 'owned-launcher.py'
        launcher.write_text("""import os, pathlib, subprocess, sys, time
fd = int(os.environ['STALLIONFS_LEASE_FD'])
subprocess.Popen([sys.executable, *sys.argv[1:]], pass_fds=(fd,))
deadline = time.monotonic() + 8
while not pathlib.Path(sys.argv[2]).exists() and time.monotonic() < deadline:
    time.sleep(0.01)
raise SystemExit(3)
""")
        try:
            result = self.store.run(self.workspace, [sys.executable, str(launcher), str(writer), str(ready),
                                    str(release), str(done), str(self.repo / 'child-write')], auto_retire=True)
            self.assertEqual(result['returncode'], 3)
            self.assertTrue(ready.exists())
            self.assertFalse(self.lease_is_free())
            self.assertNotIn('idle_since', read_json(self.store._state(self.workspace))['auto_retire'])
            self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
            release.touch()
            self.wait_for(done.exists, 'child completion')
            self.wait_for(self.lease_is_free, 'inherited lease release')
            before = time.time()
            self.store.cleanup(apply=True)
            state = read_json(self.store._state(self.workspace))
            self.assertGreaterEqual(state['auto_retire']['idle_since'], before)
            self.assertEqual((self.repo / 'child-write').read_text(), 'writer finished')
        finally:
            release.touch()
            self.wait_for(self.lease_is_free, 'owned child shutdown')

    def test_killed_wrapper_and_exited_child_leave_grandchild_lease_held(self):
        self.store.enroll(self.workspace)
        self.store.cleanup_config(enabled=True)
        ready, release, done, child_release, child_done = (
            self.base / name for name in ('grand-ready', 'grand-release', 'grand-done', 'child-release', 'child-done'))
        writer = self.writer_script()
        agent = self.base / 'owned-agent.py'
        agent.write_text("""import os, pathlib, subprocess, sys, time
fd = int(os.environ['STALLIONFS_LEASE_FD'])
subprocess.Popen([sys.executable, *sys.argv[1:6]], pass_fds=(fd,))
deadline = time.monotonic() + 15
while not pathlib.Path(sys.argv[6]).exists() and time.monotonic() < deadline:
    time.sleep(0.01)
os.close(fd)
pathlib.Path(sys.argv[7]).write_text('child finished')
""")
        wrapper_code = "from stallionfs.core import Store; import sys; Store(sys.argv[1]).run(sys.argv[2], sys.argv[3:], auto_retire=True)"
        wrapper = subprocess.Popen([sys.executable, '-c', wrapper_code, str(self.store.root), self.workspace,
                                    sys.executable, str(agent), str(writer), str(ready), str(release), str(done),
                                    str(self.repo / 'grandchild-write'), str(child_release), str(child_done)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            self.wait_for(ready.exists, 'FD-retaining grandchild')
            wrapper.kill()
            self.assertEqual(wrapper.wait(timeout=5), -9)
            child_release.touch()
            self.wait_for(child_done.exists, 'intermediate child exit')
            self.assertFalse(self.lease_is_free())
            original = self.store._state(self.workspace).read_bytes()
            self.assertEqual(self.store.cleanup()['would_retire'], [])
            self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
            self.assertEqual(self.store._state(self.workspace).read_bytes(), original)
            release.touch()
            self.wait_for(done.exists, 'grandchild completion')
            self.wait_for(self.lease_is_free, 'last inherited descriptor close')
            self.store.cleanup()
            self.assertEqual(self.store._state(self.workspace).read_bytes(), original)
            before = time.time()
            self.store.cleanup(apply=True)
            state = read_json(self.store._state(self.workspace))
            self.assertGreaterEqual(state['auto_retire']['idle_since'], before)
            state['auto_retire']['idle_since'] -= lifecycle.STALE_SECONDS + 1
            lifecycle.replace_json(self.store._state(self.workspace), state)
            self.assertEqual(self.store.cleanup()['would_retire'], [self.workspace])
            self.assertEqual(self.store.cleanup(apply=True)['retired'], [self.workspace])
            trash = self.store.root / 'trash' / self.workspace
            self.assertEqual(self.store.gc(older_than=0, yes=True), [])
            self.assertTrue((trash / 'repo/grandchild-write').exists())
            self.store.move(self.workspace, restore=True)
            restored = read_json(self.store._state(self.workspace))
            self.assertNotEqual(restored['generation'], state['generation'])
            self.assertNotIn('auto_retire', restored)
            self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
        finally:
            child_release.touch()
            release.touch()
            if wrapper.poll() is None:
                wrapper.terminate()
                wrapper.wait(timeout=5)
            self.wait_for(self.lease_is_free, 'owned grandchild shutdown')
            wrapper.stderr.close()

    def test_auto_retire_generation_race_and_ordinary_reopen(self):
        old = self.arm_session()
        new = self.arm_session()
        original = self.store._state(self.workspace).read_bytes()
        self.store._observe_idle(self.workspace, old['generation'])
        self.assertEqual(self.store._state(self.workspace).read_bytes(), original)
        self.store._observe_idle(self.workspace, new['generation'])
        state = read_json(self.store._state(self.workspace))
        since = state['auto_retire']['idle_since']
        self.store.cleanup(apply=True)
        self.assertEqual(read_json(self.store._state(self.workspace))['auto_retire']['idle_since'], since)
        self.store.mount(self.workspace)
        self.assertNotIn('auto_retire', read_json(self.store._state(self.workspace)))
        self.store._observe_idle(self.workspace, new['generation'])
        self.assertNotIn('auto_retire', read_json(self.store._state(self.workspace)))

    def test_auto_retire_preview_and_pending_journal_never_write(self):
        state = self.arm_session()
        original = self.store._state(self.workspace).read_bytes()
        policy = (self.store.root / 'cleanup.json').read_bytes()
        self.store.cleanup()
        self.assertEqual(self.store._state(self.workspace).read_bytes(), original)
        self.assertEqual((self.store.root / 'cleanup.json').read_bytes(), policy)
        journal = self.store.root / 'journals' / f'{self.workspace}.json'
        journal.write_text('{unresolved')
        with patch.object(self.store, '_reconcile', side_effect=AssertionError('cleanup must not reconcile')):
            for apply in (False, True):
                self.assertEqual(len(self.store.cleanup(apply=apply)['skipped']), 1)
            self.store._observe_idle(self.workspace, state['generation'])
        self.assertEqual(self.store._state(self.workspace).read_bytes(), original)
        self.assertEqual(journal.read_text(), '{unresolved')
        self.assertEqual((self.store.root / 'cleanup.json').read_bytes(), policy)

    def test_auto_retire_malformed_disabled_future_and_changed_states_stay_ineligible(self):
        state = self.arm_session()
        changes = [
            {'auto_retire': None}, {'auto_retire': True}, {'auto_retire': {'generation': 'b' * 32}},
            {'auto_retire': {'generation': state['generation'], 'idle_since': None}},
            {'auto_retire': {'generation': state['generation'], 'idle_since': float('nan')}},
            {'auto_retire': {'generation': state['generation'], 'idle_since': 10 ** 400}},
            {'auto_retire': {'generation': state['generation'], 'idle_since': time.time() + 100}},
            {'generation': 12345678901234567890123456789012}, {'enrolled': False},
            {'object': [0, 0]}, {'payload': [0, 0]}, {'status': 'unknown'}]
        for change in changes:
            with self.subTest(change=change):
                self.store._state(self.workspace).write_text(json.dumps({**state, **change}))
                original = self.store._state(self.workspace).read_bytes()
                self.assertEqual(self.store.cleanup(apply=True)['retired'], [])
                self.assertEqual(self.store._state(self.workspace).read_bytes(), original)
        lifecycle.replace_json(self.store._state(self.workspace), state)
        self.store.cleanup_config(enabled=False)
        self.store._observe_idle(self.workspace, state['generation'])
        self.assertNotIn('idle_since', read_json(self.store._state(self.workspace))['auto_retire'])
        self.assertFalse(self.store.cleanup(apply=True)['enabled'])

    def test_auto_retire_rejects_policy_enrollment_and_images_before_launch(self):
        state = self.arm_session()
        original = self.store._state(self.workspace).read_bytes()
        self.store.cleanup_config(enabled=False)
        with patch.object(lifecycle.subprocess, 'run') as launch, patch.object(self.store, '_mount') as mount:
            with self.assertRaisesRegex(StallionError, 'Enable cleanup'):
                self.store.run(self.workspace, ['unused'], auto_retire=True)
            lifecycle.replace_json(self.store.root / 'cleanup.json', {'enabled': True, 'cursor': 123})
            with self.assertRaisesRegex(StallionError, 'Invalid cleanup'):
                self.store.run(self.workspace, ['unused'], auto_retire=True)
            lifecycle.replace_json(self.store.root / 'cleanup.json', {'enabled': True})
            lifecycle.replace_json(self.store._state(self.workspace), {**state, 'enrolled': False})
            with self.assertRaisesRegex(StallionError, 'enrollment'):
                self.store.run(self.workspace, ['unused'], auto_retire=True)
            lifecycle.replace_json(self.store._state(self.workspace), state)
            image = self.path / 'workspace.sparseimage'
            image.write_bytes(b'owned fixture only')
            image.chmod(0o600)
            (self.path / 'volume').mkdir(mode=0o700)
            lifecycle.replace_json(self.path / 'meta.json', {**self.meta, 'backend': 'image'})
            with self.assertRaisesRegex(StallionError, 'folder workspaces only'):
                self.store.run(self.workspace, ['unused'], auto_retire=True)
            launch.assert_not_called()
            mount.assert_not_called()
        self.assertEqual(self.store._state(self.workspace).read_bytes(), original)

    def test_cleanup_cursor_visits_later_ids_despite_busy_and_ineligible_entries(self):
        self.store.cleanup_config(enabled=True)
        ids = [f'{number:032x}' for number in range(1, 12)]
        for value in ids:
            path = self.store.root / 'workspaces' / value
            path.mkdir(mode=0o700)
            (path / 'repo').mkdir()
            meta = {**self.meta, 'id': value}
            write_json(path / 'meta.json', meta)
            self.store._open(value, path, meta, enrolled=True)
        target = ids[-1]
        state = read_json(self.store._state(target))
        state.update(status='closed', closed_at=time.time() - lifecycle.STALE_SECONDS - 1)
        lifecycle.replace_json(self.store._state(target), state)
        cursor_before = self.store.cleanup_config().get('cursor')
        self.assertEqual(self.store.cleanup()['would_retire'], [target])
        self.assertEqual(self.store.cleanup_config().get('cursor'), cursor_before)
        with contextlib.ExitStack() as leases:
            for value in ids[:9]:
                leases.enter_context(self.store._lease(value))
            first = self.store.opportunistic_cleanup()
            self.assertEqual(first['retired'], [])
            self.assertEqual(len(first['skipped']), 8)
            self.assertEqual(self.store.cleanup_config()['cursor'], ids[7])
            self.assertEqual(self.store.opportunistic_cleanup()['retired'], [target])
        self.assertFalse((self.store.root / 'workspaces' / target).exists())
        lifecycle.replace_json(self.store.root / 'cleanup.json', {'enabled': True, 'cursor': target})
        self.store.opportunistic_cleanup()
        self.assertEqual(self.store.cleanup_config()['cursor'], ids[6])
        self.assertNotIn('cursor', first)

    def test_cleanup_cursor_compare_preserves_concurrent_policy_and_settings(self):
        first, second = '1' * 32, '2' * 32
        lifecycle.replace_json(self.store.root / 'cleanup.json', {'enabled': True, 'custom': 'keep'})
        self.store._advance_cursor(None, first)
        self.store._advance_cursor(None, second)
        self.assertEqual(self.store.cleanup_config()['cursor'], first)
        self.store.cleanup_config(enabled=False)
        self.store._advance_cursor(first, second)
        policy = self.store.cleanup_config()
        self.assertFalse(policy['enabled'])
        self.assertEqual(policy['cursor'], first)
        self.assertEqual(policy['custom'], 'keep')

    def test_cleanup_disable_between_items_stops_observation_and_retirement(self):
        self.arm_session()
        later = ['b' * 32, 'c' * 32]
        originals = {}
        for value in later:
            path = self.store.root / 'workspaces' / value
            path.mkdir(mode=0o700)
            (path / 'repo').mkdir()
            meta = {**self.meta, 'id': value}
            write_json(path / 'meta.json', meta)
            state = self.store._open(value, path, meta, enrolled=True)
            state['auto_retire'] = {'generation': state['generation']}
            if value == later[-1]:
                state['auto_retire']['idle_since'] = time.time() - lifecycle.STALE_SECONDS - 1
            lifecycle.replace_json(self.store._state(value), state)
            originals[value] = self.store._state(value).read_bytes()
        lock = core.lock
        disabled = False

        @contextlib.contextmanager
        def disable_after_item(path, **kwargs):
            nonlocal disabled
            with lock(path, **kwargs):
                yield
            if path == self.store.root / '.lock' and kwargs.get('shared') and not disabled:
                disabled = True
                self.assertTrue(self.lease_is_free())
                self.store.cleanup_config(enabled=False)

        with patch.object(core, 'lock', disable_after_item):
            result = self.store.cleanup(apply=True, limit=8)
        self.assertTrue(disabled)
        self.assertFalse(result['enabled'])
        self.assertEqual(result['retired'], [])
        self.assertIn('idle_since', read_json(self.store._state(self.workspace))['auto_retire'])
        for value in later:
            self.assertEqual(self.store._state(value).read_bytes(), originals[value])
            self.assertTrue((self.store.root / 'workspaces' / value).exists())
            self.assertFalse((self.store.root / 'protected' / f'{value}.json').exists())
        self.assertNotIn('cursor', self.store.cleanup_config())

    def test_cleanup_policy_lock_covers_item_and_disabled_observer_skips_use_lease(self):
        state = self.arm_session()
        eligible = self.store._eligible
        checked = []

        def protected_item(*args, **kwargs):
            with self.assertRaises(BlockingIOError):
                with core.lock(self.store.root / '.lock', blocking=False):
                    self.fail('Policy change must wait for the active item')
            checked.append(args[0])
            return eligible(*args, **kwargs)

        with patch.object(self.store, '_eligible', side_effect=protected_item):
            self.store._observe_idle(self.workspace, state['generation'])
            self.store.cleanup(apply=True)
        self.assertEqual(checked, [self.workspace, self.workspace])
        self.assertTrue(self.lease_is_free())
        self.store.cleanup_config(enabled=False)
        original = self.store._state(self.workspace).read_bytes()
        with patch.object(self.store, '_workspace_lock', side_effect=AssertionError('Disabled observer must stop before the use lease')):
            self.store._observe_idle(self.workspace, state['generation'])
        self.assertEqual(self.store._state(self.workspace).read_bytes(), original)
        self.store.cleanup_config(enabled=True)
        with core.lock(self.store.root / '.lock'):
            self.store._observe_idle(self.workspace, state['generation'])
        self.assertEqual(self.store._state(self.workspace).read_bytes(), original)

    def test_create_only_json_remains_create_only(self):
        path = self.base / 'marker.json'
        write_json(path, {'value': 'original'})
        with self.assertRaises(FileExistsError):
            write_json(path, {'value': 'replacement'})
        self.assertEqual(read_json(path)['value'], 'original')


class TrashFailureTests(unittest.TestCase):
    def setUp(self):
        base = tempfile.TemporaryDirectory()
        self.addCleanup(base.cleanup)
        self.store = Store(Path(base.name) / 'store')
        self.workspace = 'a' * 32
        self.path = self.store.root / 'workspaces' / self.workspace
        self.trash = self.store.root / 'trash' / self.workspace
        self.path.mkdir(mode=0o700)
        (self.path / 'repo').mkdir(mode=0o700)
        (self.path / 'repo/file').write_bytes(b'uncommitted work')
        write_json(self.path / 'meta.json', {'id': self.workspace, 'commit': 'a' * 40})
        old = time.time() - 7 * 86400
        os.utime(self.path, (old, old))

    def test_interruption_after_remove_does_not_expose_old_age_to_gc(self):
        original = lifecycle.identity(self.path)
        rename = Path.rename

        def interrupted(source, destination):
            result = rename(source, destination)
            if destination == self.trash:
                raise KeyboardInterrupt('remove rename completed')
            return result

        with patch.object(Path, 'rename', interrupted), self.assertRaises(KeyboardInterrupt):
            self.store.move(self.workspace)
        restarted = Store(self.store.root)
        self.assertFalse(self.path.exists())
        self.assertEqual(lifecycle.identity(self.trash), original)
        self.assertEqual(restarted.gc(), [])
        self.assertEqual(restarted.gc(yes=True), [])
        restarted.move(self.workspace, restore=True)
        self.assertEqual(lifecycle.identity(self.path), original)
        self.assertEqual((self.path / 'repo/file').read_bytes(), b'uncommitted work')

    def test_trash_age_enospc_leaves_workspace_in_place_for_retry(self):
        original = lifecycle.identity(self.path)
        with patch.object(core.os, 'utime', side_effect=OSError(errno.ENOSPC, 'full')), \
                self.assertRaises(OSError) as failed:
            self.store.move(self.workspace)
        self.assertEqual(failed.exception.errno, errno.ENOSPC)
        self.assertFalse(self.trash.exists())
        self.assertEqual(lifecycle.identity(self.path), original)
        self.store.move(self.workspace)
        self.assertEqual(self.store.gc(), [])
        self.assertEqual(lifecycle.identity(self.trash), original)
        self.assertEqual((self.trash / 'repo/file').read_bytes(), b'uncommitted work')

    def test_move_needs_no_second_lifecycle_write_after_publication(self):
        state_path = self.store._state(self.workspace)
        protection = self.store.root / 'protected' / f'{self.workspace}.json'
        replace = os.replace
        for restore, destination in ((False, self.trash), (True, self.path)):
            with self.subTest(restore=restore):
                if restore:
                    write_json(protection, {'id': self.workspace, 'object': lifecycle.identity(self.trash),
                                            'generation': read_json(state_path)['generation']})

                def disk_full_after_rename(source, target):
                    if target == state_path and destination.exists():
                        raise OSError(errno.ENOSPC, 'full after publication')
                    return replace(source, target)

                with patch.object(lifecycle.os, 'replace', side_effect=disk_full_after_rename):
                    self.store.move(self.workspace, restore=restore)
                state = read_json(state_path)
                self.assertEqual(state['status'], 'open')
                self.assertEqual(state['object'], lifecycle.identity(destination))
                self.assertEqual(state['payload'], lifecycle.identity(destination / 'repo'))
                self.assertEqual((destination / 'repo/file').read_bytes(), b'uncommitted work')
                self.assertFalse(protection.exists())

    def test_dangling_lifecycle_link_blocks_remove_without_overwriting_evidence(self):
        state = self.store._state(self.workspace)
        state.symlink_to('missing.json')
        with self.assertRaisesRegex(StallionError, 'Missing or unsafe metadata'):
            self.store.move(self.workspace)
        self.assertEqual(os.readlink(state), 'missing.json')
        self.assertFalse(self.trash.exists())
        self.assertEqual((self.path / 'repo/file').read_bytes(), b'uncommitted work')


if __name__ == '__main__':
    unittest.main()
