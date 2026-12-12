"""Persistence probe contract on temporary directories with a synthetic mount row."""
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1] / 'tools'), *sys.path]):
    import fskit_persistence_probe as probe


class PersistenceProbe(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Path(temporary.name).resolve()
        self.workspace = '1' * 32
        self.trial = '2' * 32
        self.repo = self.store / 'workspaces' / self.workspace / 'volume/repo'
        self.repo.mkdir(parents=True)
        self.a = self.repo / probe.NAMES['A']
        self.b = self.repo / probe.NAMES['B']
        self.mount = dict(path=str(self.repo.parent), filesystem='stallionfs',
                          fsid=[-42, 7], flags=0, owner=os.getuid(), readonly=False,
                          ignore_ownership=False, device='synthetic')
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.repo)

    def observe(self, fd):
        self.assertTrue(os.path.samestat(os.fstat(fd), self.repo.stat()))
        return dict(self.mount, fsid=tuple(self.mount['fsid']))

    def phase(self, phase, *, trial=None, witness=None, observe=None):
        return probe.probe(str(self.store), self.workspace, trial or self.trial, phase,
                           self.mount if witness is None else witness, observe or self.observe)

    def test_stages_and_fresh_mount_receipts(self):
        with self.assertRaises(FileNotFoundError):
            self.phase('create-b')
        first = self.phase('create-a')
        self.assertEqual(first['absent'], [self.b.name])
        self.assertEqual(set(first['files']), {'A'})
        self.assertFalse(self.b.exists())
        stale = dict(self.mount)
        self.mount['fsid'] = [-43, 7]
        with self.assertRaises(ValueError):
            self.phase('verify-a', witness=stale)
        checked = self.phase('verify-a')
        self.assertEqual(checked['files'], first['files'])
        self.assertEqual(checked['mount'], self.mount)
        self.assertFalse(self.b.exists())
        second = self.phase('create-b')
        self.assertEqual(second['absent'], [])
        with self.assertRaises(ValueError):
            self.phase('verify-a')
        final = self.phase('verify-b')
        self.assertEqual(final['tag'], probe.TAG)
        self.assertEqual((final['workspace'], final['trial'], final['phase']),
                         (self.workspace, self.trial, 'verify-b'))
        self.assertEqual(final['files'], second['files'])
        for key, path in [('A', self.a), ('B', self.b)]:
            expected = f'stallionfs-persistence-v1 {self.workspace} {self.trial} {key}\n'.encode()
            self.assertEqual(path.read_bytes(), expected)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(final['files'][key], dict(name=path.name, length=len(expected),
                             sha256=hashlib.sha256(expected).hexdigest()))
        # Model the post-rollback namespace on a fresh mount.
        self.b.rename(self.store / 'retained-b')
        self.mount['fsid'] = [-44, 7]
        restored = self.phase('verify-a')
        self.assertEqual(restored['files'], first['files'])
        self.assertEqual(restored['absent'], [self.b.name])
        self.assertEqual(restored['mount'], self.mount)

    def test_duplicate_mount_field_refused_before_creation(self):
        conflicting = '{"fsid":[1,2],' + json.dumps(self.mount)[1:]
        argv = ['probe', str(self.store), self.workspace, self.trial, 'create-a', conflicting]
        with patch.object(sys, 'argv', argv), \
             patch.object(probe, 'packaged_observer', return_value=self.observe) as observer, \
             patch.object(sys, 'stdout', new_callable=io.StringIO) as output:
            with self.assertRaisesRegex(ValueError, 'Duplicate field'):
                probe.main()
            observer.assert_not_called()
            self.assertEqual(output.getvalue(), '')
        self.assertEqual(list(self.repo.iterdir()), [])

    def test_mount_and_permission_refusals_precede_creation(self):
        for field, value in [('filesystem', 'apfs'), ('fsid', (8, 3)), ('device', 'other'),
                             ('flags', 4), ('path', str(self.store)), ('readonly', True),
                             ('ignore_ownership', True), ('owner', os.getuid() + 1)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.phase('create-a', observe=lambda fd: dict(self.observe(fd), **{field: value}))
            self.assertFalse(self.a.exists())
        for change in [dict(filesystem='apfs'), dict(readonly=True), dict(ignore_ownership=True),
                       dict(owner=os.getuid() + 1), dict(path=str(self.store))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.phase('create-a', witness=dict(self.mount, **change),
                           observe=lambda fd: dict(self.observe(fd), **change))
        with patch.object(probe.os, 'access', return_value=False), self.assertRaises(ValueError):
            self.phase('create-a')
        self.assertFalse(self.a.exists())

    def test_wrong_cwd_and_physical_repo_refused_before_payload(self):
        os.chdir(self.store)
        with self.assertRaises(ValueError):
            self.phase('create-a')
        with patch.object(probe.os, 'getcwd', return_value=str(self.repo)), self.assertRaises(ValueError):
            self.phase('create-a')
        self.assertFalse(self.a.exists())
        self.assertFalse((self.store / self.a.name).exists())

    def test_exclusive_names_symlinks_and_hardlinks(self):
        self.b.symlink_to('missing')
        with self.assertRaises(ValueError):
            self.phase('create-a')
        self.assertFalse(self.a.exists())
        self.b.unlink()
        self.a.symlink_to('missing')
        with self.assertRaises(FileExistsError):
            self.phase('create-a')
        with self.assertRaises(ValueError):
            self.phase('verify-a')
        self.assertFalse((self.repo / 'missing').exists())
        self.a.unlink()
        self.phase('create-a')
        original = self.a.read_bytes()
        with self.assertRaises(FileExistsError):
            self.phase('create-a')
        self.b.symlink_to(self.a.name)
        with self.assertRaises(FileExistsError):
            self.phase('create-b')
        self.assertEqual(self.a.read_bytes(), original)
        self.b.unlink()
        os.link(self.a, self.repo / 'alias')
        with self.assertRaises(ValueError):
            self.phase('create-b')
        self.assertFalse(self.b.exists())

    def test_wrong_trial_and_content_stop_before_adding_b(self):
        self.phase('create-a')
        with self.assertRaises(ValueError):
            self.phase('create-b', trial='3' * 32)
        original = self.a.read_bytes()
        for bad in (original[:-1], original + b'!', b'x' * len(original)):
            self.a.write_bytes(bad)
            with self.assertRaises(ValueError):
                self.phase('create-b')
            self.assertFalse(self.b.exists())
        self.a.write_bytes(original)
        self.phase('create-b')
        self.b.write_bytes(self.b.read_bytes() + b'z')
        with self.assertRaises(ValueError):
            self.phase('verify-b')

    def test_absence_requires_enoent(self):
        real_stat = os.stat

        def denied(path, *args, **kwargs):
            if path == self.b.name:
                raise PermissionError(errno.EACCES, 'refused')
            return real_stat(path, *args, **kwargs)

        with patch.object(probe.os, 'stat', side_effect=denied), self.assertRaises(PermissionError):
            self.phase('create-a')
        self.assertFalse(self.a.exists())

    def test_short_reads_and_writes(self):
        real_write, real_read = os.write, os.read
        with patch.object(probe.os, 'write', side_effect=lambda fd, data: real_write(fd, data[:3])), \
             patch.object(probe.os, 'read', side_effect=lambda fd, count: real_read(fd, min(count, 2))):
            self.phase('create-a')
        self.phase('verify-a')

    def test_zero_write_and_fsync_failures_retain_files(self):
        with patch.object(probe.os, 'write', return_value=0), self.assertRaises(ValueError):
            self.phase('create-a')
        self.assertEqual(self.a.read_bytes(), b'')
        self.a.unlink()
        with patch.object(probe.os, 'fsync', side_effect=OSError(errno.EIO, 'sync failed')), \
             self.assertRaises(OSError):
            self.phase('create-a')
        self.assertGreater(self.a.stat().st_size, 0)
        self.assertFalse(self.b.exists())

    def test_changed_mount_before_b_creation(self):
        self.phase('create-a')
        observations = iter([self.mount, dict(self.mount, fsid=[12, 7])])
        with self.assertRaises(ValueError):
            self.phase('create-b', observe=lambda fd: next(observations))
        self.assertFalse(self.b.exists())

    def test_unadmitted_interpreter_refused_without_importing_runtime(self):
        with patch.object(sys, 'executable', '/synthetic/python'), self.assertRaises(SystemExit):
            probe.check_interpreter()

    def test_close_failure_suppresses_child_receipt(self):
        real_close = os.close
        for phase, failing in [('create-a', self.a), ('verify-a', self.a), ('verify-a', self.repo)]:
            failed = []

            def close(fd):
                fail = not failed and os.path.samestat(os.fstat(fd), failing.stat())
                real_close(fd)
                if fail:
                    failed.append(True)
                    raise OSError(errno.EIO, 'close failed')

            argv = ['probe', str(self.store), self.workspace, self.trial, phase,
                    json.dumps(self.mount)]
            with self.subTest(phase=phase, failing=failing.name), patch.object(sys, 'argv', argv), \
                 patch.object(probe, 'packaged_observer', return_value=self.observe), \
                 patch.object(probe.os, 'close', side_effect=close), \
                 patch.object(sys, 'stdout', new_callable=io.StringIO) as output:
                with self.assertRaises(OSError):
                    probe.main()
                self.assertTrue(failed)
                self.assertEqual(output.getvalue(), '')
                self.assertTrue(self.a.is_file())
                self.assertFalse(self.b.exists())
        self.phase('verify-a')


if __name__ == '__main__':
    unittest.main()
