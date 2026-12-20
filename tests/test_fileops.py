"""Focused file-operation regression checks.

Optional: STALLIONFS_TEST_IMAGES=1 enables a disposable APFS mount test.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import pwd
import shlex
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from unittest.mock import patch

from stallionfs import _scan, images
from stallionfs.core import run
if __package__:
    from .image_failure_diagnostics import failure_scope
else:
    from image_failure_diagnostics import failure_scope


def descriptors():
    found = set()
    for fd in range(1024):
        try:
            fcntl.fcntl(fd, fcntl.F_GETFD)
            found.add(fd)
        except OSError:
            pass
    return found


def compile_native_faults(base):
    tests = Path(__file__).resolve().parent
    source = tests.parent / 'stallionfs'
    object_file, executable = base / 'tree.o', base / 'native-faults'
    common = [*shlex.split(os.environ.get('CC', 'cc')), '-O2', '-g', '-Wall', '-Wextra', '-Werror',
              '-pthread', '-I', str(source), *shlex.split(os.environ.get('CFLAGS', ''))]
    replacements = ['openat', 'close', 'fstat', 'fstatat', 'fclonefileat', 'fcopyfile', 'unlinkat',
                    'pthread_create', 'pthread_join', 'acl_size', 'acl_copy_ext', 'acl_get_fd_np',
                    'acl_valid', 'acl_get_entry', 'lseek', 'fgetxattr', 'malloc', 'free']
    subprocess.run([*common, *(f'-D{name}=stallion_test_{name}' for name in replacements),
                    '-c', str(source / '_tree.c'), '-o', str(object_file)], check=True, timeout=30)
    subprocess.run([*common, str(tests / 'native_faults.c'), str(object_file), '-o', str(executable)],
                   check=True, timeout=30)
    return executable


class FileOperations(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix='stallionfs-fileops-')).resolve()
        self.images = {}
        self.retain = False

    def tearDown(self):
        for image, point in self.images.items():
            if self.retain:
                try:
                    image.lstat()
                except FileNotFoundError:
                    continue  # A failed build may not have created the backing file.
            with failure_scope(self.base, image, mountpoint=point, stage='cleanup'):
                if images.mounted(image) is not None:
                    raise RuntimeError(f'Attached image; retaining {self.base}')
        if self.retain:
            return
        if any(Path(m['path']).is_relative_to(self.base) for m in _scan.mounts()):
            raise RuntimeError(f'Unexpected mounted volume; retaining {self.base}')
        for parent, directories, _ in os.walk(self.base, followlinks=False):
            os.chmod(parent, 0o700)
        shutil.rmtree(self.base)

    def fixture(self, name='source'):
        source = self.base / name
        source.mkdir()
        for i in range(8):
            directory = source / f'directory-{i}'
            directory.mkdir()
            for j in range(3):
                (directory / f'file-{j}').write_bytes(bytes([j]) * 73)
        (source / 'dangling').symlink_to('missing')
        (source / 'outside').symlink_to(self.base / 'external')
        (source / 'space \n café 🐎').write_bytes(b'names are bytes')
        return source

    def test_clone_files_links_exclusive_destination_and_isolation(self):
        source = self.fixture()
        external = self.base / 'external'
        external.write_bytes(b'outside stays untouched')
        perf = str(Path(__file__).parent / 'perf')
        sys.path.insert(0, perf)
        self.addCleanup(sys.path.remove, perf)
        import native_correctness as checks
        external_before = checks.snapshot(external)
        requested = 1_700_000_000_987_654_321
        for name in ('dangling', 'outside'):
            link = source / name
            os.utime(link, ns=(1_600_000_000_000_000_000, requested), follow_symlinks=False)
            self.assertEqual(link.lstat().st_mtime_ns, requested)
        self.assertTrue(checks.verify_source(external_before, checks.snapshot(external))['unchanged'])
        original = source / 'directory-0/file-0'
        os.link(original, source / 'hardlink')
        before = checks.snapshot(source)
        for name in ('dangling', 'outside'):
            self.assertEqual(before['entries'][name]['mtime_ns'], requested)
        for jobs in (1, 4):
            with self.subTest(jobs=jobs):
                target = self.base / f'copy-{jobs}'
                _scan.clone(source, target, jobs=jobs)
                report = checks.verify_clone(before, checks.snapshot(target))
                self.assertTrue(report['strict_equal'], report)
                self.assertTrue(report['independent_clone'], report)
                self.assertIs(report['sparse_preserved'], True, report)
                for name in ('dangling', 'outside'):
                    self.assertEqual((target / name).lstat().st_mtime_ns, requested)
                    self.assertEqual(os.readlink(os.fsencode(target / name)), os.readlink(os.fsencode(source / name)))
                self.assertTrue(checks.verify_source(before, checks.snapshot(source))['unchanged'])
                self.assertTrue(checks.verify_source(external_before, checks.snapshot(external))['unchanged'])
                self.assertEqual(_scan.scan(target), _scan.scan(source))
                self.assertEqual(os.readlink(target / 'outside'), str(external))
                self.assertEqual(os.readlink(target / 'dangling'), 'missing')
                with self.assertRaises(FileExistsError):
                    _scan.clone(source, target, jobs=jobs)
                (target / 'directory-0/file-0').write_bytes(b'changed')
                self.assertEqual(original.read_bytes(), b'\0' * 73)
                self.assertEqual((target / 'hardlink').read_bytes(), b'changed')
                self.assertEqual((target / 'hardlink').stat().st_ino, (target / 'directory-0/file-0').stat().st_ino)
                self.assertNotEqual((target / 'hardlink').stat().st_ino, original.stat().st_ino)
                self.assertEqual(external.read_bytes(), b'outside stays untouched')
        for source_name in ('directory-0/file-0', 'dangling', 'outside'):
            source_path = source / source_name
            expected = checks.snapshot(source_path)
            if source_path.is_symlink():
                self.assertEqual(expected['entries']['']['mtime_ns'], requested)
            for jobs in (1, 4):
                target = self.base / f'single-{Path(source_name).name}-{jobs}'
                _scan.clone(source_path, target, jobs=jobs)
                report = checks.verify_clone(expected, checks.snapshot(target))
                self.assertTrue(report['strict_equal'], report)
                self.assertTrue(report['independent_clone'], report)
                if target.is_symlink():
                    self.assertEqual(target.lstat().st_mtime_ns, requested)
                    self.assertEqual(os.readlink(os.fsencode(target)), os.readlink(os.fsencode(source_path)))
                else:
                    self.assertEqual(target.read_bytes(), original.read_bytes())
                self.assertTrue(checks.verify_source(before, checks.snapshot(source))['unchanged'])
                self.assertTrue(checks.verify_source(external_before, checks.snapshot(external))['unchanged'])
        with self.assertRaises(OSError):
            _scan.clone(source, source / 'recursive')
        self.assertFalse((source / 'recursive').exists())
        os.mkfifo(source / 'unsupported')
        with self.assertRaises(OSError) as raised:
            _scan.clone(source, self.base / 'special')
        self.assertEqual(raised.exception.errno, errno.ENOTSUP)

    def test_directory_clone_checks_parent_mode_and_acl(self):
        source = self.base / 'source'; source.mkdir()
        (source / 'file').write_bytes(b'original')
        parent = self.base / 'parent'; parent.mkdir(mode=0o700)
        user = pwd.getpwuid(os.getuid()).pw_name
        mutation = 'add_file,add_subdirectory,delete_child'
        cases = [('shared', 0o777, None, False),
                 ('sticky', 0o1777, None, True),
                 ('deny', 0o700, 'group:everyone deny delete_child', True),
                 ('current-user', 0o700, f'user:{user} allow {mutation}', True),
                 ('other-principal', 0o700, f'group:everyone allow {mutation}', False)]
        try:
            for name, mode, acl, allowed in cases:
                with self.subTest(parent=name):
                    run(['/bin/chmod', '-N', parent])
                    parent.chmod(mode)
                    if acl: run(['/bin/chmod', '+a', acl, parent])
                    target = parent / name
                    if allowed:
                        _scan.clone(source, target)
                        self.assertEqual((target / 'file').read_bytes(), b'original')
                    else:
                        with self.assertRaises(PermissionError): _scan.clone(source, target)
                        self.assertFalse(target.exists())
                    if name == 'shared':
                        _scan.clone(source / 'file', parent / 'leaf')
                        self.assertEqual((parent / 'leaf').read_bytes(), b'original')
        finally:
            run(['/bin/chmod', '-N', parent])
            parent.chmod(0o700)

    def test_remove_links_open_inodes_and_concurrent_calls(self):
        external = self.base / 'external'
        external.write_bytes(b'kept')
        roots = [self.fixture(f'source-{i}') for i in range(3)]
        os.link(external, roots[0] / 'hardlink')
        os.mkfifo(roots[0] / 'fifo')
        before = descriptors()
        with (roots[0] / 'directory-0/file-0').open('rb') as opened:
            with ThreadPoolExecutor(max_workers=3) as pool:
                list(pool.map(lambda path: _scan.delete(path, recursive=True), roots))
            self.assertEqual(opened.read(), b'\0' * 73)
            self.assertEqual(os.fstat(opened.fileno()).st_nlink, 0)
        self.assertEqual(descriptors(), before)
        self.assertTrue(all(not root.exists() for root in roots))
        self.assertEqual(external.read_bytes(), b'kept')
        self.assertEqual(external.stat().st_nlink, 1)
        alias = self.base / 'alias'
        alias.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(OSError): _scan.delete(str(alias) + '/', recursive=True)
        self.assertTrue(alias.is_symlink())
        _scan.delete(alias, recursive=True)
        self.assertFalse(alias.is_symlink())
        self.assertTrue(external.exists())
        for candidate in ('/', str(self.base) + '/.', str(self.base) + '/..'):
            with self.assertRaises(OSError): _scan.delete(candidate, recursive=True)
        with self.assertRaises(FileNotFoundError): _scan.delete(self.base / 'missing')
        _scan.delete(self.base / 'missing', missing_ok=True)
        with self.assertRaises(FileNotFoundError):
            _scan.delete(self.base / 'missing-parent/file', missing_ok=True)

    def test_move_no_clobber_replace_exchange_and_link_identity(self):
        a, b = self.base / 'a', self.base / 'b'
        a.write_bytes(b'a'); b.write_bytes(b'b')
        a_id, b_id = a.stat().st_ino, b.stat().st_ino
        with self.assertRaises(FileExistsError): _scan.move(a, b)
        self.assertEqual((a.read_bytes(), b.read_bytes()), (b'a', b'b'))
        _scan.move(a, b, exchange=True)
        self.assertEqual((a.stat().st_ino, b.stat().st_ino), (b_id, a_id))
        with self.assertRaises(ValueError): _scan.move(a, b, replace=True, exchange=True)
        _scan.move(a, b, replace=True)
        self.assertFalse(a.exists()); self.assertEqual(b.read_bytes(), b'b')
        alias = self.base / 'alias'; alias.symlink_to(b)
        moved = self.base / 'moved'
        _scan.move(alias, moved)
        self.assertTrue(moved.is_symlink()); self.assertEqual(b.read_bytes(), b'b')

    def test_errors_close_descriptors_and_invalid_jobs_do_not_mutate(self):
        source = self.fixture()
        denied = source / 'directory-0'
        denied.chmod(0)
        before = descriptors()
        try:
            for operation in (lambda p: _scan.delete(p, recursive=True), lambda p: _scan.clone(p, self.base / 'blocked')):
                with self.assertRaises(PermissionError): operation(source)
                self.assertEqual(descriptors(), before)
            with self.assertRaises(PermissionError): _scan.delete(source, recursive=True, missing_ok=True)
            self.assertEqual(descriptors(), before)
        finally:
            denied.chmod(0o700)
        def snapshot():
            return {str(path.relative_to(source)): (path.lstat().st_mode,
                    os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None)
                    for path in source.rglob('*')}
        expected = snapshot()
        for jobs in (0, 5, -1, 2**32 + 1, -(2**32) + 1, 2**64 + 1):
            for operation in (lambda: _scan.delete(source, recursive=True, jobs=jobs),
                              lambda: _scan.clone(source, self.base / 'invalid', jobs=jobs)):
                with self.subTest(jobs=jobs), self.assertRaises((ValueError, OverflowError)): operation()
                self.assertTrue(source.exists())
                self.assertEqual(snapshot(), expected)
                self.assertFalse((self.base / 'invalid').exists())

    def test_python_cli_commands_do_not_initialize_a_store(self):
        store = self.base / 'must-not-exist'
        def cli(*arguments):
            return subprocess.run([sys.executable, '-m', 'stallionfs', '--root', str(store), *map(str, arguments)],
                                  capture_output=True, text=True, timeout=15, cwd=self.base)
        source = self.base / 'file'; source.write_bytes(b'file')
        copy = self.base / 'copy'; moved = self.base / 'moved'
        for arguments in (('clone', source, copy), ('move', copy, moved), ('delete', moved), ('volumes',)):
            result = cli(*arguments)
            self.assertEqual(result.returncode, 0, result.stderr)
        (self.base / '--source').write_bytes(b'dash filename')
        result = cli('--json', 'clone', '--', '--source', '--destination')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {'source': '--source', 'destination': '--destination'})
        self.assertEqual((self.base / '--destination').read_bytes(), b'dash filename')
        self.assertFalse(store.exists())
        self.assertEqual(source.read_bytes(), b'file')

    def test_clone_preserves_cross_directory_regular_and_symlink_aliases(self):
        source = self.base / 'linked-source'; source.mkdir()
        for name in ('a', 'b', 'c'): (source/name).mkdir()
        (source/'a/file').write_bytes(b'original')
        (source/'a/link').symlink_to('absent-target')
        for directory in ('b', 'c'):
            for name in ('file', 'link'):
                os.link(source/'a'/name, source/directory/name, follow_symlinks=False)
        os.link(source/'a/file', self.base/'external-file')
        os.link(source/'a/link', self.base/'external-link', follow_symlinks=False)
        (source/'a').chmod(0o500)  # Destination metadata must be deferred until all aliases finish.
        for jobs in (1, 4):
            target = self.base / f'linked-copy-{jobs}'
            before_fds = descriptors()
            _scan.clone(source, target, jobs=jobs)
            self.assertEqual(descriptors(), before_fds)
            for name in ('file', 'link'):
                identities = {(target/directory/name).lstat().st_ino for directory in ('a', 'b', 'c')}
                self.assertEqual(len(identities), 1)
                self.assertNotIn((source/'a'/name).lstat().st_ino, identities)
                self.assertEqual((target/'a'/name).lstat().st_nlink, 3)
                self.assertEqual((source/'a'/name).lstat().st_nlink, 4)
            self.assertEqual((target/'a').stat().st_mode & 0o777, 0o500)
            self.assertEqual(os.readlink(target/'b/link'), 'absent-target')
            (target/'b/file').write_bytes(b'changed')
            self.assertEqual((target/'c/file').read_bytes(), b'changed')
            self.assertEqual((source/'a/file').read_bytes(), b'original')
            self.assertEqual((self.base/'external-file').read_bytes(), b'original')

    def test_external_hardlink_groups_do_not_retain_per_group_descriptors(self):
        script = r"""
import os, resource, sys
from pathlib import Path
from stallionfs import _scan
base = Path(sys.argv[1])
source, external = base/'many-source', base/'many-external'
source.mkdir(); external.mkdir(); (source/'aliases').mkdir()
for i in range(256):
    p = source/f'file-{i}'
    p.write_bytes(b'payload')
    os.link(p, external/p.name)
    if i % 32 == 0: os.link(p, source/'aliases'/p.name)
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(64, soft), hard))
for jobs in (1, 4):
    target = base/f'many-copy-{jobs}'
    _scan.clone(source, target, jobs=jobs)
    for i in range(256):
        p = target/f'file-{i}'
        assert p.read_bytes() == b'payload'
        assert p.stat().st_ino != (source/p.name).stat().st_ino
        if i % 32 == 0: assert p.stat().st_ino == (target/'aliases'/p.name).stat().st_ino
"""
        subprocess.run([sys.executable, '-c', script, str(self.base)], check=True, timeout=30)

    def test_hardlink_error_paths_restore_flags_and_release_descriptors(self):
        tests = Path(__file__).resolve().parent
        source = tests.parent / 'stallionfs'
        obj, exe = self.base/'hardlink-tree.o', self.base/'hardlink-faults'
        common = [*shlex.split(os.environ.get('CC', 'cc')), '-O2', '-g', '-Wall', '-Wextra', '-Werror',
                  '-pthread', '-I', str(source), *shlex.split(os.environ.get('CFLAGS', ''))]
        subprocess.run([*common, '-Dlinkat=stallion_test_linkat', '-Dfchflags=stallion_test_fchflags', '-Dfstat=stallion_test_fstat', '-Dopenat=stallion_test_openat', '-Dsetattrlistat=stallion_test_setattrlistat', '-Dfcopyfile=stallion_test_fcopyfile',
                        '-c', str(source/'_tree.c'), '-o', str(obj)], check=True, timeout=30)
        subprocess.run([*common, str(tests/'hardlink_faults.c'), str(obj), '-o', str(exe)], check=True, timeout=30)
        subprocess.run([str(exe), str(self.base)], check=True, timeout=30)

    def test_native_swaps_enospc_no_fallback_cancellation_and_fd_cleanup(self):
        executable = compile_native_faults(self.base)
        subprocess.run([str(executable), str(self.base)], check=True, timeout=30)

    @contextmanager
    def mounted_fixture(self, seed, image, point):
        self.images[image] = point
        try:
            with failure_scope(self.base, image, stage='preparation'):
                images.build(seed, image, 1)
        except BaseException:
            self.retain = True
            raise
        primary = None
        attached = False
        try:
            with failure_scope(self.base, image, mountpoint=point):
                repo = images.attach(image, point)
                attached = True
                yield repo
        except BaseException as error:
            primary = error
            self.retain = True
            raise
        finally:
            try:
                with failure_scope(self.base, image, mountpoint=point, stage='cleanup'):
                    state = images.mounted(image)
                    if state is not None:
                        if not attached or state['mountpoint'] not in (None, str(point)):
                            raise RuntimeError(f'Uncertain image attachment; retaining {self.base}')
                        images.detach(image, point)
                    if images.mounted(image) is not None:
                        raise RuntimeError(f'Retaining attached image {image}')
            except BaseException as cleanup:
                self.retain = True
                if primary is None:
                    raise
                try:
                    primary.add_note(f'Image cleanup failed; retaining {self.base}: {cleanup}')
                except Exception:
                    pass

    @unittest.skipUnless(os.environ.get('STALLIONFS_TEST_IMAGES') == '1', 'Enable disposable APFS mount check')
    def test_actual_mounted_subtree_refused_and_cross_volume_clone_move_fail(self):
        seed = self.fixture()
        (seed / 'outside').unlink()
        (seed / 'outside').symlink_to('directory-0/file-0')
        image = self.base / 'test.sparseimage'
        victim = self.base / 'victim'; victim.mkdir(mode=0o700)
        sentinel = victim / 'sentinel'; sentinel.write_bytes(b'kept')
        point = victim / 'mounted'
        with self.mounted_fixture(seed, image, point) as repo:
            expected = dict(files=1, directories=1, symlinks=0, other=0, logical_bytes=4, skipped_mounts=1)
            self.assertEqual(_scan.scan(victim), expected)
            self.assertEqual(_scan.scan(victim, bulk=False), expected)
            launcher = Path(sysconfig.get_path('scripts')) / 'stallionfs'
            scanned = subprocess.run([str(launcher), '--json', 'scan', str(victim)],
                                     capture_output=True, text=True, timeout=15)
            self.assertEqual(scanned.returncode, 0, scanned.stderr)
            self.assertEqual(json.loads(scanned.stdout), expected)
            for path in (victim, point):
                with self.assertRaises(OSError): _scan.delete(path, recursive=True)
            self.assertEqual(sentinel.read_bytes(), b'kept')
            with self.assertRaises(OSError) as raised:
                _scan.clone(victim, self.base / 'contains-mount')
            self.assertIn(raised.exception.errno, (errno.EXDEV, errno.EBUSY))
            target = self.base / 'cross-volume-copy'
            with self.assertRaises(OSError) as raised: _scan.clone(repo / 'directory-0/file-0', target)
            self.assertEqual(raised.exception.errno, errno.EXDEV)
            self.assertFalse(target.exists())
            with self.assertRaises(OSError) as raised: _scan.move(repo / 'directory-0/file-0', target)
            self.assertEqual(raised.exception.errno, errno.EXDEV)
            self.assertEqual((repo / 'directory-0/file-0').read_bytes(), b'\0' * 73)


class FileImageRetentionTests(unittest.TestCase):
    def test_failed_build_without_backing_keeps_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = FileOperations()
            with patch.object(tempfile, 'mkdtemp', return_value=temporary):
                fixture.setUp()
            base = fixture.base
            primary = OSError(errno.ENOSPC, 'full')
            with patch.object(images, 'build', side_effect=primary), \
                    patch.object(images, 'mounted') as inspect, patch.object(shutil, 'rmtree') as remove:
                with self.assertRaises(OSError) as caught:
                    with fixture.mounted_fixture(base / 'seed', base / 'test.sparseimage', base / 'volume'):
                        self.fail('build unexpectedly returned')
                self.assertIs(caught.exception, primary)
                fixture.tearDown()
                inspect.assert_not_called()
                remove.assert_not_called()

    def test_failed_build_or_cleanup_survives_clear_teardown(self):
        for stage in ('build', 'detach', 'overlap', 'verification', 'success'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as temporary:
                fixture = FileOperations()
                with patch.object(tempfile, 'mkdtemp', return_value=temporary):
                    fixture.setUp()
                base = fixture.base
                seed, image, point = base / 'seed', base / 'owned.sparseimage', base / 'volume'
                image.write_bytes(b'evidence')
                body_error = AssertionError('body failed')
                uncertain = images._error('Post-eject ownership is uncertain')
                states = [] if stage == 'build' else [dict(mountpoint=str(point))]
                if stage in ('verification', 'success'):
                    states.append(uncertain if stage == 'verification' else None)
                states.append(None)  # A later clear observation cannot authorize removal.
                with patch.object(images, 'build', side_effect=uncertain if stage == 'build' else None), \
                        patch.object(images, 'attach') as attach, \
                        patch.object(images, 'mounted', side_effect=states), \
                        patch.object(images, 'detach', side_effect=uncertain if stage in ('detach', 'overlap') else None) as detach, \
                        patch.object(_scan, 'mounts', return_value=[]), \
                        patch.object(shutil, 'rmtree') as remove:
                    if stage == 'success':
                        with fixture.mounted_fixture(seed, image, point):
                            pass
                    else:
                        expected = body_error if stage == 'overlap' else uncertain
                        with self.assertRaises(type(expected)) as caught:
                            with fixture.mounted_fixture(seed, image, point):
                                if stage == 'overlap':
                                    raise body_error
                        self.assertIs(caught.exception, expected)
                        if stage == 'overlap':
                            self.assertIn(str(uncertain), '\n'.join(expected.__notes__))
                    fixture.tearDown()
                    if stage == 'build':
                        attach.assert_not_called()
                        detach.assert_not_called()
                    else:
                        detach.assert_called_once_with(image, point)
                    if stage == 'success':
                        remove.assert_called_once_with(base)
                    else:
                        remove.assert_not_called()
                        self.assertEqual(image.read_bytes(), b'evidence')


if __name__ == '__main__':
    unittest.main()
