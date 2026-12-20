"""Explicit legacy eligibility on owned public-controller histories."""
import contextlib
import copy
from pathlib import Path
import unittest
from unittest.mock import patch
from stallionfs import core, _native, _native_binding as binding, _native_reconcile as reconcile
from stallionfs._native_create_recovery import Refusal, semantic
from test_native_interval import owned, malformed_markers


def legacy(t):
    t.mount(True); t.mount(); t.unmount()
    for name, row in t.rows().items():
        for key in ('lifecycle_version', 'interval_seed', 'ordinary_interval'): row.pop(key, None)
        t.f.save(t.path / 'native-operations' / name / 'record.json', row)
    marker = t.f.read(t.path / 'native-mount.json')
    original = copy.deepcopy(marker)
    for key in ('lifecycle_version', 'ordinary_interval'): marker.pop(key, None)
    t.f.save(t.path / 'native-mount.json', marker)
    t.h.h.sidecar.unlink()
    return original


def run(t):
    return reconcile.reconcile_current(t.store.root, t.path.name, t.meta['transaction'])


# The suite watchdog shares the process limit. Admit the same installation
# before importing the fixture, then run only the non-discoverable case.
_DESCRIPTOR_CHILD = r"""
import importlib.util
from importlib.machinery import EXTENSION_SUFFIXES
import os
from pathlib import Path
import resource
import signal
import sys
import tempfile
import threading
import traceback

test, core_path, image, scan, fd, parent, checkout, scratch = sys.argv[1:]
fd, parent = int(fd), int(parent)
os.set_inheritable(fd, False)

def check_parent(*args):
    if os.getppid() != parent:
        os._exit(1)

check_parent()
signal.signal(signal.SIGALRM, check_parent)
signal.setitimer(signal.ITIMER_REAL, 0.5, 0.5)
try:
    from stallionfs import core, _image, _scan
    paths = [str(Path(m.__file__).resolve(strict=True)) for m in (core, _image, _scan)]
    if paths != [core_path, image, scan]:
        raise RuntimeError('Descriptor test imported a different installation')
    if not all(path.endswith(tuple(EXTENSION_SUFFIXES)) for path in (image, scan)):
        raise RuntimeError('Native extensions required')
    if checkout:
        checkout = Path(checkout)
        if any(Path(path).is_relative_to(checkout) for path in paths):
            raise RuntimeError('Installed wheel required')
        spec = importlib.util.spec_from_file_location('ci_build', checkout / 'tools/ci_build.py')
        controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controller)
        admitted = controller.initialize_installed(checkout, Path(os.environ['RUNNER_TEMP']).resolve() / 'qualified-wheel')
        admitted['check']()

    tempfile.tempdir = scratch
    sys.path.insert(0, str(Path(test).parent))
    import test_native_reconcile as tests
    case = tests.Reconciliation('_catalog_descriptor_case')
    case.assertEqual(Path(tests.__file__).resolve(strict=True), Path(test))
    case.assertIs(tests.core, core)
    case.assertIs(tests._native._image, _image)
    case.assertIs(tests._native._scan, _scan)
    case.assertEqual(threading.active_count(), 1)
    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    result = case.run()
    case.assertEqual(resource.getrlimit(resource.RLIMIT_NOFILE), original)
    if checkout:
        admitted['check']()
    case.assertEqual(result.testsRun, 1)
    case.assertFalse(result.skipped or result.expectedFailures or result.unexpectedSuccesses)
    if not result.wasSuccessful():
        raise AssertionError((result.errors + result.failures)[0][1])
    case.assertIs(case._catalog_verified, True)
except BaseException:
    os.write(fd, traceback.format_exc().encode()[-4096:])
    sys.exit(1)
signal.setitimer(signal.ITIMER_REAL, 0)
os.write(fd, b'passed')
"""


def _isolated_catalog_case():
    import os
    import signal
    import subprocess
    import sys
    import tempfile
    import threading
    import time

    test = Path(__file__).resolve(strict=True)
    origins = [str(Path(m.__file__).resolve(strict=True)) for m in (core, _native._image, _native._scan)]
    checkout = str(test.parents[1]) if 'ci_git_input' in sys.modules else ''
    cancelled = []
    # Defer suite termination through spawn so we always retain wait ownership.
    handle_term = (threading.current_thread() is threading.main_thread()
                   and signal.getsignal(signal.SIGTERM) == signal.SIG_DFL)
    if handle_term:
        signal.signal(signal.SIGTERM, lambda signum, frame: cancelled.append(signum))
    try:
        with tempfile.TemporaryDirectory() as scratch, tempfile.TemporaryFile(dir=scratch) as report:
            fd = report.fileno()
            command = [sys.executable, '-I', '-B', '-c', _DESCRIPTOR_CHILD, str(test), *origins,
                       str(fd), str(os.getpid()), checkout, scratch]
            deadline = time.monotonic() + 120
            child = subprocess.Popen(command, pass_fds=(fd,), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                while child.poll() is None:
                    if cancelled:
                        raise InterruptedError('Descriptor test cancelled')
                    if time.monotonic() >= deadline:
                        raise TimeoutError('Descriptor case exceeded 120 seconds')
                    time.sleep(0.05)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=1)
            report.seek(0)
            data = report.read(4097)
            if child.returncode != 0 or data != b'passed':
                raise AssertionError(f'Descriptor case exited {child.returncode}: {data.decode(errors="replace")}')
    finally:
        if handle_term:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            if cancelled:
                signal.raise_signal(signal.SIGTERM)


class Reconciliation(unittest.TestCase):
    def test_public_reconciliation_rejects_malformed_current_marker(self):
        with owned() as t:
            template = legacy(t)
            location = t.path / 'native-mount.json'; original = t.f.read(location)
            for name, marker in malformed_markers(template):
                with self.subTest(case=name):
                    t.f.save(location, marker)
                    before = {p: p.read_bytes() for p in t.path.rglob('*') if p.is_file()}
                    self.assertEqual(run(t)['status'], 'blocked')
                    self.assertFalse(t.h.h.sidecar.exists())
                    self.assertFalse((t.path / 'native-reconciliations').exists())
                    self.assertEqual(before, {p: p.read_bytes() for p in t.path.rglob('*') if p.is_file()})
            t.f.save(location, original)
            self.assertEqual(run(t)['status'], 'current-image-reconciled')

    def test_reconciled_public_readback_rejects_malformed_current_marker(self):
        with owned() as t:
            legacy(t)
            self.assertEqual(run(t)['status'], 'current-image-reconciled')
            t.mount(); t.unmount()
            location = t.path / 'native-mount.json'; original = t.f.read(location)
            for name, marker in malformed_markers(original):
                with self.subTest(case=name):
                    t.f.save(location, marker)
                    before = {p: p.read_bytes() for p in t.path.rglob('*') if p.is_file()}
                    with self.assertRaises(core.StallionError): _native.recover_install(t.store, t.path, t.meta)
                    self.assertEqual(t.h.h.adopt()['status'], 'blocked')
                    self.assertEqual(before, {p: p.read_bytes() for p in t.path.rglob('*') if p.is_file()})
            t.f.save(location, original)
            _native.recover_install(t.store, t.path, t.meta)

    def test_explicit_legacy_scope_then_normal_cycle(self):
        with owned() as t:
            legacy(t)
            t.public_result('blocked')
            files = [t.path / n for n in ('meta.json', 'native-create.json', 'native-install.json')]
            files += list((t.path / 'native-operations').glob('*/record.json'))
            before = {p: p.read_bytes() for p in files}
            result = run(t)
            self.assertEqual(result['status'], 'current-image-reconciled', result)
            self.assertEqual(before, {p: p.read_bytes() for p in files})
            record = t.f.read(t.h.h.sidecar)
            self.assertEqual(record['schema'], 2)
            self.assertEqual(record['authority'], 'legacy-offline-reconciliation')
            _native.recover_install(t.store, t.path, t.meta)
            t.mount(); t.unmount()
            _native.recover_install(t.store, t.path, t.meta)
            self.assertEqual(before, {p: p.read_bytes() for p in files})

    @contextlib.contextmanager
    def _move_fixture(self, *, seal_reset=False, schema=2):
        from types import SimpleNamespace
        from stallionfs import lifecycle
        from test_native_create_recovery import CreateRecovery
        real_object, real_guard = core.Store.object, CreateRecovery.guard

        # Supply complete consumed-close wire receipts before installation is published.
        def terminal_guard(fixture, target, callback, expected=None):
            tokens = []
            def held(token):
                tokens.append(token)
                return callback(token)
            try:
                return real_guard(fixture, target, held, expected)
            finally:
                if tokens and tokens[0].close_result is not None:
                    tokens[0].close_result.update(phase=15, system_errno=0, coverage=0,
                        incomplete_reason=0, limit_reason=0, fence_attempted=0, fence_succeeded=0)
        now = [1_000_000.0]
        clock = SimpleNamespace(time=lambda: now[0])
        with patch.object(CreateRecovery, 'guard', terminal_guard), \
             patch('stallionfs._scan.mounts', return_value=[]), owned() as t:
            (t.store.root / 'recovery').mkdir(mode=0o700)
            if schema == 1:
                t.mount(True)
                t.mount()
                t.unmount()
            else:
                legacy(t)
            t.trash = t.store.root / 'trash' / t.path.name
            t.protection = t.store.root / 'protected' / t.f.journal.name
            t.state = t.store._state(t.path.name)
            t.now = now
            t.renames = []
            t.interrupt = None

            def move(source, destination):
                self.assertTrue(t.f.guard_active)
                intent = t.f.read(t.f.journal)
                self.assertIs(intent['rename_attempted'], True)
                self.assertEqual(intent['target']['directory'], str(source))
                self.assertEqual(core.read_json(t.protection)['kind'], 'native-owned')
                t.renames.append((source, destination, intent['id']))
                if t.interrupt == 'before':
                    raise OSError('before rename')
                t.f.exclusive_move(source, destination)
                if t.interrupt == 'after':
                    raise OSError('after rename')

            with patch.object(core.Store, 'object', real_object), \
                 patch.object(t.store, '_open', lifecycle.Lifecycle._open.__get__(t.store, core.Store)), \
                 patch.object(_native._scan, 'move', move), \
                 patch('stallionfs.lifecycle.time', clock), patch('stallionfs._native_recovery.time', clock):
                if seal_reset:
                    t.reset_owner = self._reset_before_reconciliation(t)
                if schema == 2:
                    reconciled = run(t)
                    self.assertEqual(reconciled['status'], 'current-image-reconciled', reconciled)
                    sidecar = t.f.read(t.h.h.sidecar)
                    self.assertEqual(sidecar['schema'], 2)
                    self.assertEqual(sidecar['authority'], 'legacy-offline-reconciliation')
                elif schema == 1:
                    self.assertEqual(t.f.read(t.h.h.sidecar)['schema'], 1)
                else:
                    self.assertFalse(t.h.h.sidecar.exists())
                self.assertGreater(len(t.rows()), 0)
                self.assertFalse(t.mounted)
                immutable = {p.relative_to(t.path): p.read_bytes() for p in
                    [t.path / name for name in ('meta.json', 'native-create.json', 'native-install.json',
                                                'native-mount.json')]
                    + ([t.h.h.sidecar] if schema is not None else [])
                    + list((t.path / 'native-operations').glob('*/record.json'))
                    + list((t.path / 'native-reconciliations').glob('*.json'))}
                self.assertEqual(len(immutable), 10 if seal_reset else {None: 7, 1: 8, 2: 9}[schema])
                t.history = immutable
                t.history[Path('image.sfs')] = (t.path / 'image.sfs').read_bytes()
                self.assertTrue(t.store.enroll(t.path.name)['enrolled'])
                t.store.cleanup_config(enabled=True)
                yield t

    def _stale(self, t, *, preview=False):
        from stallionfs import lifecycle
        baseline = t.store.cleanup(apply=True)
        self.assertEqual(baseline['retired'], [], baseline)
        self.assertEqual(baseline['skipped'], [], baseline)
        state = core.read_json(t.state)
        self.assertEqual(state['native_idle']['observed_at'], t.now[0])
        self._close(t, state['native_idle']['guard'], state['native_idle']['target'])
        t.now[0] += lifecycle.STALE_SECONDS
        if preview:
            self.assertIsNotNone(t.store._eligible(t.path.name, t.now[0]))
            result = t.store.cleanup(apply=False)
            self.assertEqual(result['would_retire'], [t.path.name], result)
            self.assertEqual(result['skipped'], [], result)
            self._custody(t, t.path, protected=False)
        return state['generation']

    def _close(self, t, receipt, target=None):
        self.assertIs(receipt['core_consumed'], True)
        self.assertEqual(receipt['phase'], 15)
        self.assertTrue(_native._consumed(receipt, target or t.meta['native_image'], t.f.guard_anchor))

    def _custody(self, t, path, *, protected=True):
        other = t.trash if path == t.path else t.path
        self.assertTrue(path.is_dir())
        self.assertFalse(other.exists())
        self.assertFalse(other.is_symlink())
        self.assertFalse(t.mounted)
        self.assertFalse(t.f.guard_active)
        state = core.read_json(t.state)
        self.assertIs(state['enrolled'], True)
        self.assertEqual(state['id'], t.path.name)
        self.assertEqual(state['object'], t.f.ident(path))
        self.assertEqual(state['payload'], t.f.ident(path / 'image.sfs'))
        self.assertEqual(state['object'], t.meta['native_image']['object'])
        self.assertEqual(state['payload'], t.meta['native_image']['file'])
        self.assertEqual(t.history, {p: (path / p).read_bytes() for p in t.history})
        self.assertFalse(t.protection.is_symlink())
        self.assertEqual(t.protection.exists(), protected)
        if protected:
            marker = core.read_json(t.protection)
            self.assertEqual(marker['kind'], 'native-owned')
            self.assertEqual(marker['id'], t.path.name)
            self.assertEqual(marker['transaction'], t.meta['transaction'])
            self.assertEqual(marker['target'], t.meta['native_image'])

    def _location(self, t, path, owner, location):
        self.assertIs(location['complete'], True)
        self.assertEqual(location['operation'], owner)
        self.assertEqual(location['collection'], path.parent.name)
        self.assertEqual(location['parent'], t.f.ident(path.parent))
        self.assertEqual(location['object'], t.meta['native_image']['object'])
        self.assertEqual(location['file'], t.meta['native_image']['file'])
        self.assertEqual(location['origin_target'], t.meta['native_image'])
        self._close(t, location['guard'])

    def _offline(self, t, path, owner):
        self._custody(t, path, protected=path == t.trash)
        self.assertFalse(t.f.journal.exists())
        self.assertFalse(t.f.journal.is_symlink())
        state = core.read_json(t.state)
        self.assertEqual(state['status'], 'open')
        self.assertNotIn('native_idle', state)
        location = t.f.read(path / 'native-location.json')
        self._location(t, path, owner, location)
        before = t.f.snapshot()
        with core.Store.existing(t.store.root) as (fresh, _):
            for kind in ('workspaces', 'trash'):
                ids = [row['id'] for row in fresh.list(kind)]
                self.assertEqual(ids, [path.name] if kind == path.parent.name else [])
            target = _native.recover_install(fresh, path, t.meta)
            self.assertEqual(target['directory'], str(path))
            self.assertEqual(target['file'], t.f.ident(path / 'image.sfs'))
        self.assertEqual(before, t.f.snapshot())
        return location

    def _completed(self, t, path):
        source, destination, owner = t.renames[-1]
        self.assertEqual(destination, path)
        location = self._offline(t, path, owner)
        archive = path / 'native-operations' / owner / 'record.json'
        row = t.f.read(archive)
        self.assertEqual(row['id'], owner)
        self.assertEqual(row['operation'], 'native-retire' if path == t.trash else 'native-return')
        self.assertEqual(row['target']['directory'], str(source))
        self.assertEqual(row['outcome'], 'complete')
        self.assertEqual(semantic(row['current_location']), location)
        t.history[archive.relative_to(path)] = archive.read_bytes()

    def _retire(self, t, *, automatic=False):
        generation = self._stale(t, preview=automatic)
        if automatic:
            retired = t.store.cleanup(apply=True)
            self.assertEqual(retired['retired'], [t.path.name], retired)
            self.assertEqual(retired['skipped'], [], retired)
        else:
            retired = t.store.move(t.path.name)
            self.assertEqual(retired['retired'], t.path.name, retired)
            self.assertIs(retired['mounted'], False)
        self.assertEqual(core.read_json(t.protection)['generation'], generation)
        self.assertNotEqual(core.read_json(t.state)['generation'], generation)
        self._completed(t, t.trash)

    def _restore(self, t):
        restored = t.store.move(t.path.name, restore=True)
        self.assertEqual(restored['restored'], t.path.name, restored)
        self.assertIs(restored['mounted'], False)
        return restored['native_operation']['id']

    def test_reconciled_legacy_cleanup_restores_historical_binding(self):
        with self._move_fixture() as t:
            for automatic in (True, False):
                self._retire(t, automatic=automatic)
                self.assertEqual(self._restore(t), t.renames[-1][2])
                self._completed(t, t.path)
            self.assertEqual([(a, b) for a, b, _ in t.renames], [(t.path, t.trash), (t.trash, t.path)] * 2)
            self.assertEqual(len({owner for _, _, owner in t.renames}), 4)

    def _interrupt_move(self, t, returning, side):
        if returning:
            self._retire(t)
        else:
            self._stale(t)
        source, destination = (t.trash, t.path) if returning else (t.path, t.trash)
        t.interrupt = side
        with self.assertRaisesRegex(OSError, side + ' rename'):
            t.store.move(t.path.name, restore=returning)
        t.interrupt = None
        actual = source if side == 'before' else destination
        self._custody(t, actual)
        row = t.f.read(t.f.journal)
        self.assertEqual(t.renames[-1], (source, destination, row['id']))
        self.assertEqual(row['operation'], 'native-return' if returning else 'native-retire')
        self.assertEqual(row['outcome'], 'incomplete')
        self.assertIs(row['rename_attempted'], True)
        self._close(t, row['failed_current_guard'])
        self.assertEqual(t.f.read(actual / 'native-operations' / row['id'] / 'record.json'), row)
        return actual

    def _resolve(self, t, actual, *, orphan=None):
        owner = t.f.read(t.f.journal)['id'] if orphan is None else orphan
        archive = actual / 'native-operations' / owner / 'record.json'
        prior = t.f.read(archive)
        ids = {p.name for p in archive.parent.parent.iterdir()}
        calls, guards = len(t.renames), len(t.f.guard_calls)
        final = self._restore(t)
        # Resolution needs its own guard, even when a separate return follows.
        observed = [target['directory'] for target, _ in t.f.guard_calls[guards:]]
        self.assertGreaterEqual(observed.count(str(actual)), 2 if actual == t.trash else 1)
        rows = t.rows()
        resolved = rows[owner]
        for key, value in prior.items():
            if key != 'resolution':
                self.assertEqual(resolved[key], value, key)
        resolution = resolved['resolution']
        self.assertEqual(resolution['prior_outcome'], prior['outcome'])
        current = resolution['current_location']
        self._location(t, actual, owner, current)
        side = 'source_location' if str(actual) == prior['target']['directory'] else 'destination_location'
        expected = dict(semantic(prior[side]), operation=owner, complete=True, guard=current['guard'])
        self.assertEqual(semantic(current), expected)
        if actual == t.path:
            self.assertEqual(final, owner)
            self.assertEqual(t.renames[calls:], [])
            self.assertEqual(set(rows), ids)
            self.assertEqual(self._offline(t, t.path, owner), expected)
        else:
            self.assertNotIn(final, ids)
            self.assertEqual(semantic(rows[final]['source_location']), expected)
            self.assertEqual(t.renames[calls:], [(t.trash, t.path, final)])
            self.assertEqual(set(rows), ids | {final})
            self._completed(t, t.path)

    def test_reconciled_interrupted_moves_resolve_sole_location(self):
        for returning in (False, True):
            for side in ('before', 'after'):
                with self.subTest(returning=returning, side=side), self._move_fixture() as t:
                    actual = self._interrupt_move(t, returning, side)
                    self._resolve(t, actual)

    @contextlib.contextmanager
    def _archive_ahead(self, t, actual, boundary):
        """Let the producer publish its archive. Lose the next journal and any error receipts."""
        persist = _native._persist
        journal = t.f.journal
        cut = {}

        def write(path, value):
            if path in cut:
                raise OSError('receipt unavailable')
            if path == journal and journal.exists():
                previous = t.f.read(journal)
                if boundary in value and value[boundary] != previous.get(boundary):
                    archive = actual / 'native-operations' / value['id'] / 'record.json'
                    cut.update({p: p.read_bytes() for p in (archive, journal)})
                    raise OSError('journal interrupted')
            return persist(path, value)

        with patch.object(_native, '_persist', write), self.assertRaisesRegex(OSError, 'journal interrupted'):
            yield
        self.assertEqual(len(cut), 2)
        self.assertEqual(cut, {p: p.read_bytes() for p in cut})
        older = t.f.read(journal)
        newer = t.f.read(actual / 'native-operations' / older['id'] / 'record.json')
        self.assertNotEqual(newer[boundary], older.get(boundary))
        if boundary == 'outcome':
            self.assertEqual(newer[boundary], 'complete')
        if boundary == 'rename_attempted':
            self.assertIs(newer[boundary], True)
        self.assertEqual(newer, dict(older, **{boundary: newer[boundary]}))
        self._custody(t, actual)

    def test_reconciled_move_archive_precedes_journal(self):
        for returning, boundary in ((False, 'rename_attempted'), (False, 'current_location'),
                                    (False, 'outcome'), (True, 'outcome')):
            with self.subTest(returning=returning, boundary=boundary), self._move_fixture() as t:
                if returning:
                    self._retire(t)
                else:
                    self._stale(t)
                source, destination = (t.trash, t.path) if returning else (t.path, t.trash)
                moved = boundary != 'rename_attempted'
                actual = destination if moved else source
                calls = len(t.renames)
                with self._archive_ahead(t, actual, boundary):
                    t.store.move(t.path.name, restore=returning)
                row = t.f.read(t.f.journal)
                self.assertEqual(row['outcome'], 'prepared')
                self.assertIs(row['rename_attempted'], moved)
                self.assertEqual(t.renames[calls:], [(source, destination, row['id'])] if moved else [])
                if moved:
                    self._location(t, actual, row['id'], t.f.read(actual / 'native-location.json'))
                self._resolve(t, actual)

    def test_reconciled_stranded_cleanup_and_interrupted_resolution(self):
        with self._move_fixture() as t:
            self._stale(t)
            persist = _native._persist

            # Recreate the old failure after both copies have the destination close.
            def strand(path, value):
                persist(path, value)
                if path == t.f.journal and value['outcome'] == 'prepared' and 'current_location' in value:
                    raise Refusal('binding-operation-target')

            with patch.object(_native, '_persist', strand):
                result = t.store.cleanup(apply=True)
            self.assertEqual(result['retired'], [])
            self.assertEqual(result['skipped'], [{'id': t.path.name, 'reason': 'binding-operation-target'}])
            self._custody(t, t.trash)
            row = t.f.read(t.f.journal)
            self.assertEqual(row['outcome'], 'incomplete')
            self.assertEqual(row['error'], {'type': 'Refusal', 'message': 'binding-operation-target'})
            self._location(t, t.trash, row['id'], row['current_location'])
            self.assertEqual(t.f.read(t.trash / 'native-operations' / row['id'] / 'record.json'), row)
            self.assertEqual(t.renames, [(t.path, t.trash, row['id'])])

            def stop_recovery(path, value):
                persist(path, value)
                if path == t.trash / 'native-location.json':
                    raise OSError('after recovery location')

            with patch.object(_native, '_persist', stop_recovery), self.assertRaisesRegex(OSError, 'after recovery location'):
                self._restore(t)
            self._custody(t, t.trash)
            self.assertEqual(t.f.read(t.f.journal)['recovery_failures'], 1)
            with self._archive_ahead(t, t.trash, 'resolution'):
                self._restore(t)
            self.assertEqual(t.renames, [(t.path, t.trash, row['id'])])
            self._resolve(t, t.trash)

    def test_reconciled_return_interrupted_after_protection_release(self):
        with self._move_fixture() as t:
            self._retire(t)
            sync = core.sync_directory

            def released(path):
                sync(path)
                if path == t.protection.parent and not t.protection.exists():
                    raise OSError('after protection release')

            with patch.object(core, 'sync_directory', released), self.assertRaisesRegex(OSError, 'after protection release'):
                self._restore(t)
            self._custody(t, t.path, protected=False)
            row = t.f.read(t.f.journal)
            self.assertEqual(row['operation'], 'native-return')
            self.assertEqual(row['outcome'], 'incomplete')
            self._location(t, t.path, row['id'], row['current_location'])
            self.assertEqual(row, t.rows()[row['id']])
            self._resolve(t, t.path)

    def _refuse_restore(self, t):
        before = t.f.snapshot()
        calls = len(t.renames)
        with self.assertRaises(core.StallionError):
            t.store.move(t.path.name, restore=True)
        self.assertEqual(len(t.renames), calls)
        self.assertEqual(before, t.f.snapshot())

    def test_reconciled_pending_move_requires_consistent_custody(self):
        with self._move_fixture() as t:
            actual = self._interrupt_move(t, False, 'after')
            with self.subTest(case='two locations'):
                t.path.mkdir(mode=0o700)
                try:
                    self._refuse_restore(t)
                finally:
                    t.path.rmdir()
            for entry in (t.protection, actual / 'image.sfs'):
                with self.subTest(entry=entry.name):
                    saved = t.f.base / entry.name
                    entry.rename(saved)
                    try:
                        if entry != t.protection:
                            entry.write_bytes(saved.read_bytes())
                            entry.chmod(0o600)
                            self.assertNotEqual(t.f.ident(saved), t.f.ident(entry))
                        self._refuse_restore(t)
                    finally:
                        saved.replace(entry)
            # The journal and archive cannot report different failures for the same attempt.
            journal = t.f.read(t.f.journal)
            journal['error']['message'] = 'contradictory failure'
            t.f.save(t.f.journal, journal)
            self._refuse_restore(t)

    def test_reconciled_renumbering_refuses_before_move_intent(self):
        with self._move_fixture() as t, t.h.h.renumber():
            workspace = t.path.name
            state = t.store.enroll(workspace)
            self.assertNotEqual(state['payload'][0], t.meta['native_image']['file'][0])
            self.assertNotIn('native_idle', state)
            before = t.f.snapshot()
            reason = 'binding-move-identity'
            for apply in (False, True):
                result = t.store.cleanup(apply=apply)
                self.assertEqual(result['retired' if apply else 'would_retire'], [])
                self.assertEqual(result['skipped'], [{'id': workspace, 'reason': reason}])
                self.assertEqual(before, t.f.snapshot())
            with self.assertRaisesRegex(core.StallionError, '^binding-move-identity$'):
                t.store.move(workspace)
            self.assertEqual(before, t.f.snapshot())
            with core.Store.existing(t.store.root) as (fresh, _):
                self.assertEqual([row['id'] for row in fresh.list()], [workspace])
                self.assertEqual(fresh.list('trash'), [])
                target = _native.recover_install(fresh, t.path, t.meta)
                self.assertEqual(target['parent'], t.f.ident(t.path))
                self.assertEqual(target['file'], t.f.ident(t.path / 'image.sfs'))
                self.assertEqual(target['file'], state['payload'])
            self.assertEqual(t.renames, [])
            self.assertFalse(t.f.journal.exists())
            self.assertFalse(t.protection.exists())
            self.assertFalse(t.trash.exists())
            self.assertEqual(before, t.f.snapshot())

    @contextlib.contextmanager
    def _substitute(self, t, path, value):
        # Keep the original inode and bytes outside the store for the positive retry.
        saved = t.f.base / path.name
        path.rename(saved)
        try:
            t.f.save(path, value)
            yield
        finally:
            saved.replace(path)

    def test_reconciled_pending_move_cannot_own_legacy_marker(self):
        with self._move_fixture() as t:
            actual = self._interrupt_move(t, False, 'before')
            marker = actual / 'native-mount.json'
            original = t.f.read(marker)
            pending = t.f.read(t.f.journal)['id']
            self.assertNotIn('lifecycle_version', original)
            self.assertFalse(any('ordinary_interval' in row for row in t.rows().values()))
            for owner in (pending, 'f' * 32, None):
                changed = dict(original, operation=owner)
                if owner is None:
                    del changed['operation']
                with self.subTest(owner=owner), self._substitute(t, marker, changed):
                    guards = len(t.f.guard_calls)
                    self._refuse_restore(t)
                    self.assertEqual(len(t.f.guard_calls), guards)
            self._resolve(t, actual)

    def test_reconciled_closed_retirement_accepts_new_marker_owner(self):
        from stallionfs.lifecycle import STALE_SECONDS
        with self._move_fixture() as t:
            marker = t.path / 'native-mount.json'
            old = t.f.read(marker)['operation']
            closed = t.store.close(t.path.name, quiescent=True)
            self.assertEqual(closed['status'], 'closed')
            self.assertEqual(closed['closed_at'], t.now[0])
            self._close(t, closed['native_idle']['guard'])
            successor = t.f.read(marker)
            self.assertNotEqual(successor['operation'], old)
            self.assertEqual(successor['lifecycle_version'], 1)
            archive = t.path / 'native-operations' / successor['operation'] / 'record.json'
            self.assertEqual(t.f.read(archive)['operation'], 'native-unmount')
            for path in (marker, archive):
                t.history[path.relative_to(t.path)] = path.read_bytes()
            t.now[0] += STALE_SECONDS
            t.interrupt = 'after'
            with self.assertRaisesRegex(OSError, 'after rename'):
                t.store.move(t.path.name)
            t.interrupt = None
            self._custody(t, t.trash)
            self.assertEqual(t.f.read(t.state), semantic(closed))
            self._resolve(t, t.trash)

    def _prepare_move(self, t, *, returning=False, boundary='ready', automatic=False):
        """Stop at a durable publication boundary before protection or rename."""
        if returning:
            self._retire(t)
        else:
            self._stale(t)
        actual = t.trash if returning else t.path
        persist = _native._persist
        calls = len(t.renames)
        action = 'native-return' if returning else 'native-retire'

        def interrupt(path, value):
            if value.get('operation') != action:
                return persist(path, value)
            if path == t.f.journal:
                step = 'journal' if 'initializing' in value else 'ready'
            else:
                self.assertEqual(path, actual / 'native-operations' / value['id'] / 'record.json')
                if boundary == 'directory':
                    raise OSError('interrupted initial publication')
                step = 'archive'
            persist(path, value)
            if boundary == step:
                raise OSError('interrupted initial publication')

        with patch.object(_native, '_persist', interrupt):
            if automatic:
                result = t.store.cleanup(apply=True)
                self.assertEqual(result['retired'], [])
                self.assertEqual(result['skipped'], [{'id': t.path.name, 'reason': 'interrupted initial publication'}])
            else:
                with self.assertRaisesRegex(OSError, 'initial publication'):
                    t.store.move(t.path.name, restore=returning)
        row = t.f.read(t.f.journal)
        if boundary == 'ready':
            self.assertNotIn('initializing', row)
        else:
            self.assertIs(row.pop('initializing'), True)
        self.assertEqual(row['operation'], action)
        self.assertEqual(row['outcome'], 'prepared')
        self.assertIs(row['rename_attempted'], False)
        self.assertEqual(len(t.renames), calls)
        self._custody(t, actual, protected=returning)
        archive = actual / 'native-operations' / row['id'] / 'record.json'
        self.assertEqual(archive.parent.exists(), boundary != 'journal')
        self.assertEqual(archive.exists(), boundary in ('archive', 'ready'))
        if archive.exists():
            self.assertEqual(t.f.read(archive), row)
        return archive, row

    def _failed_restore_guard(self, t, actual):
        backing = _native._image.with_backing_guard
        fault = OSError('interrupted fresh custody check')
        calls = len(t.renames)

        def interrupted(target, callback, *args):
            self.assertEqual(target['directory'], str(actual))
            backing(target, callback, *args)
            raise fault

        with patch.object(_native._image, 'with_backing_guard', interrupted), self.assertRaises(OSError) as caught:
            self._restore(t)
        self.assertIs(caught.exception, fault)
        self.assertIs(fault.native_current_guard['core_consumed'], True)
        self.assertEqual(len(t.renames), calls)

    def test_reconciled_initial_retirement_needs_canonical_journal(self):
        for boundary in ('journal', 'directory', 'archive', 'ready'):
            with self.subTest(boundary=boundary), self._move_fixture() as t:
                archive, row = self._prepare_move(t, boundary=boundary)
                before = t.f.snapshot()
                with self.assertRaises(core.StallionError):
                    t.store.move(t.path.name)
                self.assertEqual(t.renames, [])
                self.assertEqual(before, t.f.snapshot())
                if boundary == 'ready':
                    self._resolve(t, t.path)
                    continue
                if boundary == 'journal':
                    for invalid in (row, dict(row, initializing=1)):
                        with self._substitute(t, t.f.journal, invalid):
                            self._refuse_restore(t)
                self._failed_restore_guard(t, t.path)
                self.assertEqual(before, t.f.snapshot())
                guards = len(t.f.guard_calls)
                self.assertEqual(self._restore(t), row['id'])
                self.assertGreater(len(t.f.guard_calls), guards)
                self.assertEqual(t.renames, [])
                resolved = t.f.read(archive)
                resolution = resolved.pop('resolution')
                self.assertEqual(resolved, row)
                self.assertEqual(resolution['prior_outcome'], 'prepared')
                self.assertEqual(self._offline(t, t.path, row['id']), semantic(resolution['current_location']))

    def _interrupted_replacement(self, t, moved):
        """Keep the real writer's temporary file at the next archive replacement."""
        import os
        self._stale(t)
        actual = t.trash if moved else t.path
        replace = os.replace
        staged = []

        def interrupt(source, destination):
            destination = Path(destination)
            if destination.name == 'record.json' and destination.is_relative_to(actual):
                if staged:
                    raise OSError('failure receipt unavailable')
                temporary = Path(source)
                row = t.f.read(temporary)
                if row['rename_attempted'] and ('current_location' in row) == moved:
                    # Park the file across replace_json's finally, then put it back unchanged.
                    staged.append(temporary)
                    temporary.rename(t.f.base / temporary.name)
                    raise OSError('interrupted archive replacement')
            return replace(source, destination)

        with patch.object(os, 'replace', interrupt), self.assertRaisesRegex(OSError, 'interrupted archive replacement'):
            t.store.move(t.path.name)
        temporary, = staged
        (t.f.base / temporary.name).rename(temporary)
        self.assertRegex(temporary.name, r'^\.record\.json\.[a-z0-9_]{8}$')
        self.assertEqual(temporary.stat().st_mode & 0o777, 0o600)
        self.assertEqual(temporary.stat().st_nlink, 1)
        row = t.f.read(t.f.journal)
        self.assertEqual(row, t.f.read(temporary.with_name('record.json')))
        self.assertEqual(row['outcome'], 'prepared')
        self.assertIs(row['rename_attempted'], moved)
        self.assertNotIn('current_location', row)
        self.assertEqual(t.renames, [(t.path, t.trash, row['id'])] if moved else [])
        self._custody(t, actual)
        return actual, temporary

    def test_reconciled_replacement_remnant_is_never_move_authority(self):
        for moved in (False, True):
            with self.subTest(moved=moved), self._move_fixture() as t:
                actual, temporary = self._interrupted_replacement(t, moved)
                # Neither a valid staged successor nor an unmatched prepared record
                # can replace a missing canonical owner.
                for missing in (t.f.journal, temporary.with_name('record.json')):
                    with self.subTest(missing=missing.name):
                        saved = t.f.base / missing.name
                        missing.rename(saved)
                        try:
                            before = t.f.snapshot()
                            calls = len(t.renames)
                            # Without a journal, use the public direction for actual custody.
                            restore = moved if missing == t.f.journal else True
                            with self.assertRaises((core.StallionError, FileNotFoundError)):
                                t.store.move(t.path.name, restore=restore)
                            self.assertEqual(before, t.f.snapshot())
                            self.assertEqual(len(t.renames), calls)
                        finally:
                            saved.rename(missing)
                if moved:
                    self.assertIn('current_location', t.f.read(temporary))
                    temporary.write_bytes(b'{"format":1,"current_location":\x00\xff')
                else:
                    self.assertIs(t.f.read(temporary)['rename_attempted'], True)
                relative = temporary.relative_to(actual)
                identity = t.f.ident(temporary)
                t.history[relative] = temporary.read_bytes()
                self._resolve(t, actual)
                self.assertEqual(t.f.ident(t.path / relative), identity)
                self.assertEqual((t.path / relative).read_bytes(), t.history[relative])

    def test_reconciled_recovery_rejects_unexpected_archive_entries(self):
        import os
        from stallionfs._native_create_recovery import MAX_DOCUMENT_BYTES
        with self._move_fixture() as t:
            actual = self._interrupt_move(t, False, 'after')
            owner = t.f.read(t.f.journal)['id']
            directory = actual / 'native-operations' / owner
            for case in ('suffix', 'mode', 'hardlink', 'symlink', 'directory', 'oversize'):
                with self.subTest(case=case):
                    entry = directory / ('.record.json.backup' if case == 'suffix' else '.record.json.abc12_34')
                    if case == 'symlink':
                        entry.symlink_to('record.json')
                    elif case == 'hardlink':
                        other = t.f.base / 'other'
                        other.touch(mode=0o600)
                        os.link(other, entry)
                    elif case == 'directory':
                        entry.mkdir(mode=0o700)
                    else:
                        entry.touch(mode=0o600)
                        if case == 'mode':
                            entry.chmod(0o640)
                        elif case == 'oversize':
                            with entry.open('wb') as stream:
                                stream.truncate(MAX_DOCUMENT_BYTES + 1)
                    try:
                        self._refuse_restore(t)
                    finally:
                        if case == 'directory':
                            entry.rmdir()
                        else:
                            entry.unlink()
            self._resolve(t, actual)

    def test_reconciled_guard_error_survives_failed_catchup_and_owner_change(self):
        with self._move_fixture() as t:
            self._stale(t)
            with self._archive_ahead(t, t.path, 'rename_attempted'):
                t.store.move(t.path.name)
            journal = t.f.journal
            archive = t.rows()[t.f.read(journal)['id']]
            backing = _native._image.with_backing_guard
            persist = _native._persist

            for case in ('catchup', 'owner'):
                with self.subTest(case=case), contextlib.ExitStack() as stack:
                    primary = OSError('fresh guard failure')
                    before = t.f.snapshot()
                    after_guard = []
                    attempts = []

                    def fail_guard(*args):
                        backing(*args)
                        if case == 'owner':
                            # Same bytes under a new inode invalidate this admission.
                            saved = t.f.base / journal.name
                            journal.rename(saved)
                            stack.callback(saved.replace, journal)
                            journal.write_bytes(saved.read_bytes())
                            journal.chmod(0o600)
                            self.assertNotEqual(t.f.ident(journal), t.f.ident(saved))
                        after_guard.append(t.f.snapshot())
                        raise primary

                    def fail_catchup(path, value):
                        attempts.append(path)
                        if path == journal:
                            self.assertEqual(semantic(value), archive)
                            raise OSError('journal catchup failed')
                        return persist(path, value)

                    with patch.object(_native._image, 'with_backing_guard', fail_guard), \
                         patch.object(_native, '_persist', fail_catchup), self.assertRaises(OSError) as caught:
                        self._restore(t)
                    self.assertIs(caught.exception, primary)
                    self._close(t, primary.native_current_guard)
                    self.assertEqual(attempts, [journal] if case == 'catchup' else [])
                    self.assertEqual(after_guard, [t.f.snapshot()])
                    self.assertEqual(t.renames, [])
                    # Accept exception chaining, notes or structured secondary diagnostics.
                    details = repr((primary.__cause__, primary.__context__, vars(primary)))
                    if case == 'catchup':
                        self.assertRegex(details, 'OSError|journal catchup failed')
                    else:
                        self.assertRegex(details, 'Refusal|metadata-substitution|binding-move-owner')
                    stack.close()
                    self.assertEqual(before, t.f.snapshot())
            self._resolve(t, t.path)

    def test_reconciled_baseline_requires_typed_target_and_consumed_close(self):
        with self._move_fixture() as t:
            self._stale(t)
            state = t.f.read(t.state)
            for field, value in (('status', False), ('parent_close_errno', False),
                                 ('core_consumed', 1), ('phase', 15.0), ('coverage', False),
                                 ('device', float(state['payload'][0])), ('target', None)):
                changed = copy.deepcopy(state)
                idle = changed['native_idle']
                if field == 'target':
                    idle['target']['file'][0] = float(state['payload'][0])
                else:
                    idle['guard'][field] = value
                with self.subTest(field=field), self._substitute(t, t.state, changed):
                    before = t.f.snapshot()
                    with self.assertRaises(core.StallionError):
                        t.store.move(t.path.name)
                    self.assertEqual(before, t.f.snapshot())
                    result = t.store.cleanup(apply=True)
                    self.assertEqual(result['retired'], [], result)
                    self.assertEqual(t.renames, [])
                    self.assertFalse(t.f.journal.exists())
                    self._custody(t, t.path, protected=False)
                    # Observation may invalidate a malformed baseline, never retire with it.
                    after = t.f.snapshot()
                    state_key = str(t.state.relative_to(t.f.base))
                    after.pop(state_key)
                    before.pop(state_key)
                    self.assertEqual(before, after)
            self.assertEqual(t.store.move(t.path.name)['retired'], t.path.name)
            self._completed(t, t.trash)
            self._restore(t)
            self._completed(t, t.path)

    def test_reconciled_pending_return_requires_reopened_lifecycle(self):
        for side in ('before', 'after'):
            with self.subTest(side=side), self._move_fixture() as t:
                self.assertEqual(t.store.cleanup(apply=True)['skipped'], [])
                idle = t.f.read(t.state)
                self.assertIn('native_idle', idle)
                actual = self._interrupt_move(t, True, side)
                reopened = t.f.read(t.state)
                self.assertEqual(reopened['status'], 'open')
                self.assertNotIn('native_idle', reopened)
                self.assertEqual(idle['object'], reopened['object'])
                self.assertEqual(idle['payload'], reopened['payload'])
                for case, invalid in (('missing close', dict(reopened, status='closed')),
                                      ('old baseline', idle),
                                      ('closed', dict(idle, status='closed', closed_at=idle['native_idle']['observed_at']))):
                    with self.subTest(case=case), self._substitute(t, t.state, invalid):
                        self._refuse_restore(t)
                self._resolve(t, actual)

    def test_reconciled_interrupted_retirement_requires_valid_prior_lifecycle(self):
        with self._move_fixture() as t:
            actual = self._interrupt_move(t, False, 'after')
            state = t.f.read(t.state)
            self.assertEqual(state['status'], 'open')
            self.assertEqual(state['generation'], t.f.read(t.protection)['generation'])
            for case in ('closed without time', 'bad guard', 'payload', 'wrong generation'):
                invalid = copy.deepcopy(state)
                if case == 'closed without time':
                    invalid['status'] = 'closed'
                elif case == 'bad guard':
                    invalid['native_idle']['guard']['status'] = False
                elif case == 'payload':
                    invalid['payload'][0] = float(invalid['payload'][0])
                else:
                    invalid['native_idle']['generation'] = 'e' * 32
                with self.subTest(case=case), self._substitute(t, t.state, invalid):
                    self._refuse_restore(t)
            self._resolve(t, actual)

    def test_reconciled_archive_only_move_needs_explicit_custody(self):
        for returning in (False, True):
            with self.subTest(returning=returning), self._move_fixture() as t:
                archive, row = self._prepare_move(t, returning=returning)
                actual = t.trash if returning else t.path
                # Retain exactly the earlier archive-first producer's initial publication.
                t.f.journal.rename(t.f.base / 'unpublished')
                before = t.f.snapshot()
                calls = len(t.renames)
                with self.assertRaises(core.StallionError):
                    _native.recover_install(t.store, actual, t.meta)
                self.assertEqual(t.store.cleanup(apply=True)['retired'], [])
                if not returning:
                    with self.assertRaises(core.StallionError):
                        t.store.move(t.path.name)
                self.assertEqual(before, t.f.snapshot())
                self.assertEqual(len(t.renames), calls)

                with self._substitute(t, archive, dict(row, rename_attempted=True)):
                    self._refuse_restore(t)
                if returning:
                    saved = t.f.base / 'missing-protection'
                    t.protection.rename(saved)
                    try:
                        self._refuse_restore(t)
                    finally:
                        saved.rename(t.protection)
                self._failed_restore_guard(t, actual)
                self.assertEqual(before, t.f.snapshot())
                self._custody(t, actual, protected=returning)
                self.assertTrue(archive.is_file())
                guards = len(t.f.guard_calls)
                final = self._restore(t)
                observed = [target['directory'] for target, _ in t.f.guard_calls[guards:]]
                self.assertGreaterEqual(observed.count(str(actual)), 2 if returning else 1)
                retained = t.rows()[row['id']]
                resolution = retained.pop('resolution')
                self.assertEqual(retained, row)
                self.assertEqual(resolution['prior_outcome'], 'prepared')
                self._location(t, actual, row['id'], resolution['current_location'])
                if returning:
                    self.assertNotEqual(final, row['id'])
                    self.assertEqual(semantic(t.rows()[final]['source_location']), semantic(resolution['current_location']))
                    self.assertEqual(t.renames[calls:], [(t.trash, t.path, final)])
                    self._completed(t, t.path)
                else:
                    self.assertEqual(t.renames, [])
                    self.assertEqual(final, row['id'])
                    self.assertEqual(self._offline(t, t.path, final), semantic(resolution['current_location']))
                    t.history[archive.relative_to(t.path)] = archive.read_bytes()
                    self._retire(t)
                    self.assertNotEqual(t.renames[-1][2], row['id'])
                    self._restore(t)
                    self._completed(t, t.path)

    def test_reconciled_protection_publication_alias_requires_exact_pair(self):
        import os
        with self._move_fixture() as t:
            self._stale(t)
            state = t.f.read(t.state)
            marker = dict(id=t.path.name, kind='native-owned', transaction=t.meta['transaction'],
                          target=t.meta['native_image'], generation=state['generation'], retired_at=t.now[0])
            unlink = os.unlink
            persist = _native._persist
            linked = []

            def stop_unlink(path, *args, **kwargs):
                temporary = Path(path)
                if temporary.parent == t.protection.parent and temporary.samefile(t.protection):
                    linked.append(temporary)
                    raise OSError('interrupted protection publication')
                return unlink(path, *args, **kwargs)

            def stop_failure_receipt(path, value):
                if linked and value.get('operation') == 'native-retire' and value.get('outcome') == 'incomplete':
                    raise OSError('failure receipt unavailable')
                return persist(path, value)

            with patch.object(os, 'unlink', stop_unlink), patch.object(_native, '_persist', stop_failure_receipt), \
                 self.assertRaisesRegex(OSError, 'protection publication'):
                t.store.move(t.path.name)
            row = t.f.read(t.f.journal)
            archive = t.path / 'native-operations' / row['id'] / 'record.json'
            self.assertEqual(t.f.read(archive), row)
            self.assertEqual(row['outcome'], 'prepared')
            self.assertIs(row['rename_attempted'], False)
            self.assertNotIn('initializing', row)
            sibling, = linked
            self.assertRegex(sibling.name, r'^\.' + t.path.name + r'\.json\.[a-z0-9_]{8}$')
            self.assertEqual(sibling.stat().st_nlink, 2)
            self.assertEqual(sibling.stat().st_mode & 0o777, 0o600)
            self.assertTrue(sibling.samefile(t.protection))
            self.assertEqual(t.f.read(sibling), marker)
            protected = t.protection.read_bytes()
            self._custody(t, t.path)

            # The link pair only belongs to an already published ordinary intent.
            saved = t.f.base / 'missing-journal'
            t.f.journal.rename(saved)
            try:
                self._refuse_restore(t)
            finally:
                saved.rename(t.f.journal)
            wrong = sibling.with_name('.foreign')
            sibling.rename(wrong)
            try:
                self._refuse_restore(t)
            finally:
                wrong.rename(sibling)
            for linked_path in (t.protection, archive, t.f.journal):
                with self.subTest(link=linked_path.name):
                    extra = t.f.base / 'extra'
                    os.link(linked_path, extra)
                    try:
                        self._refuse_restore(t)
                    finally:
                        extra.unlink()
            self._failed_restore_guard(t, t.path)
            self._custody(t, t.path)
            self.assertEqual(t.protection.read_bytes(), protected)
            self.assertTrue(sibling.samefile(t.protection))
            self.assertEqual(sibling.stat().st_nlink, 2)
            self.assertEqual(t.f.read(t.f.journal)['id'], row['id'])
            self._resolve(t, t.path)
            self.assertFalse(sibling.exists())
            self.assertEqual(t.renames, [])

    def test_reconciled_return_retries_new_guard_before_resolution(self):
        with self._move_fixture() as t:
            self._retire(t)
            with self._archive_ahead(t, t.path, 'outcome'):
                self._restore(t)
            intent = t.f.read(t.f.journal)
            owner = intent['id']
            original = intent['current_location']
            location = t.path / 'native-location.json'
            self.assertEqual(t.f.read(location), semantic(original))
            protected = t.protection.read_bytes()
            renames = list(t.renames)
            persist = _native._persist
            t.f.guard_anchor = dict(t.f.anchor, generation=3, root_digest='a' * 64)

            def interrupt(path, value):
                persist(path, value)
                if path == location:
                    raise OSError('new location durable before resolution')

            with patch.object(_native, '_persist', interrupt), self.assertRaisesRegex(OSError, 'before resolution'):
                self._restore(t)
            self._custody(t, t.path)
            self.assertEqual(t.renames, renames)
            self.assertEqual(t.protection.read_bytes(), protected)
            observed = t.f.read(location)
            self.assertEqual(observed, dict(semantic(original), guard=observed['guard']))
            self.assertNotEqual(observed['guard'], original['guard'])
            self._location(t, t.path, owner, observed)
            self.assertNotIn('resolution', t.rows()[owner])
            self.assertEqual(t.rows()[owner]['current_location'], original)

            for field, value in (('operation', t.meta['transaction']), ('collection', 'trash'),
                                 ('file', [0, 0]), ('guard', dict(observed['guard'], core_consumed=False))):
                with self.subTest(field=field), self._substitute(t, location, dict(observed, **{field: value})):
                    self._refuse_restore(t)
            self._failed_restore_guard(t, t.path)
            self.assertEqual(t.f.read(location), observed)
            self.assertEqual(t.protection.read_bytes(), protected)
            self.assertEqual(t.renames, renames)
            t.f.guard_anchor = dict(t.f.anchor, generation=4, root_digest='b' * 64)
            self._resolve(t, t.path)
            self.assertEqual(t.renames, renames)
            self.assertEqual(t.rows()[owner]['current_location'], original)
            self.assertEqual(t.f.read(location)['guard']['generation'], 4)

    def _anchor_race(self, t):
        import errno
        backing = _native._image.with_backing_guard

        def advance(target, callback, expected=None):
            if expected is None:
                return backing(target, callback)
            self.assertEqual(expected, t.f.anchor)
            t.f.guard_anchor = dict(expected, generation=3, root_digest='c' * 64)

            def stale(token):
                token.verify(target)
                error = OSError(errno.ESTALE, 'Native backing anchor changed')
                error.native_anchor_mismatch = True
                error.native_backing_guard = token
                raise error

            return backing(target, stale)

        return patch.object(_native._image, 'with_backing_guard', advance)

    def _reset_before_reconciliation(self, t):
        """Produce a real completed stale reset while the legacy tree is still unbound."""
        self.assertFalse(t.h.h.sidecar.exists())
        self.assertTrue(t.store.enroll(t.path.name)['enrolled'])
        t.store.cleanup_config(enabled=True)
        self._stale(t)
        with self._anchor_race(t):
            result = t.store.cleanup(apply=True)
        self.assertEqual(result['retired'], [])
        self.assertEqual(result['skipped'], [])
        reset, = [row for row in t.rows().values() if row['operation'] == 'native-retire']
        self.assertEqual(reset['outcome'], 'complete')
        self.assertIs(reset['stale_reset'], True)
        self.assertIs(reset['rename_attempted'], False)
        self._close(t, reset['current_guard'])
        self.assertFalse(t.f.journal.exists())
        self.assertFalse(t.protection.exists())
        self.assertFalse(t.trash.exists())
        self.assertEqual(t.renames, [])
        return reset['id']

    def _check_sealed_bytes(self, t):
        import hashlib
        import json

        def digest(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()

        sidecar = t.h.h.sidecar
        binding = json.loads(sidecar.read_bytes())
        self.assertEqual(binding['publication_file_id'], sidecar.lstat().st_ino)
        basis = binding['basis']
        document = t.path / 'native-reconciliations' / (basis['reconciliation'] + '.json')
        self.assertEqual(digest(document), basis['sha256'])
        receipt = json.loads(document.read_bytes())
        self.assertEqual(receipt['id'], basis['reconciliation'])
        scope = receipt['scope']
        raw = json.dumps(scope, sort_keys=True, allow_nan=False).encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), receipt['scope_digest'])
        self.assertEqual(receipt['scope_digest'], basis['scope_digest'])
        self.assertEqual(digest(t.path / 'native-mount.json'), receipt['marker_hash'])
        for name, expected in scope['evidence_hashes'].items():
            self.assertEqual(digest(t.path / name), expected)
        self.assertEqual({entry['id'] for entry in scope['inventory']}, set(t.rows()))
        for entry in scope['inventory']:
            record = t.path / 'native-operations' / entry['id'] / 'record.json'
            self.assertEqual(digest(record), entry['sha256'])
            row = json.loads(record.read_bytes())
            self.assertEqual(row['id'], entry['id'])
            self.assertEqual(row['operation'], entry['action'])

    def test_reconciled_sealed_stale_reset_cannot_become_pending(self):
        with self._move_fixture(seal_reset=True) as t:
            self._check_sealed_bytes(t)
            archive = t.path / 'native-operations' / t.reset_owner / 'record.json'
            original = t.f.snapshot()
            _native.recover_install(t.store, t.path, t.meta)
            self.assertEqual(original, t.f.snapshot())
            t.f.journal.write_bytes(archive.read_bytes())
            t.f.journal.chmod(0o600)
            self.assertNotEqual(t.f.ident(t.f.journal), t.f.ident(archive))
            guards = len(t.f.guard_calls)
            before = t.f.snapshot()
            with self.assertRaises(core.StallionError):
                _native.recover_install(t.store, t.path, t.meta)
            self._refuse_restore(t)
            self.assertEqual(len(t.f.guard_calls), guards)
            self.assertEqual(t.f.snapshot(), before)
            self._check_sealed_bytes(t)
            self._custody(t, t.path, protected=False)
            t.f.journal.rename(t.f.base / 'replayed-journal')
            with core.Store.existing(t.store.root) as (fresh, _):
                self.assertEqual([item['id'] for item in fresh.list()], [t.path.name])
                _native.recover_install(fresh, t.path, t.meta)
            self._check_sealed_bytes(t)

    def test_unbound_legacy_retirement_refuses_before_intent(self):
        with self._move_fixture(schema=None) as t:
            self._stale(t)
            with core.lock(t.store.root / 'locks/retention'):
                pass  # Establish the lazy retention lock before comparing the tree.
            before = t.f.snapshot()
            with self.assertRaisesRegex(core.StallionError, 'requires a current binding') as refusal:
                t.store.move(t.path.name)
            self.assertEqual(before, t.f.snapshot())
            for apply in (False, True):
                result = t.store.cleanup(apply=apply)
                self.assertEqual(result['retired' if apply else 'would_retire'], [])
                self.assertEqual(result['skipped'], [{'id': t.path.name, 'reason': str(refusal.exception)}])
                self.assertEqual(before, t.f.snapshot())
            self.assertEqual(t.renames, [])
            self.assertFalse(t.f.journal.exists())
            self._custody(t, t.path, protected=False)
            self.assertEqual(before, t.f.snapshot())
            self.assertEqual(run(t)['status'], 'current-image-reconciled')
            self._check_sealed_bytes(t)
            for file in [t.h.h.sidecar, *(t.path / 'native-reconciliations').glob('*.json')]:
                t.history[file.relative_to(t.path)] = file.read_bytes()
            self.assertEqual(t.store.move(t.path.name)['retired'], t.path.name)
            self._completed(t, t.trash)
            self._restore(t)
            self._completed(t, t.path)

    def test_unbound_historical_return_requires_exact_enrollment(self):
        for schema in (1, 2):
            with self.subTest(schema=schema), self._move_fixture(schema=schema) as t:
                self._retire(t)
                # Retain the real move chain and model a pre-binding installation in trash.
                for name in ('native-binding.json', 'native-reconciliations'):
                    if (t.trash / name).exists():
                        (t.trash / name).rename(t.f.base / name)
                t.history = {p: data for p, data in t.history.items()
                             if p.parts[0] not in ('native-binding.json', 'native-reconciliations')}
                self._custody(t, t.trash)
                owner = self._restore(t)
                self._custody(t, t.path, protected=False)
                self.assertFalse(t.h.h.sidecar.exists())
                self.assertFalse(t.f.journal.exists())
                location = t.path / 'native-location.json'
                current = t.f.read(location)
                self._location(t, t.path, owner, current)
                self.assertEqual(len(t.renames), 2)
                records = (t.path / 'native-operations').glob('*/record.json')
                history = {p: p.read_bytes() for p in (location, *records)}
                before = t.f.snapshot()
                with t.h.h.renumber():
                    with self.assertRaises(core.StallionError):
                        _native.recover_install(t.store, t.path, t.meta)
                    self.assertEqual(t.h.h.adopt()['status'], 'blocked')
                    if schema == 2:
                        self.assertEqual(run(t)['status'], 'blocked')
                self.assertEqual(before, t.f.snapshot())
                wrong = dict(current, operation=t.meta['transaction'])
                with self._substitute(t, location, wrong):
                    with self.assertRaises(core.StallionError):
                        _native.recover_install(t.store, t.path, t.meta)
                    if schema == 2:
                        self.assertEqual(run(t)['status'], 'blocked')
                    self.assertFalse(t.h.h.sidecar.exists())
                self.assertEqual(before, t.f.snapshot())
                if schema == 2:
                    with self.assertRaisesRegex(core.StallionError, 'binding-close-continuity-unproven'):
                        _native.recover_install(t.store, t.path, t.meta)
                    self.assertEqual(before, t.f.snapshot())
                    self.assertEqual(run(t)['status'], 'current-image-reconciled')
                    self._check_sealed_bytes(t)
                else:
                    _native.recover_install(t.store, t.path, t.meta)
                self.assertEqual(t.f.read(t.h.h.sidecar)['schema'], schema)
                self.assertEqual(len(t.renames), 2)
                self.assertEqual(history, {p: p.read_bytes() for p in history})
                self._completed(t, t.path)

    @contextlib.contextmanager
    def _journal_release_error(self, t, actual, boundary):
        import errno
        journal = t.f.journal
        unlink, sync = Path.unlink, core.sync_directory
        fault = OSError(errno.EIO, 'journal ' + boundary)
        terminal = []

        def remove(path, *args, **kwargs):
            if path == journal:
                row = t.f.read(path)
                archive = actual / 'native-operations' / row['id'] / 'record.json'
                self.assertEqual(t.f.read(archive), row)
                terminal.append((archive, archive.read_bytes(), path.read_bytes()))
                if boundary == 'unlink':
                    raise fault
            return unlink(path, *args, **kwargs)

        def fence(path):
            if path == journal.parent and terminal and not journal.exists():
                raise fault
            return sync(path)

        with patch.object(Path, 'unlink', remove), patch.object(core, 'sync_directory', fence), \
             self.assertRaises(OSError) as caught:
            yield
        self.assertIs(caught.exception, fault)
        (archive, raw, published), = terminal
        self.assertEqual(archive.read_bytes(), raw)
        self.assertEqual(semantic(fault.native_candidate_result), t.f.read(archive))
        self.assertEqual(journal.exists(), boundary == 'unlink')
        if journal.exists():
            self.assertEqual(journal.read_bytes(), published)
        self._custody(t, actual, protected=actual == t.trash)

    def test_move_journal_release_failure_preserves_terminal_evidence(self):
        for action in ('retire', 'return', 'reset', 'resolve'):
            for boundary in ('unlink', 'sync'):
                with self.subTest(action=action, boundary=boundary), self._move_fixture() as t:
                    if action == 'return':
                        self._retire(t)
                    elif action == 'resolve':
                        self._interrupt_move(t, False, 'before')
                    else:
                        self._stale(t)
                    actual = t.trash if action == 'retire' else t.path
                    source = t.trash if action == 'return' else t.path
                    prior = {p.name for p in (source / 'native-operations').iterdir()}
                    calls = len(t.renames)
                    with self._journal_release_error(t, actual, boundary):
                        if action == 'reset':
                            with self._anchor_race(t):
                                t.store.move(t.path.name)
                        else:
                            t.store.move(t.path.name, restore=action in ('return', 'resolve'))
                    self.assertEqual(len(t.renames), calls + int(action in ('retire', 'return')))
                    if action == 'resolve':
                        owner = t.renames[-1][2]
                        self.assertEqual(set(t.rows()), prior)
                    else:
                        owner, = {p.name for p in (actual / 'native-operations').iterdir()} - prior
                    row = t.f.read(actual / 'native-operations' / owner / 'record.json')
                    if action == 'resolve':
                        self.assertEqual(row['resolution']['prior_outcome'], 'incomplete')
                        self.assertNotIn('recovery_failures', row)
                    else:
                        self.assertEqual(row['outcome'], 'complete')
                        self.assertNotIn('error', row)
                    if action == 'reset':
                        self.assertIs(row['stale_reset'], True)
                        self.assertIs(row['rename_attempted'], False)
                        self._close(t, row['current_guard'])
                    if boundary == 'unlink':
                        self._resolve(t, actual)
                    elif action == 'reset':
                        self.assertFalse((t.path / 'native-location.json').exists())
                        _native.recover_install(t.store, t.path, t.meta)
                        self._retire(t)
                        self._restore(t)
                        self._completed(t, t.path)
                    elif action == 'resolve':
                        self._offline(t, t.path, owner)
                    else:
                        self._completed(t, actual)
                        if actual == t.trash:
                            self._restore(t)
                            self._completed(t, t.path)

    def test_move_legacy_incomplete_archive_needs_terminal_custody(self):
        import errno
        from stallionfs import _native_recovery as recovery
        for action in ('retire', 'return', 'reset'):
            with self.subTest(action=action), self._move_fixture() as t:
                if action == 'return':
                    self._retire(t)
                else:
                    self._stale(t)
                actual = t.trash if action == 'retire' else t.path
                with self._journal_release_error(t, actual, 'sync'):
                    with self._anchor_race(t) if action == 'reset' else contextlib.nullcontext():
                        t.store.move(t.path.name, restore=action == 'return')
                archive, = [p for p in (actual / 'native-operations').glob('*/record.json')
                            if p.relative_to(actual) not in t.history]
                row = t.f.read(archive)
                self.assertEqual(row['outcome'], 'complete')
                saved = t.f.base / 'terminal'
                archive.rename(saved)
                archive.write_bytes(saved.read_bytes())
                archive.chmod(0o600)
                # Reproduce the older failure writer after journal unlink. Stop after
                # the archive replacement and before it can recreate the journal.
                operation = _native.Operation.resume(t.store, actual, row)
                fault = OSError(errno.EIO, 'journal sync')
                if action == 'reset':
                    fault = OSError(errno.ESTALE, 'Native backing anchor changed')
                    fault.native_current_guard = row['current_guard']
                    row['reset_error'] = 'OSError'
                persist = _native._persist
                writes = []

                def stop(path, value):
                    writes.append(path)
                    if path == t.f.journal:
                        raise OSError('journal unavailable')
                    persist(path, value)

                with patch.object(_native, '_persist', stop):
                    recovery._failure(fault, operation)
                self.assertEqual(writes, [archive, t.f.journal])
                self.assertFalse(t.f.journal.exists())
                prior = t.f.read(archive)
                self.assertEqual(prior['outcome'], 'incomplete')
                self.assertEqual(prior['error'], {'type': 'OSError', 'message': str(fault)})
                self.assertNotIn('receipt_error', prior)
                before = t.f.snapshot()
                with self.assertRaises(core.StallionError):
                    _native.recover_install(t.store, actual, t.meta)
                weakened = dict(prior)
                if action == 'reset':
                    del weakened['stale_reset'], weakened['current_guard']
                else:
                    del weakened['current_location']
                with self._substitute(t, archive, weakened):
                    self._refuse_restore(t)
                self._failed_restore_guard(t, actual)
                self.assertEqual(before, t.f.snapshot())
                self._custody(t, actual, protected=actual == t.trash)
                self._resolve(t, actual, orphan=prior['id'])

    @contextlib.contextmanager
    def _changed_document(self, t, document):
        """Replace one JSON space on an admitted private copy without resizing it."""
        saved = t.f.base / 'original'
        document.rename(saved)
        try:
            document.write_bytes(saved.read_bytes())
            document.chmod(0o600)
            inode = document.stat().st_ino
            snapshots = []

            def change():
                offset = saved.read_bytes().index(b'": ') + 2
                with document.open('r+b') as stream:
                    stream.seek(offset)
                    stream.write(b'\t')
                self.assertEqual(document.stat().st_ino, inode)
                self.assertEqual(document.stat().st_size, saved.stat().st_size)
                self.assertNotEqual(document.read_bytes(), saved.read_bytes())
                self.assertEqual(t.f.read(document), t.f.read(saved))
                snapshots.append(t.f.snapshot())

            yield change
            after_change, = snapshots
            self.assertEqual(t.f.snapshot(), after_change)
        finally:
            saved.replace(document)

    def test_move_rechecks_raw_history_before_rename_and_failure_receipt(self):
        for point in ('activation', 'callback', 'failure', 'attempted'):
            with self.subTest(point=point), self._move_fixture() as t:
                self._stale(t)
                marker = t.f.read(t.path / 'native-mount.json')
                document = t.path / 'native-operations' / marker['operation'] / 'record.json'
                persist = _native._persist
                backing = _native._image.with_backing_guard
                fault = OSError('guard callback interrupted')

                def published(path, value):
                    persist(path, value)
                    if path == t.f.journal and 'initializing' not in value and (
                            point == 'activation' or point == 'attempted' and value['rename_attempted']):
                        change()

                def guard(target, callback, expected=None):
                    if expected is None or point not in ('callback', 'failure'):
                        return backing(target, callback, expected)

                    def held(token):
                        token.verify(target)
                        change()
                        if point == 'failure':
                            fault.native_backing_guard = token
                            raise fault
                        return callback(token)

                    return backing(target, held, expected)

                with self._changed_document(t, document) as change, patch.object(_native, '_persist', published), \
                     patch.object(_native._image, 'with_backing_guard', guard), \
                     self.assertRaises(OSError if point == 'failure' else core.StallionError) as caught:
                    t.store.move(t.path.name)
                if point == 'failure':
                    self.assertIs(caught.exception, fault)
                    self._close(t, fault.native_current_guard)
                self.assertEqual(t.renames, [])
                self._custody(t, t.path, protected=point != 'activation')
                row = t.f.read(t.f.journal)
                self.assertEqual(row['outcome'], 'prepared')
                self.assertIs(row['rename_attempted'], point == 'attempted')
                self.assertEqual(row, t.rows()[row['id']])
                self._resolve(t, t.path)

    def test_move_recovery_rechecks_immutable_bytes_before_writes(self):
        for schema in (1, 2):
            with self.subTest(schema=schema), self._move_fixture(schema=schema) as t:
                self._interrupt_move(t, False, 'before')
                prior = t.f.snapshot()
                backing, sync = _native._image.with_backing_guard, core.sync_directory
                docs = [t.path / 'native-create.json', t.path / 'native-install.json'] if schema == 1 else [
                    next((t.path / 'native-reconciliations').glob('*.json'))]
                for document in docs:
                    for point in ('guard', 'failure', 'fence'):
                        with self.subTest(document=document.name, point=point):
                            fault = OSError('recovery guard interrupted')

                            def guarded(target, callback, *args):
                                result = backing(target, callback, *args)
                                if point != 'fence':
                                    change()
                                    if point == 'failure':
                                        raise fault
                                return result

                            def fenced(path):
                                sync(path)
                                if point == 'fence' and path == t.trash.parent:
                                    change()

                            with self._changed_document(t, document) as change, \
                                 patch.object(_native._image, 'with_backing_guard', guarded), \
                                 patch.object(core, 'sync_directory', fenced), \
                                 self.assertRaises(OSError if point == 'failure' else core.StallionError) as caught:
                                self._restore(t)
                            if point == 'failure':
                                self.assertIs(caught.exception, fault)
                                self._close(t, fault.native_current_guard)
                            self.assertEqual(t.f.snapshot(), prior)
                            self.assertEqual(len(t.renames), 1)
                            self._custody(t, t.path)
                self._resolve(t, t.path)

    def test_move_recovery_fences_absent_protection_before_journal_release(self):
        with self._move_fixture() as t:
            self._interrupt_move(t, False, 'before')
            owner = t.f.read(t.f.journal)['id']
            sync, unlink = core.sync_directory, Path.unlink
            events = []

            def fence(path):
                if path == t.protection.parent:
                    self.assertFalse(t.protection.exists())
                    self.assertTrue(t.f.journal.exists())
                    if len(events) < 2:
                        events.append('failed')
                        raise OSError('protection sync')
                    sync(path)
                    events.append('fenced')
                else:
                    sync(path)

            def remove(path, *args, **kwargs):
                if path == t.f.journal:
                    events.append('released')
                return unlink(path, *args, **kwargs)

            with patch.object(core, 'sync_directory', fence), patch.object(Path, 'unlink', remove):
                for attempt in (1, 2):
                    with self.assertRaisesRegex(OSError, 'protection sync'):
                        self._restore(t)
                    self.assertEqual(events, ['failed'] * attempt)
                    self._custody(t, t.path, protected=False)
                    row = t.f.read(t.f.journal)
                    self.assertEqual(row, t.rows()[owner])
                    self.assertEqual(row['recovery_failures'], attempt)
                    self.assertEqual(row['last_recovery_error']['message'], 'protection sync')
                    self._location(t, t.path, owner, row['resolution']['current_location'])
                    self.assertEqual(len(t.renames), 1)
                self._resolve(t, t.path)
            self.assertEqual(events, ['failed', 'failed', 'fenced', 'released'])

    def test_unbound_prepared_retirement_preserves_idle_until_explicit_restore(self):
        with self._move_fixture(schema=None) as t:
            # An unbound anchor change can start a nonmoving reset. Stop before
            # its result, then retain the archive-only state of the older writer.
            with self._anchor_race(t):
                archive, row = self._prepare_move(t, boundary='archive', automatic=True)
            t.f.journal.rename(t.f.base / 'unpublished')
            baseline = t.f.read(t.state)
            self.assertEqual(baseline['native_idle']['anchor'], t.f.anchor)
            self.assertNotEqual(baseline['native_idle']['anchor'], t.f.guard_anchor)
            self.assertFalse(t.h.h.sidecar.exists())
            self.assertFalse(t.f.journal.exists())
            before = t.f.snapshot()
            with self.assertRaises(core.StallionError):
                t.store.enroll(t.path.name)
            self.assertEqual(t.f.snapshot(), before)
            self.assertEqual(t.store.cleanup(apply=True)['retired'], [])
            self.assertEqual(t.f.snapshot(), before)
            self._failed_restore_guard(t, t.path)
            self.assertEqual(t.f.snapshot(), before)
            self.assertEqual(t.f.read(t.state), baseline)

            guards = len(t.f.guard_calls)
            self.assertEqual(self._restore(t), row['id'])
            self.assertGreater(len(t.f.guard_calls), guards)
            self.assertEqual(t.renames, [])
            self._custody(t, t.path, protected=False)
            self.assertFalse(t.f.journal.exists())
            self.assertFalse(t.h.h.sidecar.exists())
            self.assertNotIn('native_idle', t.f.read(t.state))
            resolved = t.f.read(archive)
            resolution = resolved.pop('resolution')
            self.assertEqual(resolved, row)
            self.assertEqual(resolution['prior_outcome'], 'prepared')
            current = resolution['current_location']
            self._location(t, t.path, row['id'], current)
            self.assertEqual(current, t.f.read(t.path / 'native-location.json'))
            before = t.f.snapshot()
            with self.assertRaisesRegex(core.StallionError, 'binding-close-continuity-unproven'):
                _native.recover_install(t.store, t.path, t.meta)
            self.assertEqual(t.f.snapshot(), before)
            self.assertEqual(run(t)['status'], 'current-image-reconciled')
            self._check_sealed_bytes(t)
            self.assertEqual(self._offline(t, t.path, row['id']), current)

    def test_schema1_retirement_keeps_first_use_proof_through_admission(self):
        for automatic, change in ((False, 'acceptance'), (False, 'identity'), (True, 'identity'),
                                  (True, 'whitespace'), (True, 'retention')):
            with self.subTest(automatic=automatic, change=change), self._move_fixture(schema=1) as t:
                proof = t.path / 'native-install.json'
                saved = t.f.base / 'original'
                proof.rename(saved)
                raw = saved.read_bytes()
                proof.write_bytes(raw)
                proof.chmod(0o600)
                inode = proof.stat().st_ino
                accepted = t.f.read(proof)
                self.assertIs(accepted['first_use']['accepted'], True)
                generation = self._stale(t)
                with core.lock(t.store.root / 'locks/retention'):
                    pass
                before = t.f.snapshot()
                backing, retention = _native._image.with_backing_guard, t.store._retention
                guards, changed = [], []

                def substitute():
                    self.assertEqual(t.f.snapshot(), before)
                    if change in ('identity', 'retention'):
                        replacement = t.f.base / 'replacement'
                        replacement.write_bytes(raw)
                        replacement.chmod(0o600)
                        replacement.replace(proof)
                        self.assertNotEqual(proof.stat().st_ino, inode)
                        self.assertEqual(proof.read_bytes(), raw)
                    else:
                        if change == 'acceptance':
                            accepted['first_use']['accepted'] = False
                            proof.write_bytes(raw.replace(b'"accepted": true', b'"accepted": false', 1))
                        else:
                            proof.write_bytes(raw.replace(b'": ', b'":\t', 1))
                            self.assertEqual(proof.stat().st_size, len(raw))
                        self.assertNotEqual(proof.read_bytes(), raw)
                        self.assertEqual(proof.stat().st_ino, inode)
                    self.assertEqual(t.f.read(proof), accepted)
                    changed.append(t.f.snapshot())

                def guarded(target, callback, expected=None):
                    if guards:
                        return backing(target, callback, expected)
                    self.assertEqual(target['directory'], str(t.path))

                    def held(token):
                        guards.append(token)
                        return callback(token)

                    result = backing(target, held, expected)
                    self._close(t, guards[0].close_result, target)
                    if change != 'retention':
                        substitute()
                    return result

                @contextlib.contextmanager
                def admission():
                    with retention():
                        # After selection and slot admission, before the first intent.
                        if change == 'retention' and guards and not changed:
                            substitute()
                        yield

                with patch.object(_native._image, 'with_backing_guard', guarded), \
                     patch.object(t.store, '_retention', admission):
                    if automatic:
                        result = t.store.cleanup(apply=True)
                        self.assertEqual(result['retired'], [])
                        skipped, = result['skipped']
                        self.assertEqual(skipped['id'], t.path.name)
                        self.assertTrue(skipped['reason'])
                    else:
                        with self.assertRaises(core.StallionError):
                            t.store.move(t.path.name)
                after_change, = changed
                self.assertEqual(t.f.snapshot(), after_change)
                self.assertEqual(t.renames, [])
                self.assertFalse(t.f.journal.exists())
                saved.replace(proof)
                self._custody(t, t.path, protected=False)
                if automatic:
                    result = t.store.cleanup(apply=True)
                    self.assertEqual(result['retired'], [t.path.name])
                    self.assertEqual(result['skipped'], [])
                else:
                    self.assertEqual(t.store.move(t.path.name)['retired'], t.path.name)
                self.assertEqual(t.f.read(t.protection)['generation'], generation)
                self._completed(t, t.trash)
                self._restore(t)
                self._completed(t, t.path)
                self.assertEqual(len(t.renames), 2)

    def _catalog_history(self, t):
        target = dict(directory=str(t.path), component='image.sfs', parent=t.f.ident(t.path),
                      file=t.f.ident(t.path / 'image.sfs'), uuid=t.meta['native_image']['uuid'])
        anchor = t.f.guard_anchor

        def receipt(phase, coverage):
            return dict(anchor, device=target['file'][0], inode=target['file'][1], uuid=target['uuid'],
                        physical_end=anchor['committed_end'], status=0, phase=phase, coverage=coverage,
                        system_errno=0, incomplete_reason=0, limit_reason=0, fence_attempted=0,
                        fence_succeeded=0, transaction_active=False, poisoned=False)

        response = dict(ok=True, operation='snapshots', error_code=0, committed=False, commit_attempted=False,
                        outcome='not_committed', opened_receipt=receipt(5, 2), receipt=receipt(0, 3),
                        staged_receipt=None, abort_attempted=False, abort_receipt=None, close_attempted=True,
                        close_receipt=receipt(15, 0), path_errno=0, guard_close_errno=0, deadline_expired=False,
                        interrupted=False, view=0, recovery_view=0, snapshot=None, recovery=None, snapshots=[],
                        identity=dict(file=target['file'], uuid=target['uuid']))

        def snapshots(current):
            self.assertEqual(current, target)
            return copy.deepcopy(response)

        original = set(t.rows())
        with patch.object(_native._image, 'snapshots', snapshots):
            for _ in range(130):
                self.assertEqual(t.store.snapshots(t.path.name), [])
        rows = t.rows()
        added = sorted(set(rows) - original)
        self.assertEqual(len(added), 130)
        for owner in added:
            row = rows[owner]
            self.assertEqual(row['id'], owner)
            self.assertEqual(row['operation'], 'native-catalog-observe')
            self.assertEqual(row['target'], target)
            self.assertEqual(row['outcome'], 'complete')
            self.assertIs(row['bridge_attempted'], True)
            self.assertEqual(row['native_image_result'], response)
            archive = Path('native-operations') / owner / 'record.json'
            t.history[archive] = (t.path / archive).read_bytes()
        self.assertFalse(t.f.journal.exists())
        self._custody(t, t.path, protected=False)
        return Path('native-operations') / added[-1] / 'record.json'

    def _reject_changed_catalog_custody(self, t, record):
        backing = _native._image.with_backing_guard
        before = t.f.snapshot()

        def change_archive(*args):
            result = backing(*args)
            change()
            return result

        with self._changed_document(t, record) as change, \
             patch.object(_native._image, 'with_backing_guard', change_archive), \
             self.assertRaises(core.StallionError):
            self._restore(t)
        self.assertEqual(t.f.snapshot(), before)

        primary = OSError('interrupted recovery guard')
        displaced = t.f.base / 'displaced'
        directory = record.parent
        changed = []

        def fail_guard(target, callback, *args):
            def held(token):
                primary.native_backing_guard = token
                return callback(token)

            backing(target, held, *args)
            # Keep the same file and bytes but change the owning operation directory.
            file_id = t.f.ident(record)
            directory.rename(displaced)
            directory.mkdir(mode=0o700)
            (displaced / record.name).rename(record)
            self.assertEqual(t.f.ident(record), file_id)
            self.assertNotEqual(t.f.ident(directory), t.f.ident(displaced))
            changed.append(t.f.snapshot())
            raise primary

        try:
            with patch.object(_native._image, 'with_backing_guard', fail_guard), self.assertRaises(OSError) as caught:
                self._restore(t)
            self.assertIs(caught.exception, primary)
            self.assertIsInstance(primary.__cause__, core.StallionError)
            self._close(t, primary.native_current_guard)
            self.assertEqual(changed, [t.f.snapshot()])
        finally:
            if displaced.exists():
                record.rename(displaced / record.name)
                directory.rmdir()
                displaced.rename(directory)
        self.assertEqual(t.f.snapshot(), before)
        self._custody(t, t.path, protected=False)

    def test_schema1_move_recovery_with_130_catalog_records_at_256_descriptors(self):
        import threading
        try:
            import resource
        except ImportError:
            self.skipTest('Process descriptor limits unavailable')
        if not hasattr(resource, 'RLIMIT_NOFILE'):
            self.skipTest('No process descriptor limit')
        limit = resource.RLIMIT_NOFILE
        original = resource.getrlimit(limit)
        soft = original[0]
        if soft != resource.RLIM_INFINITY and soft < 256:
            self.skipTest('The test never raises the initial descriptor limit')

        if soft != 256 and (threading.current_thread() is not threading.main_thread() or threading.active_count() != 1):
            try:
                _isolated_catalog_case()
            finally:
                self.assertEqual(resource.getrlimit(limit), original)
            return
        self._catalog_descriptor_case()

    def _catalog_descriptor_case(self):
        import resource
        import threading
        limit = resource.RLIMIT_NOFILE
        original = resource.getrlimit(limit)
        soft, hard = original
        self.assertTrue(soft == resource.RLIM_INFINITY or soft >= 256)
        with self._move_fixture(schema=1) as t:
            catalog = self._catalog_history(t)
            if soft != 256:
                self.assertIs(threading.current_thread(), threading.main_thread())
                self.assertEqual(threading.active_count(), 1)
            self.assertEqual(resource.getrlimit(limit), original)
            try:
                if soft != 256:
                    resource.setrlimit(limit, (256, hard))
                self.assertEqual(resource.getrlimit(limit), (256, hard))
                actual = self._interrupt_move(t, False, 'after')
                self.assertEqual(actual, t.trash)
                owner = t.f.read(t.f.journal)['id']
                self.assertEqual(t.renames, [(t.path, t.trash, owner)])
                self._resolve(t, actual)
                self.assertEqual(len(t.renames), 2)
                retained = Path('native-operations') / owner / 'record.json'
                resolved = t.f.read(t.path / retained)
                self.assertEqual(resolved['outcome'], 'incomplete')
                self.assertEqual(resolved['resolution']['prior_outcome'], 'incomplete')
                t.history[retained] = (t.path / retained).read_bytes()

                # The next intent has its initial journal but no canonical archive yet.
                archive, row = self._prepare_move(t, boundary='directory')
                self._reject_changed_catalog_custody(t, t.path / catalog)
                self.assertFalse(archive.exists())
                self.assertEqual(len(t.renames), 2)
                guards = len(t.f.guard_calls)
                self.assertEqual(self._restore(t), row['id'])
                self.assertGreater(len(t.f.guard_calls), guards)
                self.assertEqual(len(t.renames), 2)
                recovered = t.f.read(archive)
                resolution = recovered.pop('resolution')
                self.assertEqual(recovered, row)
                self.assertEqual(resolution['prior_outcome'], 'prepared')
                self.assertEqual(self._offline(t, t.path, row['id']), semantic(resolution['current_location']))
                self.assertEqual(resource.getrlimit(limit), (256, hard))
            finally:
                if soft != 256:
                    resource.setrlimit(limit, original)
                self.assertEqual(resource.getrlimit(limit), original)
        self._catalog_verified = True

    @contextlib.contextmanager
    def _replace_empty_collection(self, t, actual):
        empty = t.trash.parent if actual == t.path else t.path.parent
        saved = t.f.base / 'original-collection'
        calls = list(t.renames)
        snapshots = []

        def replace():
            self.assertFalse(snapshots)
            self.assertEqual(list(empty.iterdir()), [])
            before = t.f.snapshot()
            empty.rename(saved)
            empty.mkdir(mode=0o700)
            self.assertNotEqual(t.f.ident(empty), t.f.ident(saved))
            snapshots.append((before, t.f.snapshot()))

        try:
            yield replace
            (before, after), = snapshots
            self.assertEqual(t.renames, calls)
            self.assertEqual(t.f.snapshot(), after)
            self._custody(t, actual)
        finally:
            if saved.exists() and not any(empty.iterdir()):
                saved.replace(empty)
        self.assertEqual(t.f.snapshot(), before)

    def test_move_rechecks_empty_destination_through_attempted_publication(self):
        for returning in (False, True):
            for point in ('journal', 'published'):
                with self.subTest(returning=returning, point=point), self._move_fixture() as t:
                    if returning:
                        self._retire(t)
                    else:
                        self._stale(t)
                    source, destination = (t.trash, t.path) if returning else (t.path, t.trash)
                    persist, publish = _native._persist, _native.Operation.persist
                    attempted = []

                    def substitute():
                        self.assertTrue(t.f.guard_active)
                        row = t.f.read(t.f.journal)
                        self.assertEqual(row['operation'], 'native-return' if returning else 'native-retire')
                        self.assertEqual(row['outcome'], 'prepared')
                        self.assertIs(row['rename_attempted'], True)
                        self.assertNotIn('current_location', row)
                        self.assertEqual(row['source_location']['parent'], t.f.ident(source.parent))
                        self.assertEqual(row['destination_location']['parent'], t.f.ident(destination.parent))
                        archive = source / 'native-operations' / row['id'] / 'record.json'
                        self.assertEqual(archive.read_bytes(), t.f.journal.read_bytes())
                        attempted.append(row)
                        replace()

                    def persisted(path, value):
                        persist(path, value)
                        if point == 'journal' and path == t.f.journal and value.get('rename_attempted') and not attempted:
                            substitute()

                    def published(operation):
                        publish(operation)
                        if point == 'published' and operation.record.get('rename_attempted') and not attempted:
                            substitute()

                    with self._replace_empty_collection(t, source) as replace:
                        with patch.object(_native, '_persist', persisted), \
                             patch.object(_native.Operation, 'persist', published), \
                             self.assertRaises(core.StallionError) as caught:
                            t.store.move(t.path.name, restore=returning)
                        self._close(t, caught.exception.native_current_guard)
                        self._refuse_restore(t)
                    row, = attempted
                    self.assertEqual(t.f.read(t.f.journal), row)
                    self._resolve(t, source)
                    self.assertEqual(t.rows()[row['id']]['resolution']['prior_outcome'], 'prepared')

    def test_move_recovery_rechecks_both_collections_before_writes(self):
        for returning in (False, True):
            for side in ('before', 'after'):
                with self.subTest(returning=returning, side=side), self._move_fixture(schema=1) as t:
                    actual = self._interrupt_move(t, returning, side)
                    destination = t.path if returning else t.trash
                    before = t.f.snapshot()
                    backing, sync = _native._image.with_backing_guard, core.sync_directory
                    for point in ('guard', 'fence'):
                        for failing in (False, True):
                            with self.subTest(point=point, failing=failing):
                                fault = OSError('interrupted recovery ' + point)
                                tokens = []

                                def substitute():
                                    self.assertEqual(t.f.snapshot(), before)
                                    replace()
                                    if failing:
                                        raise fault

                                def guarded(target, callback, *args):
                                    def held(token):
                                        tokens.append(token)
                                        return callback(token)

                                    result = backing(target, held, *args)
                                    self._close(t, tokens[0].close_result, target)
                                    if point == 'guard':
                                        if failing:
                                            fault.native_backing_guard = tokens[0]
                                        substitute()
                                    return result

                                def fenced(path):
                                    sync(path)
                                    if point == 'fence' and path == destination.parent:
                                        substitute()

                                with self._replace_empty_collection(t, actual) as replace, \
                                     patch.object(_native._image, 'with_backing_guard', guarded), \
                                     patch.object(core, 'sync_directory', fenced), \
                                     self.assertRaises(OSError if failing else core.StallionError) as caught:
                                    self._restore(t)
                                self.assertEqual(len(tokens), 1)
                                if failing:
                                    self.assertIs(caught.exception, fault)
                                    self.assertIsInstance(fault.__cause__, core.StallionError)
                                    if point == 'guard':
                                        self._close(t, fault.native_current_guard)
                                self.assertEqual(t.f.snapshot(), before)
                    self._resolve(t, actual)

    def test_scope_changes_and_new_unknown_rows_refuse(self):
        with owned() as t:
            legacy(t)
            self.assertEqual(run(t)['status'], 'current-image-reconciled')
            row_path = next((t.path / 'native-operations').glob('*/record.json'))
            original = row_path.read_bytes()
            row = t.f.read(row_path); row['extra'] = 'changed'
            t.f.save(row_path, row)
            with self.assertRaises(core.StallionError): _native.recover_install(t.store, t.path, t.meta)
            row_path.write_bytes(original)
            _native.recover_install(t.store, t.path, t.meta)

    def test_receipt_before_binding_retry_and_guard_failure(self):
        with owned() as t:
            legacy(t)
            with patch.object(binding, 'publish', side_effect=OSError('owned binding fault')):
                result = run(t)
            self.assertEqual(result['status'], 'blocked')
            self.assertFalse(t.h.h.sidecar.exists())
            receipts = list((t.path / 'native-reconciliations').glob('*.json'))
            self.assertEqual(len(receipts), 1)
            self.assertEqual(run(t)['status'], 'current-image-reconciled')
            self.assertEqual(receipts, list((t.path / 'native-reconciliations').glob('*.json')))
        with owned() as t:
            legacy(t)
            with patch.object(_native, 'guarded', side_effect=OSError('owned guard fault')):
                self.assertEqual(run(t)['status'], 'blocked')
            self.assertFalse(t.h.h.sidecar.exists())
            self.assertFalse((t.path / 'native-reconciliations').exists())

    def test_public_reconciliation_budgets_and_authority(self):
        from stallionfs import _native_create_recovery as admission
        for key in ('MAX_DOCUMENT_BYTES', 'MAX_TOTAL_BYTES', 'MAX_ENTRIES'):
            with self.subTest(key=key), owned() as t:
                legacy(t)
                before = {p: p.read_bytes() for p in t.path.rglob('*') if p.is_file()}
                with patch.object(admission, key, 1): self.assertEqual(run(t)['status'], 'blocked')
                self.assertEqual(before, {p: p.read_bytes() for p in before})
                self.assertFalse(t.h.h.sidecar.exists())

    def test_cli_mutual_exclusion_and_explicit_dispatch(self):
        import contextlib
        import io
        from stallionfs.__main__ import main
        for extra in (['--adopt-current', '2' * 32], ['--continue', '2' * 32], ['--purge', '2' * 32], ['--confirm']):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit): main(['creations', '1' * 32, '--reconcile-current', '2' * 32, *extra])
        with owned() as t:
            legacy(t)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = main(['--root', str(t.store.root), '--json', 'creations', t.path.name,
                             '--reconcile-current', t.meta['transaction']])
            self.assertEqual(code, 0, output.getvalue())
            self.assertIn('current-image-reconciled', output.getvalue())

    def test_receipt_scope_and_guard_substitutions_refuse(self):
        for change in ('version', 'endpoint', 'hash', 'target', 'generation', 'duplicate'):
            with self.subTest(change=change), owned() as t:
                legacy(t)
                with patch.object(binding, 'publish', side_effect=OSError('owned stop before binding')):
                    self.assertEqual(run(t)['status'], 'blocked')
                location = next((t.path / 'native-reconciliations').glob('*.json'))
                receipt = t.f.read(location)
                if change == 'version': receipt['schema'] = True
                elif change == 'endpoint': receipt['scope']['endpoints'].append('f' * 32)
                elif change == 'hash': receipt['scope']['inventory'][0]['sha256'] = '0' * 64
                elif change == 'target': receipt['scope']['target']['file'][1] += 1
                elif change == 'generation': receipt['guard']['generation'] = 0
                else:
                    receipt['id'] = 'f' * 32
                    location = location.parent / (receipt['id'] + '.json')
                t.f.save(location, receipt)
                self.assertEqual(run(t)['status'], 'blocked')
                self.assertFalse(t.h.h.sidecar.exists())

    def test_new_unknown_operation_is_not_covered_by_old_scope(self):
        with owned() as t:
            legacy(t)
            self.assertEqual(run(t)['status'], 'current-image-reconciled')
            row = copy.deepcopy(next(iter(t.rows().values())))
            row.update(id='f' * 32, outcome='incomplete', previous_unresolved=None, helpers=[])
            directory = t.path / 'native-operations' / row['id']; directory.mkdir(mode=0o700)
            t.f.save(directory / 'record.json', row)
            with self.assertRaises(core.StallionError): _native.recover_install(t.store, t.path, t.meta)

    def test_bound_readback_rejects_duplicate_receipt_and_changed_basis(self):
        for change in ('duplicate', 'basis'):
            with self.subTest(change=change), owned() as t:
                legacy(t)
                self.assertEqual(run(t)['status'], 'current-image-reconciled')
                if change == 'duplicate':
                    location = next((t.path / 'native-reconciliations').glob('*.json'))
                    row = t.f.read(location); row['id'] = 'f' * 32
                    t.f.save(location.parent / (row['id'] + '.json'), row)
                else:
                    row = t.f.read(t.h.h.sidecar); row['basis']['scope_digest'] = '0' * 64
                    t.f.save(t.h.h.sidecar, row)
                with self.assertRaises(core.StallionError): _native.recover_install(t.store, t.path, t.meta)

    def test_receipt_publication_faults_and_interrupt_never_publish_binding(self):
        import os
        from stallionfs import _scan
        for boundary in ('rename', 'directory-sync', 'guard-interrupt'):
            with self.subTest(boundary=boundary), owned() as t:
                legacy(t)
                before = {p:p.read_bytes() for p in t.path.rglob('*') if p.is_file()}
                sync = os.fsync
                fired = []
                def fail_sync(fd):
                    directory = t.path / 'native-reconciliations'
                    if directory.exists() and os.fstat(fd).st_ino == directory.stat().st_ino and not fired:
                        fired.append(True); raise OSError('owned receipt directory sync fault')
                    return sync(fd)
                if boundary == 'rename':
                    with patch.object(_scan, '_publish_no_replace', side_effect=OSError('owned receipt publication fault')):
                        self.assertEqual(run(t)['status'], 'blocked')
                elif boundary == 'directory-sync':
                    with patch.object(os, 'fsync', fail_sync): self.assertEqual(run(t)['status'], 'blocked')
                    self.assertTrue(fired)
                else:
                    with patch.object(_native, 'guarded', side_effect=KeyboardInterrupt()):
                        with self.assertRaises(KeyboardInterrupt): run(t)
                self.assertFalse(t.h.h.sidecar.exists())
                self.assertEqual(before, {p:p.read_bytes() for p in before})
                self.assertEqual(run(t)['status'], 'current-image-reconciled')

    def test_public_legacy_refusals_do_not_waive_other_predicates(self):
        import contextlib
        for boundary in ('initial-probe', 'unknown-helper', 'pending', 'mounted', 'location',
                         'protection', 'transaction', 'target', 'installation-binding'):
            with self.subTest(boundary=boundary), owned() as t:
                old_binding = t.h.h.sidecar.read_bytes()
                if boundary == 'initial-probe':
                    proof = t.f.read(t.path / 'native-install.json'); proof['first_use'] = {'accepted': False}
                    t.f.save(t.path / 'native-install.json', proof)
                legacy(t)
                rows = t.rows()
                endpoint = next(r for r in rows.values() if r['operation'] == 'native-mount' and r['outcome'] == 'complete')
                if boundary == 'initial-probe':
                    del endpoint['write_probe']
                    t.f.save(t.path / 'native-operations' / endpoint['id'] / 'record.json', endpoint)
                elif boundary == 'unknown-helper':
                    endpoint['helpers'][-1].update(outcome='unknown', reaped=False)
                    t.f.save(t.path / 'native-operations' / endpoint['id'] / 'record.json', endpoint)
                elif boundary == 'pending': t.f.save(t.store.root / 'journals' / (t.path.name + '.json'), endpoint)
                elif boundary == 'location': t.f.save(t.path / 'native-location.json', {})
                elif boundary == 'protection': t.f.save(t.store.root / 'protected' / (t.path.name + '.json'), {})
                elif boundary == 'target':
                    meta = t.f.read(t.path / 'meta.json'); meta['native_image']['file'][1] += 1
                    t.f.save(t.path / 'meta.json', meta)
                elif boundary == 'installation-binding': t.h.h.sidecar.write_bytes(old_binding)
                before = {p:p.read_bytes() for p in t.store.root.rglob('*') if p.is_file()}
                with patch.object(core.Store, '_no_mounts', side_effect=core.StallionError('owned mounted exclusion')) if boundary == 'mounted' else contextlib.nullcontext():
                    result = (reconcile.reconcile_current(t.store.root, t.path.name, 'f' * 32)
                              if boundary == 'transaction' else run(t))
                self.assertEqual(result['status'], 'blocked', result)
                self.assertEqual(before, {p:p.read_bytes() for p in before})
                if boundary != 'installation-binding': self.assertFalse(t.h.h.sidecar.exists())

    def test_fresh_legacy_guard_advancement_and_conflicts(self):
        for mode in ('advance', 'lower', 'conflict'):
            with self.subTest(mode=mode), owned() as t:
                legacy(t)
                t.f.guard_anchor = dict(t.f.anchor, generation=3 if mode == 'advance' else 1 if mode == 'lower' else 2,
                                        root_digest='c' * 64)
                result = run(t)
                self.assertEqual(result['status'], 'current-image-reconciled' if mode == 'advance' else 'blocked', result)
                if mode == 'advance':
                    self.assertEqual(t.f.read(t.h.h.sidecar)['anchor']['generation'], 3)
                else:
                    self.assertFalse(t.h.h.sidecar.exists())
                    self.assertFalse((t.path / 'native-reconciliations').exists())
