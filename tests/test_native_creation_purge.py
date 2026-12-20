"""Real locked disposal controls on tiny owned trees; no image or Git actor."""
import contextlib
import errno
import io
import json
import multiprocessing
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch
import uuid

from stallionfs import core, _native_create_request as request, _native_create_recovery as recovery
from stallionfs import _native_creation_purge as purge, _native_create_authority as authority, _bundle
from stallionfs import _native, _native_create_git as git
from stallionfs._bundle import GIT_CONTRACT, PUBLISHER_TEAM
from stallionfs.__main__ import main


class CreationDisposal(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sfs-disposal-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.root = self.base / "selected store's path"
        self.store = core.Store(self.root)
        self.seed = 'b' * 64
        self.seed_path = self.root / 'seeds' / self.seed
        self.seed_path.mkdir(mode=0o700)
        from native_writer_fixture import INPUT, qualify
        qualify(self)
        self.contract = {**GIT_CONTRACT, 'input_inventory_sha256': INPUT, 'payload_entries': 239, 'payload_sha256': '1' * 64,
            'descriptor_sha256': '2' * 64, 'executable_sha256': '3' * 64,
            'source_build_id': '4' * 64, 'publisher': PUBLISHER_TEAM}

    def attempt(self, *, replacement=True):
        workspace, transaction = uuid.uuid4().hex, uuid.uuid4().hex
        with core.lock(self.root / '.lock') as store, core.lock(self.root / 'locks' / ('seed-' + self.seed)) as seed:
            with request.prepare_controller(self.root, (store, seed), self.seed_path,
                    {'id': self.seed, 'commit': '5' * 40}, workspace=workspace, transaction=transaction,
                    name='', jobs=1, capacity=1, budget=None, install_profile=None, host=None,
                    runtime=self.contract) as (a, spec, record):
                request.phase(a, self.root / 'journals' / (workspace + '.json'), record, 'clone')
        stage = Path(record['stage'])
        repo = stage / 'input/repo'; repo.mkdir(); (repo / 'data').write_bytes(b'owned disposable input')
        if replacement:
            self.retry_to_preflight(record)
        return record

    def retry_to_preflight(self, record, *, interrupted=False):
        # Use the real reservation, controller, and phase publications. Stop
        # before the first helper launch, or earlier at an injected crash.
        seed = self.seed_path, {'id': self.seed, 'commit': '5' * 40}
        with patch.object(git, 'qualified_runtime', return_value={'contract': self.contract}), \
                patch.object(core.Store, 'object', return_value=seed), \
                patch.object(_native, 'preflight_create', side_effect=OSError('preflight stopped')) as preflight:
            result = recovery.continue_creation(self.root, record['workspace'], record['transaction'])
        self.assertEqual(result['status'], 'blocked', result)
        self.assertEqual(preflight.call_count, 0 if interrupted else 1, result)
        record['replacement'] = core.read_json(self.paths(record)[0])['replacement']
        return record['replacement']

    def paths(self, record):
        return self.root / 'journals' / (record['workspace'] + '.json'), self.root / 'lifecycle' / (record['workspace'] + '.json')

    def call(self, record, confirm=True):
        return purge.purge_creation(self.root, record['workspace'], record['transaction'], confirm=confirm)

    def snapshot(self):
        return {str(path.relative_to(self.root)): (path.lstat().st_ino, path.lstat().st_mode,
                os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None)
                for path in self.root.rglob('*')}

    def cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {'STALLIONFS_HOME': str(self.base / 'conflicting root')}), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main(['--root', str(self.root), *args])
        return status, stdout.getvalue(), stderr.getvalue()

    def inspect_interrupted(self, record):
        before = self.snapshot()
        for target in (record['workspace'], None):
            observed = recovery.inventory(self.root, target)
            self.assertTrue(observed['inventory_complete'], observed)
            row, = [row for row in observed['entries'] if row.get('workspace') == record['workspace']
                    and row.get('authoritative')]
            self.assertEqual(row['status'], 'purge-interrupted', observed)
            self.assertEqual(row['transaction'], record['transaction'])
            self.assertEqual(row['replacement'], record['replacement'])
            self.assertEqual(row['stage'], record['stage'])
            self.assertTrue(row['disposal']['completion_pending'])
        status, out, err = self.cli('creations', record['workspace'])
        self.assertEqual(status, 1); self.assertFalse(out)
        self.assertIn('Creation purge interrupted. Some files may have been removed.', err)
        self.assertNotIn('Files preserved', err)
        import shlex
        self.assertIn(shlex.join(['sfs', '--root', str(self.root), 'creations', record['workspace']]), err)
        status, out, err = self.cli('--json', 'creations', record['workspace'])
        self.assertEqual(status, 1); self.assertFalse(out)
        self.assertEqual(json.loads(err)['entries'][-1]['status'], 'purge-interrupted')
        status, out, err = self.cli('creations')
        self.assertEqual(status, 0); self.assertFalse(err)
        # The retained child has its own preservation notice in store-wide output.
        notices = [line for line in out.splitlines() if 'Files preserved' in line]
        self.assertTrue(any(record['replacement']['workspace'] in line for line in notices), out)
        self.assertFalse(any(record['workspace'] in line for line in notices), out)
        self.assertTrue(any(record['workspace'] in line and 'Creation purge interrupted.' in line
                            for line in out.splitlines()), out)
        status, out, err = self.cli('creations', record['workspace'], '--purge', record['transaction'])
        self.assertEqual(status, 1); self.assertFalse(out); self.assertIn('Creation purge interrupted.', err)
        status, out, err = self.cli('creations', record['workspace'], '--continue', record['transaction'])
        self.assertEqual(status, 1); self.assertFalse(out); self.assertIn('Creation purge interrupted.', err)
        self.assertEqual(self.snapshot(), before)

    def assert_fenced_retry(self, record):
        journal, completion = self.paths(record)
        events = []
        real_fsync, real_unlink = os.fsync, os.unlink
        def fsync(fd):
            info = os.fstat(fd)
            for label, path in (('completion', completion), ('lifecycle', completion.parent), ('journals', journal.parent)):
                if path.exists() and recovery.pair(info) == recovery.pair(path.lstat()): events.append(label)
            return real_fsync(fd)
        def unlink(path, **kwargs):
            if str(path) == journal.name: events.append('unlink-journal')
            return real_unlink(path, **kwargs)
        with patch.object(os, 'fsync', fsync), patch.object(os, 'unlink', unlink):
            result = self.call(record)
        self.assertEqual(result['status'], 'purged', result)
        self.assertEqual(result['replacement'], record['replacement'])
        cut = events.index('unlink-journal')
        self.assertIn('completion', events[:cut]); self.assertIn('lifecycle', events[:cut])
        self.assertIn('journals', events[cut + 1:])
        self.assertFalse(journal.exists())
        self.assertEqual(core.read_json(completion)['replacement'], record['replacement'])

    def assert_refused(self, record, *, status='blocked', code=None):
        before = self.snapshot()
        with patch.object(request, 'publish', side_effect=AssertionError('unexpected publication')), \
                patch.object(purge, 'execute', side_effect=AssertionError('unexpected deletion')):
            for confirm in (False, True):
                result = self.call(record, confirm)
                self.assertEqual(result['status'], status, result)
                self.assertFalse(result.get('eligible', False), result)
                self.assertIs(result['files_removed'], None if status == 'interrupted' else False)
                if code:
                    self.assertEqual(result.get('code'), code, result)
                self.assertEqual(self.snapshot(), before)

    def test_parent_preserves_reservation_through_child_bootstrap(self):
        for boundary in ('reservation', 'spec-prefix', 'marker', 'journal-prefix', 'json', 'specified'):
            with self.subTest(boundary=boundary):
                record = self.attempt(replacement=False)
                journal, _ = self.paths(record)
                publish, control = request.publish, request._control
                def after_reservation(a, path, value):
                    publish(a, path, value)
                    if boundary == 'reservation' and path == journal:
                        raise OSError('lost reservation acknowledgement')
                def bootstrap(a, path, expected, *, finish=False):
                    if finish:
                        prefix = boundary == 'spec-prefix' and path.name == 'create-spec.json'
                        prefix |= boundary in ('journal-prefix', 'json') and path.parent == journal.parent
                        if prefix:
                            with path.open('xb') as stream:
                                path.chmod(0o600)
                                stream.write(expected[:-1] if boundary == 'json' else expected[:len(expected) // 2])
                            raise OSError('lost bootstrap write')
                    result = control(a, path, expected, finish=finish)
                    if finish and (boundary == 'marker' and path.name == 'native-create'
                                   or boundary == 'specified' and path.parent == journal.parent):
                        raise OSError('lost bootstrap acknowledgement')
                    return result
                with patch.object(request, 'publish', after_reservation), patch.object(request, '_control', bootstrap):
                    reserved = self.retry_to_preflight(record, interrupted=True)
                self.assert_refused(record)
                self.assertEqual(self.retry_to_preflight(record), reserved)
                child_journal, _ = self.paths(reserved)
                child = child_journal.read_bytes()
                self.assertEqual(core.read_json(child_journal)['phase'], 'preflight')
                before = self.snapshot()
                with patch.object(os, 'fsync', side_effect=AssertionError('preview fence')):
                    self.assertEqual(self.call(record, False)['status'], 'preview')
                self.assertEqual(self.snapshot(), before)
                self.assert_fenced_retry(record)
                result = recovery.continue_creation(self.root, record['workspace'], record['transaction'])
                self.assertEqual(result['status'], 'retained-child', result)
                self.assertEqual((result['workspace'], result['transaction']), (reserved['workspace'], reserved['transaction']))
                self.assertEqual(child_journal.read_bytes(), child)

    def test_parent_rejects_wrong_reservation_and_stale_child_controls(self):
        for change in ('digest', 'transaction', 'unrelated', 'policy', 'lease', 'marker', 'input'):
            with self.subTest(change=change):
                record = self.attempt()
                journal, _ = self.paths(record)
                value = record['replacement']
                child = core.read_json(self.paths(value)[0])
                stage = Path(child['stage'])
                if change in ('digest', 'transaction', 'unrelated'):
                    if change == 'digest':
                        value['parent_spec_digest'] = '0' * 64
                    elif change == 'transaction':
                        value['transaction'] = uuid.uuid4().hex
                    else:
                        other = self.attempt(replacement=False)
                        value.update(workspace=other['workspace'], transaction=other['transaction'])
                    journal.write_bytes(request.encoded(record))
                elif change == 'policy':
                    spec = recovery.semantic(core.read_json(stage / 'create-spec.json'))
                    spec['budget'] = request.HISTORICAL_BUDGET
                    child['spec_digest'] = request.digest(spec)
                    (stage / 'create-spec.json').write_bytes(request.encoded(spec))
                    (stage / 'native-create').write_bytes(request.encoded(request.marker(child)))
                    self.paths(value)[0].write_bytes(request.encoded(child))
                elif change == 'lease':
                    lease = self.root / 'locks' / ('use-' + value['workspace'])
                    lease.rename(self.base / 'saved-lease')
                    lease.write_bytes((self.base / 'saved-lease').read_bytes()); lease.chmod(0o600)
                elif change == 'marker':
                    (stage / 'native-create').unlink()
                else:
                    (stage / 'input').rename(self.base / 'saved-input')
                    (stage / 'input').mkdir(mode=0o700)
                self.assert_refused(record)

    def test_child_journal_fenced_before_disposal_and_rechecked_on_resume(self):
        record = self.attempt()
        journal, _ = self.paths(record)
        child, _ = self.paths(record['replacement'])
        real_fsync, publish = os.fsync, request.publish
        for path in (child, child.parent):
            def fail(fd):
                if recovery.pair(os.fstat(fd)) == recovery.pair(path.stat()):
                    raise OSError(errno.EIO, 'child fence')
                return real_fsync(fd)
            before = self.snapshot()
            with patch.object(os, 'fsync', fail):
                result = self.call(record)
            self.assertEqual(result['status'], 'blocked', result)
            self.assertNotIn('disposal', core.read_json(journal))
            self.assertEqual(self.snapshot(), before)

        def stop(a, path, value):
            publish(a, path, value)
            if any(item.get('authorized') for item in value['disposal']['entries']):
                raise OSError('lost authorization acknowledgement')
        with patch.object(request, 'publish', stop):
            self.assertEqual(self.call(record)['status'], 'interrupted')
        child.rename(self.base / 'hidden')
        self.assert_refused(record, status='interrupted', code='child-bootstrap-incomplete')
        (self.base / 'hidden').rename(child)
        self.assert_fenced_retry(record)

    def test_parent_preserves_nested_reservation_and_child_disposal(self):
        for state in ('nested', 'purging', 'purged'):
            with self.subTest(state=state):
                record = self.attempt()
                journal, completion = self.paths(record['replacement'])
                child = recovery.semantic(core.read_json(journal))
                if state == 'nested':
                    grandchild = self.retry_to_preflight(child)
                elif state == 'purging':
                    self.partial_completion(child, 'short-enospc')
                else:
                    self.assertEqual(self.call(child)['status'], 'purged')
                saved = {p: p.read_bytes() for p in (journal, completion) if p.exists()}
                self.assert_fenced_retry(record)
                self.assertEqual({p: p.read_bytes() for p in (journal, completion) if p.exists()}, saved)
                if state == 'nested':
                    seed = self.seed_path, {'id': self.seed, 'commit': '5' * 40}
                    with patch.object(git, 'qualified_runtime', return_value={'contract': self.contract}), \
                            patch.object(core.Store, 'object', return_value=seed), \
                            patch.object(core.Store, '_build_owned_native_candidate', side_effect=AssertionError('recursive retry')):
                        result = recovery.continue_creation(self.root, child['workspace'], child['transaction'])
                    self.assertEqual(result['status'], 'retained-child', result)
                    self.assertEqual(result['workspace'], grandchild['workspace'])
                elif state == 'purging':
                    self.assertEqual(self.call(child)['status'], 'purged')

    def bind_checkout(self, record):
        from native_writer_fixture import writer
        stage = Path(record['stage'])
        spec = recovery.semantic(core.read_json(stage / 'create-spec.json'))
        origin = dict(id=spec['workspace'], transaction=spec['transaction'], seed=spec['seed'],
                      name=spec['name'], branch=spec['branch'], commit=spec['commit'], capacity_gib=spec['capacity_gib'],
                      native_image=dict(parent=spec['stage_identity'], object=spec['object']))
        packet = writer(origin, stage)
        record.update(actors=packet['actors'], **packet['preflight'])
        for row in record['actors']:
            row['input']['repository'] = recovery.pair((stage / 'input/repo').lstat())
        for directory in ('actors', 'actors/environment', 'discovery'):
            (stage / directory).mkdir(mode=0o700)
        for directory in ('home', 'xdg', 'tmp', 'inspect'):
            (stage / 'actors/environment' / directory).mkdir(mode=0o700)
        (stage / 'actors/environment/empty-config').touch(mode=0o600)
        for row in record['actors'] + record['helpers']:
            Path(row['stdout']).parent.mkdir(mode=0o700)
            for name in ('stdout', 'stderr'):
                Path(row[name]).touch(mode=0o600)
        archive = dict(request.marker(record), phase='preflight', actors=[], creation_attempted=False,
                       outcome='preparing', native_image=dict(component='image.sfs', file=None, uuid=None, anchor=None),
                       **packet['preflight'])
        (stage / 'discovery/record.json').write_bytes(request.encoded(archive))
        (stage / 'discovery/record.json').chmod(0o600)

    def bind_scratch(self, record, count):
        source = Path(record['stage']) / 'input'
        repo = source / 'repo'
        repo.mkdir(mode=0o700, exist_ok=True)
        self.bind_checkout(record)
        files = {}
        for name in request.SCRATCH_NAMES[:count]:
            path = source / name
            path.write_bytes(name.encode())
            path.chmod(0o600)
            files[name] = recovery.pair(path.lstat())
        record['scratch'] = {'parent': recovery.pair(source.lstat()),
                             'repository': recovery.pair(repo.lstat()), 'files': files}
        return source

    def successful_import(self, record):
        self.bind_scratch(record, len(request.SCRATCH_NAMES))
        # Rebind the recovery suite's complete synthetic receipt to this image.
        from test_native_create_recovery import CreateRecovery
        fixture = CreateRecovery()
        try:
            fixture.setUp()
            result = fixture.record['result']
        finally:
            fixture.doCleanups()
        image = Path(record['candidate']) / 'image.sfs'
        image.touch(mode=0o600)
        identity = recovery.pair(image.stat())
        result['observed_file'] = result['identity']['file'] = identity
        for operation in ('creation', 'original', 'commit', 'verify', 'close', 'reopen', 'reopen_close'):
            result[operation].update(device=identity[0], inode=identity[1])
        record.update(phase='import', creation_attempted=True, outcome=result['outcome'], result=result)
        record['native_image'].update(result['identity'], anchor=result['anchor'])
        recovery.completed_result(result, record['native_image'])
        return result

    def failed_import(self, record, *, committed=True):
        result = self.successful_import(record)
        result.update(ok=False, candidate_complete=False, verified=False, import_committed=committed,
                      outcome='retained-incomplete', reason='verification-incomplete' if committed else 'core',
                      error_code=errno.ECANCELED if committed else errno.EIO, reopen=None, reopen_close=None)
        if committed:
            result['verify'].update(status=14, coverage=0, incomplete_reason=4)
        else:
            result.update(anchor=None, commit=None, verify=None)
            result['resources']['budget'] = dict.fromkeys(recovery.BUDGET_KEYS, 0)
            result['original'].update(status=2, generation=1)
            result['close']['generation'] = 1
        record['native_image']['anchor'] = result['anchor']
        record['outcome'] = result['outcome']
        self.paths(record)[0].write_bytes(request.encoded(record))
        return Path(record['candidate']) / 'image.sfs'

    def imported_child(self, record, state):
        from test_native_create_recovery import CreateRecovery
        journal, _ = self.paths(record['replacement'])
        child = recovery.semantic(core.read_json(journal))
        stage = Path(child['stage'])
        spec = recovery.semantic(core.read_json(stage / 'create-spec.json'))
        result = self.successful_import(child)
        target = dict(child['native_image'], parent=child['stage_identity'], object=child['object'])
        meta = dict(id=child['workspace'], transaction=child['transaction'], seed=self.seed,
                    name=spec['name'], branch=spec['branch'], commit=spec['commit'], created=123.5,
                    backend='native-image', ownership='store-created', state='candidate', capacity_gib=1,
                    native_image=target, creation_proof='native-create.json')
        packet = authority.packet(spec, child)
        CreateRecovery.save(journal, child)
        if state == 'result':
            return child
        core.write_json(stage / 'owned/native-create.json', dict(operation='native-create', id=meta['id'],
            transaction=meta['transaction'], seed=self.seed, native_image=target,
            import_contract='prepared-tree-v1', result=result, writer=packet))
        if state == 'proof':
            return child
        core.write_json(stage / 'owned/meta.json', meta)
        for name in request.SCRATCH_NAMES:
            (stage / 'input' / name).unlink()
        (stage / 'input/repo').rmdir()
        (stage / 'input').rmdir()
        child.update(phase='complete', input_cleanup='complete')
        CreateRecovery.save(journal, child)
        if state in ('installed', 'purged'):
            fixture = CreateRecovery()
            try:
                fixture.setUp()
                # Stop after the durable install, before binding enrollment.
                with patch('stallionfs._native_binding.enroll', side_effect=OSError('stop at enrollment')) as enroll:
                    recovery.continue_creation(self.root, child['workspace'], child['transaction'])
                    enroll.assert_called_once()
            finally:
                fixture.doCleanups()
            self.assertFalse(journal.exists())
            if state == 'purged':
                self.purge_installed_child(child, fixture)
        return child

    def purge_installed_child(self, child, fixture):
        # Simulate retirement and first use, then produce a real compact
        # receipt with the recovery fixture's opaque image and fake guard.
        from stallionfs import _native_recovery as native
        workspace = child['workspace']
        path = self.root / 'trash' / workspace
        Path(child['final']).rename(path)
        (path / 'native-operations').mkdir(mode=0o700)
        target = core.read_json(path / 'meta.json')['native_image']
        core.write_json(path / 'native-location.json', dict(schema=1, workspace=workspace,
            transaction=child['transaction'], origin_target=target, collection='trash',
            parent=recovery.pair(path.parent.stat()), object=target['object'], file=target['file'],
            uuid=target['uuid'], operation=uuid.uuid4().hex, complete=True,
            guard=core.read_json(path / 'native-install.json')['guard']))
        core.write_json(self.root / 'protected' / (workspace + '.json'), dict(id=workspace, kind='native-owned',
            transaction=child['transaction'], target=target))
        with patch.object(native, 'ready', _native.installed_target), \
                patch.object(_native._image, 'with_backing_guard', fixture.guard):
            self.assertTrue(self.store.purge('trash', workspace, yes=True)['cleanup_complete'])
        self.assertEqual(core.read_json(self.paths(child)[1])['operation'], 'native-purge-complete')

    def test_parent_preserves_completed_and_installed_child(self):
        for installed in (False, True):
            with self.subTest(installed=installed):
                record = self.attempt()
                child = self.imported_child(record, 'installed' if installed else 'complete')
                journal, _ = self.paths(child)
                control = Path(child['final']) / 'native-install.json' if installed else journal
                before = control.read_bytes()
                with patch.object(_native, 'guarded', side_effect=AssertionError('child mutation')):
                    self.assertEqual(self.call(record, False)['status'], 'preview')
                    self.assert_fenced_retry(record)
                self.assertEqual(control.read_bytes(), before)

    def test_parent_requires_the_entire_completed_child_writer(self):
        record = self.attempt()
        child = self.imported_child(record, 'complete')
        journal, _ = self.paths(child)
        original = journal.read_bytes()
        for resume in (False, True):
            if resume:
                self.interrupt_parent(record)
            for field in ('pid', 'output_bytes', 'returncode', 'child_pending', 'error_code'):
                with self.subTest(resume=resume, field=field):
                    value = json.loads(original)
                    if field == 'error_code':
                        self.assertEqual(value['result'][field], 0)
                        value['result'][field] = False
                    else:
                        row = value['actors'][-1]
                        row[field] = True if field == 'child_pending' else row[field] + 1
                    journal.write_bytes(request.encoded(value))
                    self.assert_refused(record, status='interrupted' if resume else 'blocked',
                                        code='creation-proof-disagreement')
                    journal.write_bytes(original)
        self.assert_fenced_retry(record)

    def interrupt_parent(self, record):
        with patch.object(purge, 'execute', side_effect=OSError('stop after disposal publication')):
            self.assertEqual(self.call(record)['status'], 'interrupted')
        self.assertIn('disposal', core.read_json(self.paths(record)[0]))

    def test_parent_fences_import_and_trash_purge_on_initial_and_resumed_cleanup(self):
        for state in ('result', 'proof', 'purged'):
            for resume in (False, True):
                with self.subTest(state=state, resume=resume):
                    record = self.attempt()
                    if resume:
                        self.interrupt_parent(record)
                    child = self.imported_child(record, state)
                    journal, lifecycle = self.paths(child)
                    control = lifecycle if state == 'purged' else journal
                    if state != 'purged':
                        # Parent admission grants no continuation or disposal of the child.
                        self.assert_refused(child, code='installation-entered')
                        with patch.object(recovery, 'finalize', side_effect=AssertionError('install')):
                            result = recovery.continue_creation(self.root, child['workspace'], child['transaction'])
                        self.assertEqual(result['status'], 'blocked', result)
                    before = self.snapshot()
                    with patch.object(os, 'fsync', side_effect=AssertionError('preview fence')):
                        preview = self.call(record, False)
                    self.assertEqual(preview['status'], 'interrupted' if resume else 'preview', preview)
                    self.assertTrue(preview['eligible'])
                    real_fsync = os.fsync
                    for path in (control, control.parent):
                        def fail(fd):
                            if recovery.pair(os.fstat(fd)) == recovery.pair(path.stat()):
                                raise OSError(errno.EIO, 'child fence')
                            real_fsync(fd)
                        with patch.object(os, 'fsync', fail), patch.object(purge, 'execute', side_effect=AssertionError):
                            result = self.call(record)
                        self.assertEqual(result['status'], 'interrupted' if resume else 'blocked', result)
                        self.assertEqual(self.snapshot(), before)
                    with patch.object(_native, 'guarded', side_effect=AssertionError('child mutation')):
                        self.assert_fenced_retry(record)
                    after = self.snapshot()
                    for key in before.keys() | after.keys():
                        if child['workspace'] in key or child['transaction'] in key:
                            self.assertEqual(before.get(key), after.get(key), key)

    def test_agreeing_helper_receipts_still_require_the_exact_command_and_paths(self):
        record = self.attempt()
        child = self.imported_child(record, 'proof')
        journal, _ = self.paths(child)
        stage = Path(child['stage'])
        controls = (journal, stage / 'discovery/record.json', stage / 'owned/native-create.json')
        originals = {path: path.read_bytes() for path in controls}
        for resume in (False, True):
            if resume:
                self.interrupt_parent(record)
            for key in ('argv', 'cwd', 'environment', 'stdout', 'stderr'):
                with self.subTest(resume=resume, key=key):
                    for path, original in originals.items():
                        value = json.loads(original)
                        evidence = value['writer']['preflight'] if path == controls[2] else value
                        helper = evidence['helpers'][0]
                        helper[key] = [*helper[key], '--extra'] if key == 'argv' else helper[key] + '-changed'
                        path.write_bytes(request.encoded(recovery.semantic(value)))
                    self.assert_refused(record, status='interrupted' if resume else 'writer-unverified',
                                        code='unverified-writer')
                    for path, original in originals.items():
                        path.write_bytes(original)

    def test_parent_rejects_contradictory_import_publications(self):
        record = self.attempt()
        child = self.imported_child(record, 'proof')
        journal, lifecycle = self.paths(child)
        stage = Path(child['stage'])
        owned = stage / 'owned'
        for resume in (False, True):
            if resume:
                self.interrupt_parent(record)
            status = 'interrupted' if resume else 'blocked'
            for path in (lifecycle, Path(child['final']), owned / 'native-install.json', owned / 'meta.json',
                         self.root / 'trash' / child['workspace']):
                with self.subTest(path=path, resume=resume):
                    core.write_json(path, {})
                    self.assert_refused(record, status=status)
                    path.unlink()
            for path in (stage / 'native-create', stage / 'discovery/record.json', owned / 'native-create.json'):
                with self.subTest(path=path, resume=resume):
                    saved = path.read_bytes()
                    path.write_bytes(request.encoded({}))
                    self.assert_refused(record, status=status)
                    path.write_bytes(saved)
            saved = journal.read_bytes()
            for change in ('result', 'actors', 'replacement', 'phase'):
                with self.subTest(change=change, resume=resume):
                    damaged = recovery.semantic(core.read_json(journal))
                    if change == 'result':
                        damaged['result']['verify']['coverage'] = 0
                    elif change == 'actors':
                        damaged['actors'][-1]['child_pending'] = True
                    elif change == 'replacement':
                        damaged['replacement'] = record['replacement']
                    else:
                        damaged['phase'] = 'complete'
                    journal.write_bytes(request.encoded(damaged))
                    expected = 'writer-unverified' if not resume and change == 'actors' else status
                    self.assert_refused(record, status=expected)
                    journal.write_bytes(saved)

    def test_parent_rejects_contradictory_native_purge_receipts(self):
        record = self.attempt()
        child = self.imported_child(record, 'purged')
        journal, lifecycle = self.paths(child)
        saved = lifecycle.read_bytes()
        receipt = core.read_json(lifecycle)
        for resume in (False, True):
            if resume:
                self.interrupt_parent(record)
            status = 'interrupted' if resume else 'blocked'
            for path in (journal, Path(child['final']), Path(child['candidate']),
                         self.root / 'trash' / child['workspace'], self.root / 'protected' / journal.name,
                         self.root / 'staging' / receipt['container']):
                with self.subTest(path=path, resume=resume):
                    core.write_json(path, {})
                    self.assert_refused(record, status=status)
                    path.unlink()
            for change in ('cleanup', 'absence', 'guard', 'unlink', 'ownership', 'proof', 'binding', 'target', 'parent'):
                with self.subTest(change=change, resume=resume):
                    damaged = recovery.semantic(core.read_json(lifecycle))
                    if change == 'cleanup':
                        damaged['cleanup_complete'] = False
                    elif change == 'absence':
                        damaged['data_absent'] = False
                    elif change == 'guard':
                        damaged['guard']['uuid'] = uuid.uuid4().hex
                    elif change == 'unlink':
                        self.assertEqual(damaged['guard_outcome'], 'consumed')
                        damaged['unlink_outcome'] = 'observed-absent-after-authorization'
                    elif change == 'ownership':
                        damaged['ownership']['transaction'] = uuid.uuid4().hex
                    elif change == 'proof':
                        damaged['creation']['proof']['writer']['spec']['jobs'] = 2
                    elif change == 'binding':
                        damaged['creation_binding']['sha256'] = '0' * 64
                    elif change == 'target':
                        damaged['target']['directory'] = child['final']
                    else:
                        damaged['parents']['lifecycle']['inode'] += 1
                    lifecycle.write_bytes(request.encoded(damaged))
                    expected = 'writer-unverified' if not resume and change == 'proof' else status
                    self.assert_refused(record, status=expected)
                    lifecycle.write_bytes(saved)
            lease = self.root / 'locks' / ('use-' + child['workspace'])
            generation = lease.read_bytes()
            lease.write_bytes(b'0' * 64 + b'\n')
            self.assert_refused(record, status=status, code='lease-generation')
            lease.write_bytes(generation)

    def test_compact_child_receipt_still_requires_inherited_request_and_free_controller(self):
        import hashlib
        from stallionfs import _native_purge as native
        record = self.attempt()
        child = self.imported_child(record, 'purged')
        Path(child['stage']).rename(self.base / 'retired-stage')
        _, lifecycle = self.paths(child)
        receipt = recovery.semantic(core.read_json(lifecycle))
        # A resumed purge may have fenced the absence after a lost guard response.
        receipt.pop('guard')
        for outcome in ('returned', 'observed-absent-after-authorization'):
            receipt.update(guard_outcome='unknown', unlink_outcome=outcome)
            lifecycle.write_bytes(request.encoded(receipt))
            self.assertEqual(self.call(record, False)['status'], 'preview')
        with core.lock(self.root / 'locks' / ('workspace-' + child['workspace'])):
            self.assert_refused(record, status='writer-unverified')
        self.assertEqual(self.call(record, False)['status'], 'preview')
        saved = lifecycle.read_bytes()
        proof = receipt['creation']['proof']
        writer = proof['writer']
        writer['spec']['jobs'] = 2
        writer['spec_digest'] = request.digest(writer['spec'])
        data = (json.dumps(proof, sort_keys=True, indent=2) + '\n').encode()
        receipt['creation_binding']['sha256'] = hashlib.sha256(data).hexdigest()
        native.writer_authority(receipt)
        lifecycle.write_bytes(request.encoded(receipt))
        self.assert_refused(record, code='child-request-disagreement')
        lifecycle.write_bytes(saved)
        self.assert_fenced_retry(record)

    def assert_missing_receipt_refused(self, record):
        journal, _ = self.paths(record)
        for outcome in ('missing', None, 'unknown', 'candidate-created', 'retained-incomplete', 'not-created'):
            with self.subTest(outcome=outcome):
                damaged = dict(record)
                damaged.pop('result', None)
                if outcome == 'missing':
                    damaged.pop('outcome', None)
                else:
                    damaged['outcome'] = outcome
                journal.write_bytes(request.encoded(damaged))
                self.assert_refused(record, code='invalid-result-state')
        for invalid in (None, [], False, 'invalid'):
            with self.subTest(result=invalid):
                journal.write_bytes(request.encoded(dict(record, result=invalid)))
                self.assert_refused(record, code='invalid-result-resources')
        journal.write_bytes(request.encoded(record))

    def test_ambiguous_success_never_authorizes_disposal(self):
        record = self.attempt(replacement=False)
        result = self.successful_import(record)
        journal, _ = self.paths(record)
        journal.write_bytes(request.encoded(record))
        self.assert_refused(record, code='installation-entered')
        self.assert_missing_receipt_refused(record)
        for damaged in (None, 0, False):
            with self.subTest(damaged=damaged):
                if damaged is None:
                    del result['candidate_complete']
                else:
                    result['candidate_complete'] = damaged
                journal.write_bytes(request.encoded(record))
                self.assert_refused(record, code='invalid-result-state')

    def test_completed_publications_cannot_be_reclassified_as_failed_imports(self):
        record = self.attempt(replacement=False)
        result = self.successful_import(record)
        journal, _ = self.paths(record)
        owned = Path(record['candidate'])
        result.update(ok=False, candidate_complete=False, outcome='retained-incomplete')
        record['outcome'] = result['outcome']
        result['error_code'] = 0
        journal.write_bytes(request.encoded(record))
        self.assert_refused(record, code='invalid-result-state')
        # A genuine failure closing scratch after verification has nonzero errno
        # and no published candidate. Either successful control contradicts it.
        result.update(error_code=errno.EIO, local_error=errno.EIO, descriptor_close_error=errno.EIO, reason='io')
        journal.write_bytes(request.encoded(record))
        for name in ('native-create.json', 'meta.json'):
            with self.subTest(name=name):
                core.write_json(owned / name, dict(id=record['workspace']))
                self.assert_refused(record, code='installation-entered')
                (owned / name).unlink()
        self.assertEqual(self.call(record, False)['status'], 'preview')
        self.assertEqual(self.call(record)['status'], 'purged')

    def test_protocol_mismatch_after_marker_removal_cannot_resume(self):
        record = self.attempt(replacement=False)
        journal, _ = self.paths(record)
        publish = request.publish
        def stop(a, path, value):
            publish(a, path, value)
            if any(item['path'] == 'native-create' and item.get('absent') for item in value['disposal']['entries']):
                raise OSError('interrupted after marker removal')
        with patch.object(request, 'publish', stop):
            self.assertEqual(self.call(record)['status'], 'interrupted')
        self.assertFalse((Path(record['stage']) / 'native-create').exists())
        value = core.read_json(journal)
        self.assertEqual(value['disposal']['spec']['protocol'], 3)
        self.assert_missing_receipt_refused(value)
        for protocol in (2, 3.0):
            with self.subTest(protocol=protocol):
                value['protocol'] = protocol
                journal.write_text(json.dumps(value))
                self.assert_refused(record, code='request-protocol')

    def test_inspection_after_each_removal_keeps_truthful_progress(self):
        for boundary in ('input/repo', 'owned/image.sfs', 'native-create', 'create-spec.json', '.'):
            with self.subTest(boundary=boundary):
                record = self.attempt(); original = request.publish
                if boundary == 'owned/image.sfs':
                    self.failed_import(record)
                def publish(a, path, value):
                    result = original(a, path, value)
                    if any(item['path'] == boundary and item.get('absent') for item in value.get('disposal', {}).get('entries', [])):
                        raise OSError('controlled interruption after removal')
                    return result
                with patch.object(request, 'publish', publish): result = self.call(record)
                self.assertEqual(result['status'], 'interrupted', result)
                self.inspect_interrupted(record)
                self.assert_fenced_retry(record)

    def test_historical_default_purge_preserves_request_without_receipt(self):
        for budget in (request.HISTORICAL_BUDGET, request.PREVIOUS_BUDGET):
            for outcome in ('preparing', 'creation-attempted'):
                with self.subTest(budget=budget, outcome=outcome):
                    record = self.legacy_attempt(protocol=3, budget=budget)
                    journal, completion = self.paths(record)
                    spec = recovery.semantic(core.read_json(Path(record['stage']) / 'create-spec.json'))
                    self.assertNotIn('input_contract', spec)
                    self.assertEqual(spec['budget'], budget)
                    self.assertFalse((Path(record['candidate']) / 'image.sfs').exists())
                    self.bind_checkout(record)
                    record.update(phase='import', outcome=outcome, creation_attempted=outcome == 'creation-attempted')
                    journal.write_bytes(request.encoded(record))
                    self.assertEqual(self.call(record, False)['status'], 'preview')
                    self.assert_fenced_retry(record)
                    receipt = core.read_json(completion)
                    self.assertEqual(receipt['spec'], spec)
                    self.assertNotIn('phase', receipt)
                    self.assertNotIn('scratch', receipt)
                    self.assertTrue(self.call(record)['already_complete'])

    def legacy_attempt(self, *, protocol=2, budget=None):
        record = self.attempt()
        child = recovery.semantic(core.read_json(self.paths(record['replacement'])[0]))
        for item in (record, child):
            stage = Path(item['stage'])
            spec = recovery.semantic(core.read_json(stage / 'create-spec.json'))
            spec.pop('input_contract', None)
            if item is child:
                spec['parent'].pop('input_contract', None)
            else:
                record['replacement'].pop('input_contract', None)
            spec['budget'] = budget or request.PREVIOUS_BUDGET
            if protocol == 2:
                spec.update(protocol=2, method=request.LEGACY_METHOD, runtime={**_bundle.LEGACY_GIT_CONTRACT,
                    **{key: spec['runtime'][key] for key in ('payload_entries', 'payload_sha256', 'descriptor_sha256',
                        'executable_sha256', 'source_build_id', 'publisher')}})
            if item is child:
                spec['parent']['spec_digest'] = record['spec_digest']
                generation = request.generation(spec['parent'], item['workspace'], item['transaction'])
                spec['lease']['generation'] = generation
                (self.root / 'locks' / ('use-' + item['workspace'])).write_text(generation + '\n')
            item.update(protocol=protocol, spec_digest=request.digest(spec))
            if item is record:
                item['replacement']['parent_spec_digest'] = item['spec_digest']
            for path, value in ((stage / 'create-spec.json', spec), (stage / 'native-create', request.marker(item)),
                                (self.paths(item)[0], item)):
                path.write_bytes(request.encoded(value))
        return record

    def legacy_partial(self):
        record = self.legacy_attempt(); original = request.publish
        def stop(a, path, value):
            result = original(a, path, value)
            if any(item['path'] == 'input/repo' and item.get('absent')
                   for item in value.get('disposal', {}).get('entries', [])):
                raise OSError('historical fixture interruption after removal')
            return result
        # Only fixture construction models the formerly permitted v2 disposal.
        with patch.object(authority, 'recorded', return_value=None), patch.object(request, 'publish', stop):
            self.assertEqual(self.call(record)['status'], 'interrupted')
        self.assertFalse((Path(record['stage']) / 'input/repo').exists())
        return record

    def test_retired_partial_disposal_reports_history_without_fresh_authority(self):
        record = self.legacy_partial(); before = self.snapshot()
        self.inspect_interrupted(record)
        with patch.object(purge, 'execute', side_effect=AssertionError('retired deletion')) as execute, \
                patch.object(request, 'publish', side_effect=AssertionError('retired publication')):
            for confirm in (False, True):
                with self.subTest(confirm=confirm):
                    result = self.call(record, confirm)
                    self.assertEqual(result['status'], 'interrupted', result)
                    self.assertEqual(result['code'], 'unverified-writer', result)
                    self.assertIsNone(result['files_removed'])
                    self.assertFalse(result.get('eligible', False))
                    self.assertEqual(result['stage'], record['stage'])
                    self.assertEqual(result['input'], str(Path(record['stage']) / 'input/repo'))
                    self.assertEqual(result['backing'], str(Path(record['stage']) / 'owned/image.sfs'))
                    self.assertEqual(result['replacement'], record['replacement'])
                    self.assertTrue(result['disposal']['completion_pending'])
                    args = ['creations', record['workspace'], '--purge', record['transaction']]
                    if confirm: args.append('--confirm')
                    status, out, err = self.cli(*args)
                    self.assertEqual((status, out), (1, ''))
                    self.assertIn('Creation purge interrupted. Some files may have been removed.', err)
                    self.assertNotIn('Files preserved', err)
                    self.assertNotIn('A process may still be writing.', err)
                    self.assertEqual(self.snapshot(), before)
            execute.assert_not_called()

    def test_retired_pristine_attempt_keeps_writer_refusal(self):
        record = self.legacy_attempt(); before = self.snapshot()
        for confirm in (False, True):
            result = self.call(record, confirm)
            self.assertEqual(result['status'], 'writer-unverified', result)
            self.assertEqual(result['code'], 'unverified-writer', result)
            self.assertFalse(result['files_removed']); self.assertFalse(result.get('eligible', False))
            self.assertNotIn('disposal', result)
        status, out, err = self.cli('creations', record['workspace'], '--purge', record['transaction'])
        self.assertEqual((status, out), (1, ''))
        self.assertIn('Creation retained. A process may still be writing.', err)
        self.assertNotIn('Creation purge interrupted.', err)
        self.assertEqual(self.snapshot(), before)

    def test_retired_completion_reports_history_and_refuses_reused_stage(self):
        record = self.legacy_attempt()
        with patch.object(authority, 'recorded', return_value=None):
            self.assertEqual(self.call(record)['status'], 'purged')
        before = self.snapshot()
        with patch.object(purge, 'execute', side_effect=AssertionError('completed deletion')) as execute:
            for confirm in (False, True):
                result = self.call(record, confirm)
                self.assertEqual(result['status'], 'purged', result)
                self.assertTrue(result['already_complete']); self.assertFalse(result['files_removed'])
                self.assertEqual(result['replacement'], record['replacement'])
            execute.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        stage = Path(record['stage']); stage.mkdir(mode=0o700)
        (stage / 'unrelated').write_bytes(b'reused namespace')
        before = self.snapshot()
        for confirm in (False, True):
            result = self.call(record, confirm)
            self.assertEqual(result['status'], 'blocked', result)
            self.assertEqual(result['code'], 'namespace-reused', result)
            self.assertFalse(result['files_removed'])
        self.assertEqual(self.snapshot(), before)

    def test_invalid_retired_disposal_cannot_supply_interrupted_observation(self):
        record = self.legacy_partial(); journal, _ = self.paths(record)
        value = core.read_json(journal)
        value['disposal']['entries'][0]['authorized'] = False
        journal.write_text(json.dumps(value))
        before = self.snapshot()
        for confirm in (False, True):
            result = self.call(record, confirm)
            self.assertEqual(result['status'], 'blocked', result)
            self.assertEqual(result['code'], 'invalid-disposal-entry', result)
            self.assertFalse(result['files_removed']); self.assertFalse(result.get('eligible', False))
        self.assertEqual(self.snapshot(), before)

    def partial_completion(self, record, fault):
        _, completion = self.paths(record)
        original_write, original_close, original_fsync = os.write, os.close, os.fsync
        injected = []
        def selected(fd):
            return completion.exists() and recovery.pair(os.fstat(fd)) == recovery.pair(completion.lstat())
        def write(fd, data):
            if selected(fd):
                if fault == 'short-enospc':
                    if not injected:
                        injected.append(True); return original_write(fd, data[:len(data) // 2])
                    raise OSError(errno.ENOSPC, 'completion full')
                if fault == 'zero': injected.append(True); return 0
                if fault == 'enospc': injected.append(True); raise OSError(errno.ENOSPC, 'completion full')
            return original_write(fd, data)
        def close(fd):
            fail = fault == 'close' and selected(fd) and not injected
            result = original_close(fd)
            if fail: injected.append(True); raise OSError(errno.EIO, 'completion close response')
            return result
        def fsync(fd):
            fail = fault == 'file-fsync' and selected(fd) and os.fstat(fd).st_size > 0
            fail |= fault == 'directory-fsync' and completion.exists() and completion.stat().st_size > 0 \
                and recovery.pair(os.fstat(fd)) == recovery.pair(completion.parent.stat())
            if fail: injected.append(True); raise OSError(errno.EIO, 'completion fence')
            return original_fsync(fd)
        with patch.object(os, 'write', write), patch.object(os, 'close', close), patch.object(os, 'fsync', fsync):
            result = self.call(record)
        self.assertTrue(injected)
        self.assertEqual(result['status'], 'interrupted', result)

    def test_completion_write_close_and_fence_failures_resume_exactly(self):
        for fault in ('short-enospc', 'zero', 'enospc', 'close', 'file-fsync', 'directory-fsync'):
            with self.subTest(fault=fault):
                record = self.attempt(); self.partial_completion(record, fault)
                self.assertFalse(Path(record['stage']).exists())
                self.inspect_interrupted(record)
                self.assert_fenced_retry(record)

    def test_completion_substitution_and_conflicts_are_preserved(self):
        for change in ('inode', 'symlink', 'hardlink', 'prefix', 'oversized', 'missing'):
            with self.subTest(change=change):
                record = self.attempt(); self.partial_completion(record, 'short-enospc')
                _, path = self.paths(record)
                if change in ('inode', 'symlink', 'missing'):
                    saved = self.base / ('saved-' + change); path.rename(saved)
                    if change == 'inode': path.write_bytes(saved.read_bytes()); path.chmod(0o600)
                    elif change == 'symlink': path.symlink_to(saved)
                elif change == 'hardlink': os.link(path, self.base / 'completion-alias')
                elif change == 'prefix': path.write_bytes(b'wrong' + path.read_bytes())
                else: path.write_bytes(path.read_bytes() + b'X' * 65536)
                before = self.snapshot()
                result = self.call(record)
                self.assertEqual(result['status'], 'blocked', result)
                self.assertEqual(self.snapshot(), before)

    def test_authorization_retry_fences_before_deletion(self):
        record = self.attempt(); journal, _ = self.paths(record)
        real_fsync, real_remove = os.fsync, core.remove_tree
        def fail_authority(fd):
            if recovery.pair(os.fstat(fd)) == recovery.pair(journal.parent.stat()):
                value = core.read_json(journal)
                if any(item['authorized'] for item in value.get('disposal', {}).get('entries', [])):
                    raise OSError(errno.EIO, 'authorization directory fence')
            return real_fsync(fd)
        with patch.object(os, 'fsync', fail_authority), patch.object(core, 'remove_tree', side_effect=AssertionError('early removal')):
            first = self.call(record)
        self.assertEqual(first['status'], 'interrupted', first)
        self.assertTrue((Path(record['stage']) / 'input/repo/data').exists())
        before = self.snapshot()
        with patch.object(os, 'fsync', side_effect=OSError(errno.EIO, 'retry fence failed')), \
                patch.object(core, 'remove_tree', side_effect=AssertionError('removal before retry fence')):
            second = self.call(record)
        self.assertEqual(second['status'], 'interrupted', second)
        self.assertEqual(self.snapshot(), before)
        events = []
        def fsync(fd):
            for label, path in (('journal', journal), ('directory', journal.parent)):
                if path.exists() and recovery.pair(os.fstat(fd)) == recovery.pair(path.stat()): events.append(label)
            return real_fsync(fd)
        def remove(path, **kwargs):
            self.assertIn('journal', events)
            self.assertIn('directory', events)
            return real_remove(path, **kwargs)
        with patch.object(os, 'fsync', fsync), patch.object(core, 'remove_tree', remove): result = self.call(record)
        self.assertEqual(result['status'], 'purged', result)

    def test_controller_death_across_completion_publication(self):
        context = multiprocessing.get_context('fork')
        for boundary in ('created', 'bound', 'partial', 'full-write', 'file-fsync', 'before-directory-fsync',
                         'after-directory-fsync', 'before-journal-unlink', 'after-journal-unlink'):
            with self.subTest(boundary=boundary):
                record = self.attempt(); journal, completion = self.paths(record)
                reader, writer = context.Pipe(duplex=False)
                def child():
                    original_open, original_write, original_fsync, original_unlink = os.open, os.write, os.fsync, os.unlink
                    original_publish = request.publish
                    def stop(): writer.send(boundary); signal.pause()
                    def selected(fd):
                        return completion.exists() and recovery.pair(os.fstat(fd)) == recovery.pair(completion.stat())
                    def opened(path, flags, *args, **kwargs):
                        fd = original_open(path, flags, *args, **kwargs)
                        if boundary == 'created' and flags & os.O_EXCL and selected(fd): stop()
                        return fd
                    def publish(a, path, value):
                        result = original_publish(a, path, value)
                        if boundary == 'bound' and 'completion_file' in value: stop()
                        return result
                    def write(fd, data):
                        if boundary == 'partial' and selected(fd):
                            original_write(fd, data[:len(data) // 2]); stop()
                        result = original_write(fd, data)
                        if boundary == 'full-write' and selected(fd): stop()
                        return result
                    def fsync(fd):
                        complete = completion.exists() and completion.stat().st_size > 0
                        directory = recovery.pair(os.fstat(fd)) == recovery.pair(completion.parent.stat())
                        if boundary == 'before-directory-fsync' and complete and directory: stop()
                        result = original_fsync(fd)
                        if boundary == 'file-fsync' and complete and selected(fd): stop()
                        if boundary == 'after-directory-fsync' and complete and directory: stop()
                        return result
                    def unlink(path, **kwargs):
                        if boundary == 'before-journal-unlink' and str(path) == journal.name: stop()
                        result = original_unlink(path, **kwargs)
                        if boundary == 'after-journal-unlink' and str(path) == journal.name: stop()
                        return result
                    with patch.object(os, 'open', opened), patch.object(os, 'write', write), patch.object(os, 'fsync', fsync), \
                            patch.object(os, 'unlink', unlink), patch.object(request, 'publish', publish):
                        writer.send(self.call(record))
                process = context.Process(target=child); process.start(); writer.close()
                try:
                    self.assertTrue(reader.poll(15), boundary); self.assertEqual(reader.recv(), boundary)
                finally:
                    if process.is_alive(): process.kill()
                    process.join(10); process.close(); reader.close()
                if journal.exists():
                    self.inspect_interrupted(record); self.assert_fenced_retry(record)
                else:
                    result = self.call(record)
                    self.assertEqual(result['status'], 'purged', result)
                    self.assertEqual(result['replacement'], record['replacement'])

    def scratch_attempt(self, count, *, attempted=False):
        record = self.attempt(replacement=False)
        source = self.bind_scratch(record, count)
        record.update(phase='import', creation_attempted=attempted,
                      outcome='creation-attempted' if attempted else 'preparing')
        self.paths(record)[0].write_bytes(request.encoded(record))
        return record, source

    def test_failed_import_requires_agreeing_image_evidence_before_publication(self):
        for committed in (False, True):
            record = self.attempt(replacement=False)
            image = self.failed_import(record, committed=committed)
            journal, completion = self.paths(record)
            self.assertEqual(self.call(record, False)['status'], 'preview')
            for resume in (False, True):
                if resume:
                    self.interrupt_parent(record)
                original = journal.read_bytes()
                for change in ('existing', 'unknown', 'attempt', 'target', 'identity', 'observed', 'creation',
                               'status', 'uuid', 'close', 'numeric-alias', 'unobserved', 'missing-error',
                               'zero-error', 'boolean-error', 'float-error'):
                    with self.subTest(committed=committed, resume=resume, change=change):
                        value = json.loads(original)
                        result = value['result']
                        code = 'invalid-result-identity'
                        if change == 'existing':
                            result['creation_disposition'] = 'known_existing'
                            code = 'preexisting-image'
                        elif change == 'unknown':
                            result['creation_disposition'] = 'unknown'
                            code = 'unproved-image-ownership'
                        elif change == 'attempt':
                            value['creation_attempted'] = False
                            code = 'scratch-disagreement' if resume else 'invalid-result-state'
                        elif change == 'target':
                            value['native_image']['file'][1] += 1
                        elif change == 'identity':
                            result['identity']['file'][1] += 1
                        elif change == 'observed':
                            result['observed_file'][1] += 1
                        elif change == 'numeric-alias':
                            result['observed_file'][0] = float(result['observed_file'][0])
                        elif change == 'unobserved':
                            result['observed_file'] = None
                        elif change.endswith('-error'):
                            code = 'invalid-result-state'
                            if change == 'missing-error':
                                del result['error_code']
                            else:
                                result['error_code'] = {'zero-error': 0, 'boolean-error': True,
                                                        'float-error': float(errno.EIO)}[change]
                        elif change == 'status':
                            result['creation']['status'] = 11
                            code = 'invalid-result-receipt'
                        elif change == 'uuid':
                            result['creation']['uuid'] = '0' * 32
                        else:
                            result[change]['inode'] += 1
                        journal.write_bytes(request.encoded(value))
                        self.assert_refused(record, code=code)
                        journal.write_bytes(original)
                saved = self.base / record['workspace']
                image.rename(saved)
                image.write_bytes(saved.read_bytes())
                image.chmod(0o600)
                self.assert_refused(record, code='disposal-substitution')
                if resume:
                    # Even a manifest rewritten to fit the replacement cannot
                    # override the failed importer's recorded identity.
                    value = json.loads(original)
                    entry = next(e for e in value['disposal']['entries'] if e['path'] == 'owned/image.sfs')
                    info = image.stat()
                    entry.update(file=recovery.pair(info), stamp=[info.st_size, info.st_mtime_ns, info.st_ctime_ns])
                    journal.write_bytes(request.encoded(value))
                    self.assert_refused(record, code='disposal-substitution')
                image.unlink()
                saved.rename(image)
                journal.write_bytes(original)
                if resume:
                    # Returning the same inode must not refresh its original stamp.
                    image.write_bytes(b'new image contents')
                    self.assert_refused(record, code='disposal-content-changed')
            self.assertFalse(completion.exists())

    def test_failed_import_image_binding_survives_authorized_absence_and_compaction(self):
        for committed in (False, True):
            record = self.attempt(replacement=False)
            image = self.failed_import(record, committed=committed)
            journal, completion = self.paths(record)
            original = os.unlink
            def unlink(name, **kwargs):
                original(name, **kwargs)
                if name == 'image.sfs':
                    raise OSError('lost backing unlink response')
            with patch.object(os, 'unlink', unlink):
                self.assertEqual(self.call(record)['status'], 'interrupted')
            self.assertFalse(image.exists())
            for path in (journal, completion):
                saved = path.read_bytes()
                for change in ('file', 'stamp', 'proof', 'omit'):
                    with self.subTest(path=path, change=change):
                        value = json.loads(saved)
                        disposal = value['disposal']
                        entry = next(e for e in disposal['entries'] if e['path'] == 'owned/image.sfs')
                        if change == 'proof':
                            disposal['image']['uuid'] = '0' * 32
                        elif change == 'omit':
                            disposal['entries'].remove(entry)
                        else:
                            entry[change][1] += 1
                        path.write_bytes(request.encoded(value))
                        self.assert_refused(record)
                path.write_bytes(saved)
                self.assertEqual(self.call(record)['status'], 'purged')
            self.assertTrue(self.call(record)['already_complete'])

    def test_failed_operation_uses_native_errno_mapping(self):
        for status, reason, system, expected in (
                (1, 0, 0, errno.EINVAL), (2, 0, errno.ESTALE, errno.ESTALE),
                (3, 0, 0, errno.EBUSY), (4, 0, 0, errno.ENOTSUP),
                (5, 1, 0, errno.ENOSPC), (5, 2, 0, errno.EOVERFLOW),
                (6, 0, 0, errno.EIO), (7, 0, errno.EIO, errno.EIO),
                (8, 0, errno.ENOSPC, errno.ENOSPC), (9, 0, 0, errno.EIO),
                (10, 0, 0, errno.ENOENT), (11, 0, 0, errno.EEXIST),
                (12, 0, 0, errno.EIO), (13, 0, 0, errno.ENOMEM),
                (14, 0, 0, errno.ECANCELED), (15, 0, 0, errno.EIO)):
            with self.subTest(status=status, reason=reason):
                self.assertEqual(purge._operation_errno(dict(status=status, limit_reason=reason,
                                                            system_errno=system)), expected)

    def test_uncommitted_import_refuses_a_successful_commit_receipt(self):
        record = self.attempt(replacement=False)
        self.failed_import(record, committed=False)
        journal, _ = self.paths(record)
        for resume in (False, True):
            with self.subTest(resume=resume):
                if resume:
                    self.interrupt_parent(record)
                original = journal.read_bytes()
                value = json.loads(original)
                result = value['result']
                result['commit'] = dict(result['original'], status=0, generation=2,
                                        system_errno=0, fence_attempted=3, fence_succeeded=3)
                journal.write_bytes(request.encoded(value))
                self.assert_refused(record, code='invalid-result-state')
                journal.write_bytes(original)
        self.assertEqual(self.call(record)['status'], 'purged')

    def test_descriptor_failure_takes_precedence_after_incomplete_verification(self):
        record = self.attempt(replacement=False)
        self.failed_import(record)
        journal, _ = self.paths(record)
        result = record['result']
        self.assertEqual(result['local_error'], 0)
        self.assertEqual(result['verify']['status'], 14)
        result.update(descriptor_close_error=errno.EIO, error_code=errno.EIO)
        journal.write_bytes(request.encoded(record))
        for resume in (False, True):
            with self.subTest(resume=resume):
                if resume:
                    self.interrupt_parent(record)
                original = journal.read_bytes()
                self.assertTrue(self.call(record, False)['eligible'])
                value = json.loads(original)
                value['result']['error_code'] = errno.ECANCELED
                journal.write_bytes(request.encoded(value))
                self.assert_refused(record, code='invalid-result-state')
                journal.write_bytes(original)
        self.assertEqual(self.call(record)['status'], 'purged')

    def test_failed_import_needs_consistent_verification_and_failure_evidence(self):
        record = self.attempt(replacement=False)
        self.failed_import(record)
        journal, _ = self.paths(record)
        for resume in (False, True):
            if resume:
                self.interrupt_parent(record)
            original = journal.read_bytes()
            for change in ('verified', 'errno', 'none', 'no-failure', 'coverage', 'local',
                           'comparison', 'reopen-errno', 'cleanup-only'):
                with self.subTest(resume=resume, change=change):
                    value = json.loads(original)
                    result = value['result']
                    if change == 'verified':
                        result['verified'] = True
                    elif change == 'errno':
                        result['error_code'] = errno.EIO
                    else:
                        result.update(verified=True, error_code=errno.EIO,
                                      reason='none' if change == 'none' else 'io')
                        result['verify'].update(status=0, coverage=1, incomplete_reason=0)
                        result['reopen'] = result['close'].copy()
                        result['reopen_close'] = result['close'].copy()
                        if change == 'coverage':
                            result.update(local_error=errno.EIO, descriptor_close_error=errno.EIO)
                            result['verify']['coverage'] = 0
                        elif change == 'local':
                            result['local_error'] = errno.ESTALE
                        elif change == 'cleanup-only':
                            result['descriptor_close_error'] = errno.EIO
                        elif change == 'comparison':
                            result['original'].update(status=14, incomplete_reason=4)
                            result.update(reason='verification-incomplete', error_code=errno.ECANCELED)
                        elif change == 'reopen-errno':
                            result['reopen'].update(status=2, system_errno=errno.EIO)
                            result.update(reason='core', error_code=errno.EINVAL, reopen_close=None)
                    journal.write_bytes(request.encoded(value))
                    self.assert_refused(record, code='invalid-result-state')
                    journal.write_bytes(original)
        self.assertEqual(self.call(record)['status'], 'purged')

    def test_failed_reopen_may_lack_slot_identity_but_cannot_report_another_inode(self):
        record = self.attempt(replacement=False)
        image = self.failed_import(record)
        journal, _ = self.paths(record)
        result = record['result']
        result.update(verified=True, reason='core', error_code=errno.EIO,
                      reopen=dict(result['close'], status=2, system_errno=errno.EIO,
                                  generation=0, uuid='0' * 32, root_digest='0' * 64, committed_end=0))
        result['verify'].update(status=0, coverage=1, incomplete_reason=0)
        result['reopen']['inode'] += 1
        journal.write_bytes(request.encoded(record))
        self.assert_refused(record, code='invalid-result-identity')
        result['reopen']['inode'] = image.stat().st_ino
        journal.write_bytes(request.encoded(record))
        self.assertEqual(self.call(record)['status'], 'purged')

    def test_no_create_receipt_can_only_dispose_an_empty_destination(self):
        for attempted, outcome in ((False, 'preparing'), (True, 'creation-attempted'),
                                   (False, 'not-created'), (True, 'not-created'), (True, 'retained-incomplete')):
            with self.subTest(attempted=attempted, outcome=outcome):
                record, source = self.scratch_attempt(4, attempted=attempted)
                if outcome in ('not-created', 'retained-incomplete'):
                    failed = outcome == 'retained-incomplete'
                    record.update(outcome=outcome, result=dict(outcome=outcome, ok=False, candidate_complete=False,
                        creation_attempted=failed, error_code=errno.EIO,
                        creation_disposition='unknown' if failed else 'not_attempted',
                        creation=dict(status=2, device=0, inode=0) if failed else None,
                        observed_file=None, identity=None, anchor=None, import_committed=False, verified=False,
                        budget_explicit=False, resources=dict(policy='finite-traversal-v2',
                                                            budget=dict.fromkeys(recovery.BUDGET_KEYS, 0))))
                    self.paths(record)[0].write_bytes(request.encoded(record))
                image = source.parent / 'owned/image.sfs'
                image.touch(mode=0o600)
                self.assert_refused(record, code='unproved-image-ownership')
                if outcome == 'retained-incomplete':
                    journal, _ = self.paths(record)
                    original = journal.read_bytes()
                    value = json.loads(original)
                    value['result'].update(creation_disposition='known_existing',
                                           observed_file=recovery.pair(image.stat()))
                    value['result']['creation'].update(status=11, system_errno=errno.EEXIST)
                    journal.write_bytes(request.encoded(value))
                    self.assert_refused(record, code='preexisting-image')
                    journal.write_bytes(original)
                image.unlink()
                self.assertEqual(self.call(record)['status'], 'purged')

    def test_mount_inspection_rechecks_controls_and_remaining_entries_without_repo(self):
        from stallionfs import _scan
        for name in ('native-create', 'create-spec.json', 'owned/meta.json', 'owned/native-create.json'):
            resume = name.startswith('owned/')
            for confirm in (False, True):
                with self.subTest(name=name, confirm=confirm):
                    record = self.attempt(replacement=False)
                    stage = Path(record['stage'])
                    (stage / 'input/repo/data').unlink()
                    (stage / 'input/repo').rmdir()
                    if resume:
                        self.interrupt_parent(record)
                    saved = self.base / record['workspace']
                    target = stage / name
                    before = self.snapshot()
                    def mounts():
                        if not resume:
                            # Preserve the exact bytes but change the control inode.
                            target.rename(saved)
                        target.touch(mode=0o600, exist_ok=False)
                        target.write_bytes(request.encoded({}) if resume else saved.read_bytes())
                        return []
                    with patch.object(_scan, 'mounts', mounts), \
                            patch.object(request, 'publish', side_effect=AssertionError('unexpected publication')), \
                            patch.object(purge, 'execute', side_effect=AssertionError('unexpected deletion')):
                        outcome = self.call(record, confirm)
                    self.assertTrue(target.is_file())
                    self.assertEqual(outcome['status'], 'interrupted' if resume else 'blocked', outcome)
                    self.assertEqual(outcome.get('code'), 'unexpected-disposal-entry' if resume else 'metadata-substitution', outcome)
                    self.assertFalse(outcome.get('eligible', False), outcome)
                    target.unlink()
                    if not resume:
                        saved.rename(target)
                    self.assertEqual(self.snapshot(), before)
                    self.assertEqual(self.call(record)['status'], 'purged')

    def test_mount_inspection_cannot_drop_replacement_without_remaining_repository(self):
        from stallionfs import _scan
        for resume in (False, True):
            with self.subTest(resume=resume):
                record = self.attempt()
                repo = Path(record['stage']) / 'input/repo'
                journal, completion = self.paths(record)
                child, _ = self.paths(record['replacement'])
                if resume:
                    image = self.failed_import(record)
                    publish = request.publish
                    def stop(a, path, value):
                        publish(a, path, value)
                        if any(e['path'] == 'input/repo' and e.get('absent')
                               for e in value['disposal']['entries']):
                            raise OSError('stopped after removing repository')
                    with patch.object(request, 'publish', stop):
                        self.assertEqual(self.call(record)['status'], 'interrupted')
                    self.assertTrue(image.exists())
                else:
                    (repo / 'data').unlink()
                    repo.rmdir()
                self.assertFalse(repo.exists())
                saved = self.base / record['workspace']
                before = self.snapshot()
                def mounts():
                    child.rename(saved)
                    return []
                with patch.object(_scan, 'mounts', mounts),                         patch.object(request, 'publish', side_effect=AssertionError('unexpected publication')),                         patch.object(purge, 'execute', side_effect=AssertionError('unexpected deletion')):
                    outcome = self.call(record)
                self.assertTrue(saved.is_file())
                self.assertEqual(outcome['status'], 'interrupted' if resume else 'blocked', outcome)
                self.assertFalse(outcome.get('eligible', False))
                self.assertTrue(journal.exists())
                self.assertFalse(completion.exists())
                saved.rename(child)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.call(record)['status'], 'purged')

    def test_mount_inspection_cannot_redirect_authorized_repository_deletion(self):
        from stallionfs import _scan
        for change in ('repo', 'input', 'sibling', 'journal', 'lease', 'image', 'child'):
            for resume in (False, True):
                with self.subTest(change=change, resume=resume):
                    record = self.attempt(replacement=change == 'child')
                    source = Path(record['stage']) / 'input'
                    if change == 'image':
                        self.failed_import(record)
                    elif change != 'child':
                        self.bind_scratch(record, 2)
                        record['phase'] = 'import'
                        self.paths(record)[0].write_bytes(request.encoded(record))
                    journal, _ = self.paths(record)
                    if resume:
                        self.interrupt_parent(record)
                    saved = self.base / record['workspace']
                    changed = []
                    def mounts():
                        entries = core.read_json(journal).get('disposal', {}).get('entries', [])
                        if any(e['path'] == 'input/repo' and e['authorized'] for e in entries):
                            changed.append(change)
                            if change in ('repo', 'input'):
                                path = source if change == 'input' else source / 'repo'
                                path.rename(saved)
                                path.mkdir(mode=0o700)
                                if change == 'input':
                                    (source / 'repo').mkdir()
                                (source / 'repo/data').write_bytes(b'preserve replacement')
                            elif change == 'sibling':
                                (source / 'native-values').touch(mode=0o600)
                            elif change == 'lease':
                                (self.root / 'locks' / ('use-' + record['workspace'])).write_bytes(b'changed')
                            elif change == 'image':
                                (source.parent / 'owned/image.sfs').write_bytes(b'changed after authorization')
                            else:
                                control = self.paths(record['replacement'])[0] if change == 'child' else journal
                                control.write_bytes(request.encoded({}))
                        return []
                    with patch.object(_scan, 'mounts', mounts), \
                            patch.object(_scan, 'delete', side_effect=AssertionError('recursive deletion')):
                        result = self.call(record)
                    self.assertEqual(result['status'], 'interrupted', result)
                    self.assertEqual(changed, [change])
                    self.assertTrue((source / 'repo/data').exists())
                    if change in ('repo', 'input'):
                        self.assertEqual((source / 'repo/data').read_bytes(), b'preserve replacement')
                        old = saved / 'repo' if change == 'input' else saved
                        self.assertEqual((old / 'data').read_bytes(), b'owned disposable input')

    def test_import_requires_completed_checkout_before_publication_or_resume(self):
        def not_launched(row):
            row.update(outcome='not-launched', pid=None, returncode=None, reaped=False)
            for key in ('streams_eof', 'streams_durable', 'output_bytes'):
                del row[key]

        def other_executable(row):
            row['argv'][0] = row['executable']['path'] = '/other/bin/git'

        changes = (
            ('missing', lambda v: v.pop('actors')),
            ('empty', lambda v: v.update(actors=[])),
            ('prefix', lambda v: v['actors'].pop()),
            ('duplicate', lambda v: v['actors'][-1].update(role='00-config')),
            ('not launched', lambda v: not_launched(v['actors'][-1])),
            ('wrong head state', lambda v: v['actors'][3].update(returncode=0, outcome='success')),
            ('checkout failure', lambda v: v['actors'][-1].update(returncode=1, outcome='error')),
            ('outcome', lambda v: v['actors'][0].update(outcome='error')),
            ('command', lambda v: v['actors'][-1]['argv'].append('--extra')),
            ('executable', lambda v: other_executable(v['actors'][-1])),
            ('runtime', lambda v: v['actors'][0]['runtime'].update(payload_entries=1)),
            ('numeric alias', lambda v: v['actors'][0]['runtime'].update(payload_entries=239.0)),
            ('input', lambda v: v['actors'][1]['input'].update(git=[1, 99])),
            ('pending', lambda v: v['actors'][-1].update(child_pending=True, outcome='running')),
            ('unreaped', lambda v: v['actors'][0].update(reaped=False)),
            ('missing EOF', lambda v: v['actors'][1].pop('streams_eof')),
            ('undurable', lambda v: v['actors'][2].update(streams_durable=False)),
            ('lost receipt', lambda v: v['actors'][3].update(receipt_error='OSError')),
            ('wrong byte count', lambda v: v['actors'][-1].update(output_bytes=1)),
            ('missing preflight', lambda v: (v.pop('helpers'), v.pop('child_pending'))),
            ('helper command', lambda v: v['helpers'][0]['argv'].append('--extra')),
            ('helper path', lambda v: v['helpers'][0].update(stderr=v['helpers'][0]['stdout'])),
            ('helper not launched', lambda v: not_launched(v['helpers'][0])),
            ('helper pending', lambda v: v.update(child_pending=True)),
        )
        for failed in (False, True):
            if failed:
                record = self.attempt()
                self.failed_import(record)
            else:
                record, _ = self.scratch_attempt(0)
            journal, completion = self.paths(record)
            for resume in (False, True):
                if resume:
                    self.interrupt_parent(record)
                original = journal.read_bytes()
                for label, damage in changes:
                    with self.subTest(failed=failed, resume=resume, damage=label):
                        value = json.loads(original)
                        damage(value)
                        journal.write_bytes(request.encoded(value))
                        # A nonempty short list already contradicts the scratch
                        # binding during read-only inspection of the manifest.
                        status = 'interrupted' if resume and label != 'prefix' else 'writer-unverified'
                        self.assert_refused(record, status=status)
                        self.assertFalse(completion.exists())
                        journal.write_bytes(original)
            self.assertEqual(self.call(record)['status'], 'purged')

    def test_resumed_disposal_rechecks_the_surviving_preflight_archive(self):
        for cut in ('published', 'authorized', 'unlinked'):
            with self.subTest(cut=cut):
                record, source = self.scratch_attempt(4)
                journal, completion = self.paths(record)
                archive = source.parent / 'discovery/record.json'
                if cut == 'published':
                    self.interrupt_parent(record)
                else:
                    unlink = os.unlink

                    def interrupt(name, **kwargs):
                        if name == 'record.json':
                            if cut == 'unlinked':
                                unlink(name, **kwargs)
                            raise OSError('interrupted preflight removal')
                        return unlink(name, **kwargs)

                    with patch.object(os, 'unlink', interrupt):
                        self.assertEqual(self.call(record)['status'], 'interrupted')
                original = journal.read_bytes()
                value = json.loads(original)
                entry = next(item for item in value['disposal']['entries']
                             if item['path'] == 'discovery/record.json')
                self.assertIs(entry['authorized'], cut != 'published')
                self.assertNotIn('absent', entry)
                self.assertEqual(archive.exists(), cut != 'unlinked')
                if archive.exists():
                    value['helpers'][0]['pid'] += 1
                    journal.write_bytes(request.encoded(value))
                    self.assert_refused(record, status='interrupted', code='archive-journal-disagreement')
                    self.assertFalse(completion.exists())
                    journal.write_bytes(original)
                self.assertTrue(self.call(record, False)['eligible'])
                self.assertEqual(self.call(record)['status'], 'purged')
                self.assertTrue(self.call(record)['already_complete'])

    def test_import_without_actor_history_cannot_be_disposed_as_a_clone(self):
        record, source = self.scratch_attempt(0)
        journal, _ = self.paths(record)
        (source.parent / 'actors').rename(self.base / 'saved-actors')
        record['actors'] = []
        for scratch in (True, False):
            with self.subTest(scratch=scratch):
                if not scratch:
                    del record['scratch']
                journal.write_bytes(request.encoded(record))
                self.assert_refused(record, status='writer-unverified', code='unverified-writer')

    def test_scratch_creation_prefixes(self):
        names = ('native-inventory', 'native-values', 'native-ranges', 'native-xattr-names')
        self.assertEqual(request.SCRATCH_NAMES, names)
        for count, attempted in [(n, False) for n in range(5)] + [(4, True)]:
            with self.subTest(count=count, attempted=attempted):
                record, source = self.scratch_attempt(count, attempted=attempted)
                journal, completion = self.paths(record)
                before = self.snapshot()
                self.assertEqual(self.call(record, False)['status'], 'preview')
                self.assertEqual(self.snapshot(), before)
                stamps = {}
                for name in names[:count]:
                    info = (source / name).lstat()
                    stamps['input/' + name] = [info.st_size, info.st_mtime_ns, info.st_ctime_ns]
                result = self.call(record)
                self.assertEqual(result['status'], 'purged', result)
                self.assertFalse(source.parent.exists())
                self.assertFalse(journal.exists())
                receipt = core.read_json(completion)
                self.assertEqual(receipt['scratch'], record['scratch'])
                self.assertTrue({'actors', 'helpers', 'child_pending'}.isdisjoint(receipt))
                entries = receipt['disposal']['entries']
                self.assertEqual({e['path']: e['stamp'] for e in entries if e['path'].startswith('input/native-')}, stamps)
                self.assertTrue(all(e['authorized'] and e['absent'] for e in entries))
                before = self.snapshot()
                for confirm in (False, True):
                    self.assertTrue(self.call(record, confirm)['already_complete'])
                observed = recovery.inventory(self.root, record['workspace'])
                self.assertTrue(observed['inventory_complete'], observed)
                self.assertEqual(observed['entries'][-1]['status'], 'purged', observed)
                self.assertEqual(self.snapshot(), before)

    def test_scratch_rejects_unproved_and_substituted_inputs(self):
        for after_manifest in (False, True):
            changes = ['inode', 'missing', 'symlink', 'hardlink', 'directory', 'mode', 'repo', 'parent',
                       'unknown', 'unrecorded', 'stage-root', 'no-proof']
            if after_manifest:
                changes.append('stamp')
            for change in changes:
                with self.subTest(after_manifest=after_manifest, change=change):
                    record, source = self.scratch_attempt(2)
                    journal, _ = self.paths(record)
                    if after_manifest:
                        with patch.object(purge, 'execute', side_effect=OSError('stop at manifest')):
                            self.assertEqual(self.call(record)['status'], 'interrupted')
                        self.assertIn('disposal', core.read_json(journal))
                    file = source / 'native-values'
                    saved = self.base / record['workspace']
                    if change in ('inode', 'missing', 'symlink', 'directory'):
                        file.rename(saved)
                        if change == 'inode':
                            file.write_bytes(saved.read_bytes())
                            file.chmod(0o600)
                        elif change == 'symlink':
                            file.symlink_to(saved)
                        elif change == 'directory':
                            file.mkdir(mode=0o700)
                        if not after_manifest and change in ('symlink', 'directory'):
                            record['scratch']['files'][file.name] = recovery.pair(file.lstat())
                            journal.write_bytes(request.encoded(record))
                    elif change == 'hardlink':
                        os.link(file, saved)
                    elif change == 'mode':
                        file.chmod(0o400)
                    elif change == 'stamp':
                        file.write_bytes(b'changed after manifest')
                    elif change == 'repo':
                        (source / 'repo').rename(saved)
                        (source / 'repo').mkdir()
                    elif change == 'parent':
                        source.rename(saved)
                        source.mkdir(mode=0o700)
                        for child in list(saved.iterdir()):
                            child.rename(source / child.name)
                    elif change == 'no-proof':
                        value = core.read_json(journal)
                        del value['scratch']
                        journal.write_bytes(request.encoded(value))
                    else:
                        extra = {'unknown': source / 'other', 'unrecorded': source / 'native-ranges',
                                 'stage-root': source.parent / 'native-inventory'}[change]
                        extra.write_bytes(b'preserve')
                        extra.chmod(0o600)
                    self.assert_refused(record)
                    if change in ('inode', 'missing', 'symlink', 'directory', 'hardlink'):
                        self.assertEqual(saved.read_bytes(), b'native-values')

    def test_scratch_rechecks_after_authorization(self):
        for change in ('content', 'sibling', 'extra'):
            with self.subTest(change=change):
                record, source = self.scratch_attempt(2)
                real_publish = request.publish
                def publish(a, path, value):
                    real_publish(a, path, value)
                    item = value['disposal']['entries'][0]
                    if item['authorized'] and not item.get('absent'):
                        name = {'content': 'native-inventory', 'sibling': 'native-values', 'extra': 'other'}[change]
                        (source / name).write_bytes(b'changed at the authority fence')
                with patch.object(request, 'publish', publish):
                    result = self.call(record)
                self.assertEqual(result['status'], 'interrupted', result)
                self.assertTrue((source / 'native-inventory').exists())
                self.assertTrue((source / 'repo/data').exists())
                self.assert_refused(record)

    def test_scratch_unlink_before_progress_requires_confirmed_fenced_resume(self):
        for name in request.SCRATCH_NAMES:
            with self.subTest(name=name):
                record, source = self.scratch_attempt(4)
                journal, _ = self.paths(record)
                real_unlink = os.unlink
                def unlink(path, **kwargs):
                    if path == name:
                        entries = core.read_json(journal)['disposal']['entries']
                        current, = [e for e in entries if e['path'] == 'input/' + name]
                        self.assertTrue(current['authorized'])
                        self.assertNotIn('absent', current)
                        real_unlink(path, **kwargs)
                        raise OSError('lost unlink response')
                    return real_unlink(path, **kwargs)
                with patch.object(os, 'unlink', unlink):
                    result = self.call(record)
                self.assertEqual(result['status'], 'interrupted', result)
                self.assertFalse((source / name).exists())
                self.assertTrue((source / 'repo/data').exists())
                before = self.snapshot()
                self.assertEqual(self.call(record, False)['status'], 'interrupted')
                with patch.object(purge, 'fence_record', side_effect=OSError('unfenced journal')) as fence:
                    self.assertEqual(self.call(record)['status'], 'interrupted')
                    fence.assert_called_once()
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.call(record)['status'], 'purged')
                self.assertFalse(journal.exists())

    def test_scratch_resume_refuses_new_files_in_emptied_input(self):
        record = self.attempt(replacement=False)
        self.failed_import(record)
        source = Path(record['stage']) / 'input'
        real_publish = request.publish
        def publish(a, path, value):
            real_publish(a, path, value)
            if any(item['path'] == 'input/repo' and item.get('absent') for item in value['disposal']['entries']):
                raise OSError('stop after input removal')
        with patch.object(request, 'publish', publish):
            self.assertEqual(self.call(record)['status'], 'interrupted')
        self.assertEqual(list(source.iterdir()), [])
        (source / 'native-values').touch(mode=0o600)
        self.assert_refused(record)
        self.assertTrue((source.parent / 'owned/image.sfs').exists())

    def test_scratch_proof_survives_stage_and_journal_retirement(self):
        for count in (0, 3):
            with self.subTest(count=count):
                record, source = self.scratch_attempt(count)
                journal, completion = self.paths(record)
                with patch.object(purge, 'publish_completion', side_effect=OSError('stop before receipt')):
                    self.assertEqual(self.call(record)['status'], 'interrupted')
                self.assertFalse(source.parent.exists())
                self.assertFalse(completion.exists())
                original = journal.read_bytes()
                for change in ('empty', 'missing', 'output'):
                    with self.subTest(change=change):
                        value = json.loads(original)
                        if change == 'empty':
                            value['actors'] = []
                        elif change == 'missing':
                            del value['actors']
                        else:
                            value['actors'][-1]['output_bytes'] += 1
                        journal.write_bytes(request.encoded(value))
                        self.assert_refused(record, status='interrupted', code='unverified-writer')
                journal.write_bytes(original)
                for path in (journal, completion):
                    original = path.read_bytes()
                    changes = ['drop', 'repo', 'omit', 'proof', 'attempted']
                    if count:
                        changes.extend(['manifest', 'stamp'])
                    for change in changes:
                        with self.subTest(control=path.parent.name, change=change):
                            value = json.loads(original)
                            entries = value['disposal']['entries']
                            if change == 'drop':
                                del value['scratch']
                                if path == completion:
                                    del value['phase'], value['creation_attempted']
                            elif change == 'repo':
                                next(e for e in entries if e['path'] == 'input/repo')['file'][1] += 1
                            elif change == 'manifest':
                                entries[0]['file'][1] += 1
                            elif change == 'stamp':
                                entries[0]['stamp'][0] += 1
                            elif change == 'attempted':
                                value['creation_attempted'] = True
                            elif change == 'omit':
                                entries.pop(0)
                            else:
                                value['scratch']['repository'][1] = max(e['file'][1] for e in entries) + 1
                            path.write_bytes(request.encoded(value))
                            if path == journal and change == 'proof':
                                self.assert_refused(record, status='writer-unverified', code='actor-input-disagreement')
                            else:
                                self.assert_refused(record)
                    path.write_bytes(original)
                    if path == journal:
                        real_unlink = os.unlink
                        def unlink(name, **kwargs):
                            result = real_unlink(name, **kwargs)
                            if name == journal.name:
                                raise OSError('lost journal retirement response')
                            return result
                        with patch.object(os, 'unlink', unlink):
                            self.assertEqual(self.call(record)['status'], 'interrupted')
                        self.assertFalse(journal.exists())
                        self.assertTrue(completion.exists())
                self.assertTrue(self.call(record)['already_complete'])


if __name__ == '__main__':
    unittest.main()
