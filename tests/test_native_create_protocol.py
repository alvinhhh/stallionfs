"""Controller/stream protocol regressions on bounded disposable fixtures."""
import copy
import contextlib
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from stallionfs import core, _native
from stallionfs import _native_create_request as request
from stallionfs import _bundle, _native_create_git as git, _native_create_retry as retry
from stallionfs._native_create_recovery import Admission, Refusal


HISTORICAL_BUDGET = {
    'policy': 'finite-traversal-v2-derived',
    'header_sha256': '9e4d18292efc23bda796609d9c4a0e695fca921d859562096eac6440fcad868c',
    'implementation_sha256': 'a9d2934ba3b2b21f184dc67148892d9fbc9e52f62a670d624218dec2b46460a1',
}
PREVIOUS_BUDGET = dict(HISTORICAL_BUDGET,
    implementation_sha256='bad196d30359ca5410cf3474771ccb3ebad9b874507a6cbb63ab59d700af9841')
EXPLICIT_BUDGET = dict(raw_cells=65536, metadata_read_bytes=1048576, metadata_hash_bytes=2097152,
                       checks=8192, auxiliary_bytes=4194304, auxiliary_io_bytes=8388608)


class CreationProtocol(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sfs-create-protocol-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / 'store'
        self.store = core.Store(self.root)
        self.workspace = 'a' * 32
        self.seed = 'b' * 64
        self.seed_path = self.root / 'seeds' / self.seed
        self.seed_path.mkdir(mode=0o700)
        from stallionfs._bundle import GIT_CONTRACT, PUBLISHER_TEAM
        from native_writer_fixture import INPUT, qualify
        qualify(self)
        self.contract = {**GIT_CONTRACT, 'input_inventory_sha256': INPUT, 'payload_entries': 239, 'payload_sha256': '1' * 64,
            'descriptor_sha256': '2' * 64, 'executable_sha256': '3' * 64,
            'source_build_id': '4' * 64, 'publisher': PUBLISHER_TEAM}

    def prepare(self, workspace, *, budget=None):
        return request.prepare_controller(self.root, self.held, self.seed_path,
            {'id': self.seed, 'commit': '5' * 40}, workspace=workspace, transaction=workspace,
            name='', jobs=1, capacity=1, budget=budget, install_profile=None, host=None, runtime=self.contract)

    @contextlib.contextmanager
    def prepared_request(self, *, budget=None):
        with core.lock(self.root / '.lock') as store, core.lock(self.root / 'locks' / ('seed-' + self.seed)) as seed:
            self.held = (store, seed)
            with self.prepare(self.workspace, budget=budget) as prepared:
                yield prepared

    def bind_spec(self, a, spec, record):
        record.update(protocol=spec['protocol'], spec_digest=request.digest(spec))
        stage = Path(record['stage'])
        for path, value in ((stage / 'create-spec.json', spec),
                            (stage / 'native-create', request.marker(record)),
                            (self.root / 'journals' / (record['workspace'] + '.json'), record)):
            a.publish(path, value)

    def test_prepared_request_pins_installed_importer_manifest(self):
        package = Path(request.__file__).resolve().parent
        manifest_path = package / '_benchmark_runtime/manifest.json'
        checkout_package = Path(__file__).resolve().parents[1] / 'stallionfs'
        if not manifest_path.exists() and package == checkout_package:
            self.skipTest('installed package manifest required; running directly from checkout')
        manifest = json.loads(manifest_path.read_bytes())
        self.assertEqual(manifest['schema'], 1)
        self.assertEqual(manifest['kind'], 'build-source provenance')
        sources = manifest['build_source_sha256']
        expected = {'policy': 'finite-traversal-v2-derived',
                    'header_sha256': sources['stallionfs/_native_import.h'],
                    'implementation_sha256': sources['stallionfs/_native_import.c']}
        for key in ('header_sha256', 'implementation_sha256'):
            self.assertRegex(expected[key], r'^[0-9a-f]{64}$')
        with self.prepared_request() as (a, spec, record):
            emitted = json.loads((Path(record['stage']) / 'create-spec.json').read_bytes())
            self.assertEqual(emitted, {'format': 1, **spec})
            self.assertEqual(emitted['budget'], expected)

    def test_historical_default_schema_and_bound_record_remain_readable(self):
        with self.prepared_request() as (a, spec, record):
            spec.pop('input_contract')
            for protocol in (3, 2):
                for budget in (HISTORICAL_BUDGET, PREVIOUS_BUDGET):
                    spec['budget'] = budget.copy()
                    with self.assertRaisesRegex(Refusal, 'request-budget'):
                        request.validate_budget(spec['budget'])
                    spec['protocol'] = protocol
                    spec['method'] = request.METHOD if protocol == 3 else request.LEGACY_METHOD
                    contract = _bundle.GIT_CONTRACT if protocol == 3 else _bundle.LEGACY_GIT_CONTRACT
                    spec['runtime'] = {**{key: self.contract[key] for key in (
                        'input_inventory_sha256', 'payload_entries', 'payload_sha256', 'descriptor_sha256',
                        'executable_sha256', 'source_build_id', 'publisher')}, **contract}
                    request.schema(spec)
                    self.bind_spec(a, spec, record)
                    self.assertEqual(request.validate(a, record), spec)

    def test_unknown_or_malformed_default_budget_is_request_budget(self):
        with self.prepared_request() as (a, spec, record):
            cases = [None, [], {}, {**HISTORICAL_BUDGET, 'policy': 'unknown'},
                     {**HISTORICAL_BUDGET, 'implementation_sha256': '0' * 64},
                     {**HISTORICAL_BUDGET, 'header_sha256': '0' * 64},
                     {**HISTORICAL_BUDGET, 'implementation_sha256': True},
                     {**HISTORICAL_BUDGET, 'header_sha256': ['malformed']},
                     {key: value for key, value in HISTORICAL_BUDGET.items() if key != 'policy'},
                     {**HISTORICAL_BUDGET, 'extra': 1}]
            cases.append(dict(request.DEFAULT_BUDGET, header_sha256=HISTORICAL_BUDGET['header_sha256']))
            cases.extend(dict(old, header_sha256=request.DEFAULT_BUDGET['header_sha256'])
                         for old in (HISTORICAL_BUDGET, PREVIOUS_BUDGET))
            for budget in cases:
                with self.subTest(budget=budget):
                    spec['budget'] = budget
                    self.bind_spec(a, spec, record)
                    for check in (lambda: request.schema(spec), lambda: request.validate(a, record)):
                        with self.assertRaises(Refusal) as caught:
                            check()
                        self.assertEqual(caught.exception.code, 'request-budget')

    def test_explicit_budget_preserves_values_and_requires_positive_uint64(self):
        with self.prepared_request(budget=EXPLICIT_BUDGET) as (a, spec, record):
            self.assertEqual(spec['budget'], {'explicit': EXPLICIT_BUDGET})
            self.assertEqual(request.validate(a, record), spec)
            for value in (1, (1 << 64) - 1):
                spec['budget'] = {'explicit': dict(EXPLICIT_BUDGET, raw_cells=value)}
                request.schema(spec)
            invalid = [{'explicit': dict(EXPLICIT_BUDGET, raw_cells=value)}
                       for value in (True, False, 0, -1, 1 << 64, 1.0, '1', None)]
            invalid += [{'explicit': None}, {'explicit': list(EXPLICIT_BUDGET)},
                        {'explicit': {key: value for key, value in EXPLICIT_BUDGET.items() if key != 'checks'}},
                        {'explicit': dict(EXPLICIT_BUDGET, extra=1)},
                        {'explicit': EXPLICIT_BUDGET, 'policy': 'finite-traversal-v2-derived'}]
            for budget in invalid:
                with self.subTest(budget=budget), self.assertRaises(Refusal) as caught:
                    request.schema(dict(spec, budget=budget))
                self.assertEqual(caught.exception.code, 'request-budget')

    def test_scratch_contract_precedes_the_import_attempt(self):
        with self.prepared_request(budget=EXPLICIT_BUDGET) as (a, spec, record):
            self.assertEqual(spec['input_contract'], 'scratch-v1')
            for phase in request.PREINSTALL:
                request.journal_result(spec, dict(record, phase=phase))
            for value in (None, True, 1, {}, 'scratch-v2'):
                with self.assertRaisesRegex(Refusal, 'invalid-input-contract'):
                    request.schema(dict(spec, input_contract=value))
            for changes in (dict(creation_attempted=True, outcome='creation-attempted'),
                            dict(phase='complete'), dict(phase='install'), dict(scratch=None),
                            dict(input_cleanup=None), dict(installation={})):
                with self.subTest(changes=changes), self.assertRaises(Refusal):
                    request.journal_result(spec, {**record, 'phase': 'import', **changes})
            unmarked = spec.copy()
            del unmarked['input_contract']
            with self.assertRaisesRegex(Refusal, 'missing-input-contract'):
                request.schema(dict(unmarked, budget=request.DEFAULT_BUDGET))
            a.publish(Path(record['stage']) / 'create-spec.json', unmarked)
            with self.assertRaisesRegex(Refusal, 'request-digest'):
                request.validate(a, record)

    def test_retry_checks_import_receipts_before_reserving_a_child(self):
        from stallionfs._native_create_recovery import continue_creation
        journal = self.root / 'journals' / (self.workspace + '.json')
        limits = dict.fromkeys(EXPLICIT_BUDGET, 0)
        result = dict(ok=False, candidate_complete=False, creation_attempted=True,
                      import_committed=False, verified=False, outcome='retained-incomplete',
                      budget_explicit=False, resources=dict(policy='finite-traversal-v2', budget=limits))
        with self.prepared_request(budget=EXPLICIT_BUDGET) as (a, spec, record):
            # Pre-commit failure does not select even a requested explicit budget.
            device, inode = spec['input_identity']
            identities = iter([device, n] for n in range(1, 10)
                              if n not in (inode, spec['stage_identity'][1], spec['object'][1]))
            record['scratch'] = dict(parent=spec['input_identity'], repository=next(identities),
                                     files={key: next(identities) for key in request.SCRATCH_NAMES})
            record.update(phase='import', creation_attempted=True, outcome=result['outcome'], result=result)
            self.bind_spec(a, spec, record)
            self.assertEqual(request.validate(a, record), spec)
        missing = dict(record)
        del missing['result']
        nonzero = copy.deepcopy(record)
        nonzero['result']['resources']['budget']['checks'] = 1
        for bad, code in (
                (missing, 'invalid-result-state'),
                (dict(record, result=None), 'invalid-result-resources'),
                (dict(record, result=[]), 'invalid-result-resources'),
                (dict(record, outcome='not-created'), 'invalid-result-state'),
                (dict(record, result=dict(result, ok=0)), 'invalid-result-state'),
                (dict(record, result=dict(result, candidate_complete=None)), 'invalid-result-state'),
                (dict(record, result=dict(result, verified=True)), 'invalid-result-state'),
                (dict(record, result=dict(result, budget_explicit=True)), 'result-budget-disagreement'),
                (nonzero, 'result-budget-disagreement')):
            with (self.subTest(receipt=bad), patch.object(git, 'qualified_runtime') as runtime,
                    patch.object(retry.uuid, 'uuid4') as reserve,
                    patch.object(request, 'publish') as publish,
                    patch.object(core.Store, '_build_owned_native_candidate') as child):
                original = request.encoded(bad)
                journal.write_bytes(original)
                response = continue_creation(self.root, self.workspace, self.workspace)
                self.assertEqual(response['status'], 'blocked', response)
                self.assertEqual(response.get('code'), code, response)
                for effect in (runtime, reserve, publish, child):
                    effect.assert_not_called()
                self.assertEqual(journal.read_bytes(), original)

    def test_changed_default_retry_refuses_before_reservation_or_child(self):
        self.assert_changed_default_retry_refused(HISTORICAL_BUDGET)

    def test_previous_default_retry_refuses_before_reservation_or_child(self):
        self.assert_changed_default_retry_refused(PREVIOUS_BUDGET)

    def assert_changed_default_retry_refused(self, budget):
        from stallionfs._native_create_recovery import continue_creation
        with self.prepared_request() as (a, spec, record):
            spec.pop('input_contract')
            spec['budget'] = budget.copy()
            self.bind_spec(a, spec, record)
            request.validate(a, record)
        def snapshot():
            return {str(path.relative_to(self.root)): (path.lstat().st_ino, path.lstat().st_mode, path.lstat().st_mtime_ns,
                    path.read_bytes() if path.is_file() else None)
                    for path in [self.root, *self.root.rglob('*')]}
        before = snapshot()
        with patch.object(git, 'qualified_runtime', side_effect=AssertionError('runtime admission')) as runtime, \
             patch.object(retry.uuid, 'uuid4', side_effect=AssertionError('reservation')) as reserve, \
             patch.object(request, 'publish', side_effect=AssertionError('journal write')) as publish, \
             patch.object(core.Store, '_build_owned_native_candidate', side_effect=AssertionError('child')) as child:
            result = continue_creation(self.root, self.workspace, self.workspace)
        self.assertEqual(result['status'], 'blocked', result)
        self.assertEqual(result.get('code'), 'budget-policy-changed', result)
        runtime.assert_not_called(); reserve.assert_not_called(); publish.assert_not_called(); child.assert_not_called()
        self.assertEqual(snapshot(), before)
        self.assertNotIn('replacement', core.read_json(self.root / 'journals' / (self.workspace + '.json')))

    def test_explicit_retry_preserves_budget_in_real_child_request(self):
        self.check_explicit_retry()

    def test_historical_explicit_retry_reserves_current_child(self):
        self.check_explicit_retry(historical=True)

    def test_historical_explicit_reservation_bootstraps_current_child(self):
        self.check_explicit_retry(historical=True, reserved=True)

    def check_explicit_retry(self, *, historical=False, reserved=False):
        from stallionfs._native_create_recovery import continue_creation
        with self.prepared_request(budget=EXPLICIT_BUDGET) as (a, spec, record):
            if historical:
                spec.pop('input_contract')
                if reserved:
                    record['replacement'] = dict(workspace='c'*32, transaction='d'*32,
                                                 parent_spec_digest=request.digest(spec))
                self.bind_spec(a, spec, record)
            original = copy.deepcopy(spec)
        children = []
        seed_meta = {'id': self.seed, 'commit': '5' * 40}
        def child(store, seed, **kwargs):
            # Exercise the real child request bootstrap without launching Git or an importer.
            self.assertEqual(seed, self.seed)
            self.assertEqual(kwargs['native_verification_budget'], EXPLICIT_BUDGET)
            attempt = kwargs['_attempt']
            with request.prepare_controller(self.root, kwargs['_held'], self.seed_path, seed_meta,
                    workspace=attempt['workspace'], transaction=attempt['transaction'], name=kwargs['name'],
                    jobs=kwargs['jobs'], capacity=kwargs['native_capacity_gib'],
                    budget=kwargs['native_verification_budget'], install_profile=kwargs['install_profile'],
                    host=kwargs['native_host'], runtime=self.contract, parent=attempt['parent'],
                    resume=kwargs['_resume']) as (admission, child_spec, child_record):
                children.append(admission.read(Path(child_record['stage']) / 'create-spec.json'))
            return {'fixture': 'child-request-prepared'}
        with patch.object(git, 'qualified_runtime', return_value={'contract': self.contract}), \
             patch.object(core.Store, 'object', return_value=(self.seed_path, seed_meta)), \
             patch.object(core.Store, '_build_owned_native_candidate', autospec=True, side_effect=child) as build:
            result = continue_creation(self.root, self.workspace, self.workspace)
            self.assertEqual(result['status'], 'replacement-created', result)
            # Re-enter both a complete specified journal and a torn spec prefix.
            self.assertEqual(continue_creation(self.root, self.workspace, self.workspace), result)
            stage = Path(children[0]['stage'])
            path = stage / 'create-spec.json'
            data = path.read_bytes()
            (self.root / 'journals' / (children[0]['workspace'] + '.json')).unlink()
            (stage / 'native-create').unlink()
            path.write_bytes(data[:data.index(b'scratch-v1') + 3])
            self.assertEqual(continue_creation(self.root, self.workspace, self.workspace), result)
            self.assertEqual(path.read_bytes(), data)
        self.assertEqual(build.call_count, 3)
        self.assertEqual(children, [children[0]] * 3)
        self.assertEqual(children[0]['budget'], {'explicit': EXPLICIT_BUDGET})
        self.assertEqual(children[0]['input_contract'], 'scratch-v1')
        parent = dict(workspace=self.workspace, transaction=self.workspace, spec_digest=request.digest(original))
        if not reserved:
            parent['input_contract'] = 'scratch-v1'
            child = children[0].copy()
            del child['input_contract']
            with self.assertRaisesRegex(Refusal, 'request-parent'):
                request.schema(child)
        self.assertEqual(children[0]['parent'], parent)
        reservation = core.read_json(self.root / 'journals' / (self.workspace + '.json'))['replacement']
        self.assertEqual(retry._reservation(reservation, original), parent)
        if not historical:
            del reservation['input_contract']
            with self.assertRaisesRegex(Refusal, 'invalid-reservation'):
                retry._reservation(reservation, original)
        emitted = json.loads((Path(original['stage']) / 'create-spec.json').read_bytes())
        self.assertEqual(emitted, {'format': 1, **original})

    @contextlib.contextmanager
    def controller(self, workspace):
        with core.lock(self.root / '.lock') as store, core.lock(self.root / 'locks' / ('seed-' + self.seed)) as seed:
            self.held = (store, seed)
            with self.prepare(workspace) as (a, spec, record):
                yield a, spec['lease']

    def test_exclusive_lease_is_durable_before_callback(self):
        with self.controller(self.workspace) as (a, lease):
            path = self.root / 'locks' / ('use-' + self.workspace)
            self.assertEqual(path.read_text(), lease['generation'] + '\n')
            self.assertEqual(a.bindings[path], lease['file'])
            with self.assertRaises(core.StallionError):
                with self.prepare(self.workspace):
                    self.fail('lease reused')
            child = subprocess.run([sys.executable, '-c',
                'import fcntl,sys; f=open(sys.argv[1]); fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)', str(path)],
                capture_output=True, timeout=5)
            self.assertNotEqual(child.returncode, 0)
        self.assertTrue(path.exists())

    def test_lease_failure_never_enters_effect_scope(self):
        for operation in ('write', 'fsync', 'pread'):
            with self.subTest(operation=operation):
                workspace = {'write': 'b', 'fsync': 'c', 'pread': 'd'}[operation] * 32
                kwargs = {'return_value': 0 if operation == 'write' else b'wrong'} if operation != 'fsync' else {
                    'side_effect': OSError(errno.ENOSPC, 'full')}
                with patch.object(request.os, operation, **kwargs):
                    with self.assertRaises((OSError, core.StallionError)):
                        with self.controller(workspace):
                            self.fail('effect after failed lease durability')

    def test_immutable_exclusive_and_readback(self):
        a = Admission(self.root)
        self.addCleanup(a.close)
        path = self.root / 'journals' / 'request.json'
        request.immutable(a, path, {'request': 'bound'})
        self.assertEqual(a.read(path), {'request': 'bound'})
        with self.assertRaises(FileExistsError):
            request.immutable(a, path, {'request': 'changed'})
        self.assertEqual(a.read(path), {'request': 'bound'})

    def test_branch_dots_refused(self):
        with self.assertRaises(core.StallionError):
            request.branch_name('a..b', self.workspace)
        self.assertEqual(request.branch_name('a.b', self.workspace), 'stallionfs/a.b-' + self.workspace)

    def execute(self, program, **kwargs):
        log = self.base / 'logs'
        log.mkdir(mode=0o700)
        record, receipts = {}, []
        def persist():
            receipts.append(copy.deepcopy(record))
        try:
            _native.execute_owned([sys.executable, '-c', program], record, persist, log,
                cwd=self.base, env={'PATH': '/usr/bin:/bin', 'ONLY': 'selected'}, **kwargs)
        finally:
            self.record, self.receipts, self.log = record, receipts, log
        return record

    def test_pipe_receipt_order_environment_and_durable_eof(self):
        result = self.execute('import os; print(os.environ["ONLY"]); print(os.getcwd())', output_limit=4096)
        self.assertTrue(self.receipts[0]['child_pending'])
        self.assertIsNone(self.receipts[0]['pid'])
        self.assertTrue(result['reaped'])
        self.assertTrue(result['streams_durable'])
        self.assertTrue(result['streams_eof'])
        self.assertEqual((self.log / 'stdout').read_text(), 'selected\n' + str(self.base) + '\n')

    def test_exit_zero_cannot_override_output_overflow(self):
        with self.assertRaises(ValueError):
            self.execute('import os; os.write(1,b"x"*4097)', output_limit=4096)
        self.assertEqual(self.record['collector_error'], 'output-limit')
        self.assertFalse(self.record['streams_durable'])
        self.assertEqual(self.record['outcome'], 'unknown')
        self.assertTrue(self.record['reaped'])
        self.assertLessEqual((self.log / 'stdout').stat().st_size, 4096)

    def test_two_mib_limit_is_combined_across_both_pipes(self):
        with self.assertRaises(ValueError):
            self.execute('import os; os.write(1,b"x"*(1024*1024)); os.write(2,b"y"*(1024*1024+1))',
                         output_limit=2 * 1024 * 1024)
        self.assertEqual(self.record['collector_error'], 'output-limit')
        self.assertEqual(self.record['outcome'], 'unknown')
        self.assertLessEqual(sum((self.log / name).stat().st_size for name in ('stdout', 'stderr')), 2 * 1024 * 1024)

    def test_output_fsync_failure_overrides_exit_zero(self):
        with patch.object(_native.os, 'fsync', side_effect=OSError(errno.ENOSPC, 'full')):
            with self.assertRaises(OSError):
                self.execute('print("complete")', output_limit=4096)
        self.assertEqual(self.record['returncode'], 0)
        self.assertFalse(self.record['streams_durable'])
        self.assertEqual(self.record['outcome'], 'unknown')

    def test_inherited_pipe_is_not_terminal_completion(self):
        # This controlled child exits while its descendant briefly owns the pipes.
        # Both handles terminate naturally within the bounded fixture duration.
        with self.assertRaises(subprocess.TimeoutExpired):
            self.execute('import os,time; pid=os.fork(); time.sleep(.4) if pid==0 else None',
                         output_limit=4096, deadline=.1)
        self.assertFalse(self.record['streams_eof'])
        self.assertFalse(self.record['streams_durable'])

    def test_pipes_close_when_failure_precedes_collection(self):
        for boundary in ('running-persist', 'interrupt', 'first-register', 'second-register'):
            with self.subTest(boundary=boundary):
                log = self.base / boundary; log.mkdir(mode=0o700)
                record, children, descriptors = {}, [], []
                original_launch = subprocess.Popen
                original_selector = _native.selectors.DefaultSelector
                primary = KeyboardInterrupt('after launch') if boundary == 'interrupt' else OSError(errno.ENOSPC, boundary)
                def launch(*args, **kwargs):
                    child = original_launch(*args, **kwargs)
                    children.append(child)
                    descriptors.extend(pipe.fileno() for pipe in (child.stdout, child.stderr))
                    return child
                def persist():
                    if record['outcome'] == 'running' and boundary in ('running-persist', 'interrupt'):
                        raise primary
                def selector():
                    result = original_selector(); register = result.register; calls = []
                    def failing_register(*args, **kwargs):
                        calls.append(True)
                        if len(calls) == (1 if boundary == 'first-register' else 2): raise primary
                        return register(*args, **kwargs)
                    if boundary.endswith('register'): result.register = failing_register
                    return result
                with patch.object(subprocess, 'Popen', launch), patch.object(_native.selectors, 'DefaultSelector', selector):
                    with self.assertRaises(type(primary)) as caught:
                        _native.execute_owned([sys.executable, '-c', 'import time; time.sleep(5)'], record, persist,
                            log, cwd=self.base, env={'PATH': '/usr/bin:/bin'}, output_limit=4096)
                self.assertIs(caught.exception, primary)
                self.assertTrue(record['reaped']); self.assertFalse(record['child_pending'])
                self.assertEqual(record['outcome'], 'unknown'); self.assertFalse(record['streams_durable'])
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].poll())
                self.assertTrue(children[0].stdout.closed); self.assertTrue(children[0].stderr.closed)
                for fd in descriptors:
                    with self.assertRaises(OSError) as closed: os.fstat(fd)
                    self.assertEqual(closed.exception.errno, errno.EBADF)

    def test_pipe_close_failure_preserves_primary_and_closes_other_pipe(self):
        for has_primary in (True, False):
            with self.subTest(has_primary=has_primary):
                log = self.base / str(has_primary); log.mkdir(mode=0o700)
                record, children, pipes = {}, [], []
                original_launch = subprocess.Popen
                primary = OSError(errno.ENOSPC, 'running persistence')
                close_error = OSError(errno.EIO, 'consumed pipe close')
                class Pipe:
                    def __init__(self, stream): self.stream = stream
                    def __getattr__(self, key): return getattr(self.stream, key)
                    def close(self):
                        self.stream.close()
                        raise close_error
                def launch(*args, **kwargs):
                    child = original_launch(*args, **kwargs)
                    children.append(child); pipes.extend((child.stdout, child.stderr))
                    child.stdout = Pipe(child.stdout)
                    return child
                def persist():
                    if has_primary and record['outcome'] == 'running': raise primary
                with patch.object(subprocess, 'Popen', launch):
                    with self.assertRaises(OSError) as caught:
                        _native.execute_owned([sys.executable, '-c', 'print("bounded")'], record, persist, log,
                            cwd=self.base, env={'PATH': '/usr/bin:/bin'}, output_limit=4096)
                self.assertIs(caught.exception, primary if has_primary else close_error)
                self.assertTrue(all(pipe.closed for pipe in pipes))
                self.assertTrue(record['reaped']); self.assertEqual(record['outcome'], 'unknown')
                self.assertFalse(record['streams_durable'])
                self.assertEqual(record['stream_close_errors'], ['OSError'])
