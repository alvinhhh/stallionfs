"""Inert synthetic fixtures in archived format=1 layouts; no installed execution."""
import builtins
import ast
import contextlib
import copy
import ctypes
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import types
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
OBSERVER = HERE.parent/'filesystem/fskit/maintenance_observer.py'
spec = importlib.util.spec_from_file_location('maintenance_observer', OBSERVER)
o = importlib.util.module_from_spec(spec); spec.loader.exec_module(o)

def save(path, value):
    path.write_text(json.dumps({'format':1, **value}, sort_keys=True)+'\n'); path.chmod(0o600)

def touch(path, data=''):
    path.write_text(data); path.chmod(0o600)

def native_metadata(path):
    c=ctypes.CDLL('/usr/lib/libSystem.B.dylib',use_errno=True)
    c.listxattr.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    c.listxattr.restype=ctypes.c_ssize_t
    c.getxattr.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint32,ctypes.c_int]
    c.getxattr.restype=ctypes.c_ssize_t
    encoded=os.fsencode(path); size=c.listxattr(encoded,None,0,1)
    if size<0: raise OSError(ctypes.get_errno(),'snapshot listxattr')
    names=ctypes.create_string_buffer(size);actual=c.listxattr(encoded,names,size,1)
    if actual!=size: raise OSError('snapshot xattr names changed')
    attrs={}
    for name in names.raw[:size].split(b'\0'):
        if not name:continue
        n=c.getxattr(encoded,name,None,0,0,1)
        if n<0:raise OSError(ctypes.get_errno(),'snapshot getxattr')
        data=ctypes.create_string_buffer(n)
        if c.getxattr(encoded,name,data,n,0,1)!=n:raise OSError('snapshot xattr changed')
        attrs[os.fsdecode(name)]=data.raw.hex()
    c.acl_get_link_np.argtypes=[ctypes.c_char_p,ctypes.c_int];c.acl_get_link_np.restype=ctypes.c_void_p
    c.acl_to_text.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ssize_t)];c.acl_to_text.restype=ctypes.c_void_p
    c.acl_free.argtypes=[ctypes.c_void_p]
    acl=c.acl_get_link_np(encoded,0x100);text=''
    if acl:
        count=ctypes.c_ssize_t();ptr=c.acl_to_text(acl,ctypes.byref(count))
        if not ptr:raise OSError('snapshot acl unreadable')
        text=ctypes.string_at(ptr,count.value).decode();c.acl_free(ptr);c.acl_free(acl)
    elif ctypes.get_errno()!=2:raise OSError(ctypes.get_errno(),'snapshot acl')
    return dict(xattrs=attrs,acl=text)

def tree(root):
    result = {}
    for path in [root, *sorted(root.rglob('*'))]:
        info = path.lstat()
        try:metadata=native_metadata(path)
        except PermissionError as error:metadata=dict(metadata_unreadable_errno=error.errno)
        record = dict(identity=o.stamp(info), **metadata, kind=stat.S_IFMT(info.st_mode))
        if stat.S_ISREG(info.st_mode): record['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        if stat.S_ISLNK(info.st_mode): record['link'] = os.readlink(path)
        result[str(path.relative_to(root))] = record
    return result

def policy_state(report, retained_request):
    """Expected roots/identities come from the retained request, never the report."""
    binding=o.digest(retained_request)
    return dict(candidate_access='provably-none',downtime=True,observation=report,
        required_roots=copy.deepcopy(retained_request['roots']),request_binding=binding,
        old_runtime=copy.deepcopy(retained_request['runtime']),old_identity=copy.deepcopy(retained_request['old']),
        root_access=[dict(input=row['input'],candidate_access='provably-none',
            old_runtime=copy.deepcopy(retained_request['runtime']),old_identity=copy.deepcopy(retained_request['old']),
            physical_identity=row.get('physical_identity'),request_binding=binding) for row in report['roots']])

@contextlib.contextmanager
def write_guard():
    """Python call traps only. Native direct syscalls are not intercepted."""
    real_open, real_builtin = os.open, builtins.open
    def guarded_open(path, flags, *args, **kwargs):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise AssertionError('write-capable-open')
        return real_open(path, flags, *args, **kwargs)
    def guarded_builtin(path, mode='r', *args, **kwargs):
        if any(c in mode for c in 'wax+'):
            raise AssertionError('write-capable-builtin-open')
        return real_builtin(path, mode, *args, **kwargs)
    def forbidden(*args, **kwargs):
        raise AssertionError('forbidden-call')
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(os, 'open', guarded_open))
        stack.enter_context(patch.object(builtins, 'open', guarded_builtin))
        stack.enter_context(patch.object(io, 'open', guarded_builtin))
        for name in ('write','pwrite','mkdir','makedirs','unlink','remove','rmdir','rename','replace',
                     'chmod','chown','fchmod','fchown','truncate','ftruncate','symlink','link','setxattr','removexattr'):
            if hasattr(os,name):stack.enter_context(patch.object(os, name, forbidden))
        stack.enter_context(patch.object(subprocess, 'Popen', forbidden))
        yield

class Inert(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='maintenance-observer-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.base.chmod(0o700)
        self.root = self.base/'store'; self.root.mkdir(mode=0o700)
        for name in o.COLLECTIONS: (self.root/name).mkdir(mode=0o700)
        touch(self.root/'.lock')
        save(self.root/'store.json', {'application':'stallionfs'})
        self.activity = dict(cooperative_downtime=True, mounts=[], helpers=[], descendants=[], uncertainties=[])
        self.request = dict(operation='upgrade', roots=[dict(literal=str(self.root), reason='default')],
                            root_contract=dict(default=str(self.root),environment=None),
                            old={'fixture':'original-build'}, candidate=None,
                            archives={'old':'retained-fixture','new':None}, activity=self.activity)

    def check(self, request=None, **kwargs):
        before = tree(self.base)
        with write_guard(): result = o.observe(request or self.request, **kwargs)
        after = tree(self.base)
        self.assertEqual(before, after)
        self.assertFalse(any(self.base.rglob('*.pyc')))
        return result

    def codes(self, result):
        return [b['code'] for b in result['blockers']] + [b['code'] for row in result['roots'] for b in row['blockers']]

    def restore_state(self):
        self.request['runtime']={'fixture':'original-runtime'}
        retained_request=copy.deepcopy(self.request)
        report=self.check(retained_request)
        return policy_state(report,retained_request),retained_request

    def creation(self):
        workspace, transaction, seed = '1'*32, '2'*32, '3'*64
        stage = self.root/'staging'/('native-create-'+transaction); stage.mkdir(mode=0o700)
        for name in ('input','owned'): (stage/name).mkdir(mode=0o700)
        for name in ('seed-'+seed, 'use-'+workspace, 'workspace-'+workspace): touch(self.root/'locks'/name)
        runtime = {**o.GIT_CONTRACT, 'input_inventory_sha256': '4'*64,
                   'payload_entries': 1, 'payload_sha256': '5'*64,
                   'descriptor_sha256': '6'*64, 'executable_sha256': '7'*64,
                   'source_build_id': '8'*64, 'publisher': o.PUBLISHER_TEAM}
        generation = o.generation(None, workspace, transaction)
        touch(self.root/'locks'/('use-'+workspace), generation+'\n')
        identity = lambda p:o.pair(p.stat())
        fields = dict(protocol=3, input_contract='scratch-v1', workspace=workspace, transaction=transaction, seed=seed,
            seed_identity=[0,0], commit='6'*40, name='fixture', branch=o.branch_name('fixture',workspace),
            capacity_gib=1, jobs=1, budget=o.DEFAULT_BUDGET, install=True, profile='production',
            host='/Applications/StallionFS.app/Contents/MacOS/StallionFS', stage=str(stage),
            stage_identity=identity(stage), input_identity=identity(stage/'input'), object=identity(stage/'owned'),
            store_lock=identity(self.root/'.lock'), seed_lock=identity(self.root/'locks'/('seed-'+seed)),
            lease=dict(file=identity(self.root/'locks'/('use-'+workspace)), generation=generation),
            workspace_lock=identity(self.root/'locks'/('workspace-'+workspace)), method=o.METHOD, runtime=runtime, parent=None)
        o.schema(fields)
        record = {key:fields[key] for key in ('workspace','transaction','seed','stage','stage_identity','object')}
        record.update(operation='native-create', candidate=str(stage/'owned'), final=str(self.root/'workspaces'/workspace),
                      protocol=3, spec_digest=o.digest(fields), phase='specified', actors=[], creation_attempted=False,
                      outcome='preparing', helpers=[], child_pending=False)
        save(stage/'create-spec.json',fields); save(stage/'native-create',o.marker(record))
        journal = self.root/'journals'/(workspace+'.json'); save(journal,record)
        self.request['runtime'] = runtime
        return fields, record, journal, stage

    def test_O1_empty_actual_store(self):
        result = self.check()
        self.assertEqual(result['status'],'no-known-blockers-at-observation')
        self.assertEqual(set(result['roots'][0]['coverage']),set(o.COLLECTIONS)|{'store.json','.lock','cleanup.json:absent'})

    def test_historical_creation_budget_remains_readable_by_pending_observer(self):
        fields, record, journal, stage = self.creation()
        fields.pop('input_contract')
        historical = {
            'policy': 'finite-traversal-v2-derived',
            'header_sha256': '9e4d18292efc23bda796609d9c4a0e695fca921d859562096eac6440fcad868c',
            'implementation_sha256': 'a9d2934ba3b2b21f184dc67148892d9fbc9e52f62a670d624218dec2b46460a1',
        }
        for protocol in (3, 2):
            for implementation in (historical['implementation_sha256'],
                                   'bad196d30359ca5410cf3474771ccb3ebad9b874507a6cbb63ab59d700af9841'):
                fields['budget'] = dict(historical, implementation_sha256=implementation)
                contract = o.GIT_CONTRACT if protocol == 3 else o.LEGACY_GIT_CONTRACT
                fields.update(protocol=protocol, method=o.METHOD if protocol == 3 else o.LEGACY_METHOD,
                              runtime={**{key: fields['runtime'][key] for key in (
                                  'input_inventory_sha256', 'payload_entries', 'payload_sha256', 'descriptor_sha256',
                                  'executable_sha256', 'source_build_id', 'publisher')}, **contract})
                o.schema(fields)
                record.update(protocol=protocol, spec_digest=o.digest(fields))
                save(stage / 'create-spec.json', fields)
                save(stage / 'native-create', o.marker(record)); save(journal, record)
                self.request['runtime'] = fields['runtime']
                result = self.check()
                self.assertTrue(result['complete'], result)
                entry = next(row for row in result['roots'][0]['entries'] if row.get('operation') == 'native-create')
                self.assertEqual(entry['status'], 'pending')
                self.assertEqual(entry['request_digest'], record['spec_digest'])
                self.assertTrue(entry['blocking'])

    def test_pending_observer_refuses_unknown_and_malformed_creation_budget(self):
        fields, record, journal, stage = self.creation()
        current = fields['budget'].copy()
        for budget in (None, [], {}, dict(current, policy='unknown'),
                       dict(current, header_sha256='9e4d18292efc23bda796609d9c4a0e695fca921d859562096eac6440fcad868c'),
                       dict(current, implementation_sha256='a9d2934ba3b2b21f184dc67148892d9fbc9e52f62a670d624218dec2b46460a1'),
                       dict(current, implementation_sha256='bad196d30359ca5410cf3474771ccb3ebad9b874507a6cbb63ab59d700af9841'),
                       dict(current, implementation_sha256='0' * 64),
                       dict(current, header_sha256='0' * 64), dict(current, header_sha256=True),
                       dict(current, extra=1), {'explicit': {'checks': 1}}):
            with self.subTest(budget=budget):
                fields['budget'] = budget
                record['spec_digest'] = o.digest(fields)
                save(stage / 'create-spec.json', fields)
                save(stage / 'native-create', o.marker(record)); save(journal, record)
                result = self.check()
                self.assertIn('request-budget', self.codes(result))
                self.assertEqual(result['exit_code'], 1)

    def import_result(self, **changes):
        result = dict(ok=True, creation_attempted=True, verified=True, import_committed=True,
                      candidate_complete=True, outcome='candidate-created', budget_explicit=False,
                      resources=dict(policy='finite-traversal-v2', budget=dict.fromkeys(o.BUDGET_KEYS, 1)))
        return dict(result, **changes)

    def scratch(self, fields, record, stage):
        host = stage/'input'
        repo = host/'repo'; repo.mkdir(mode=0o700)
        files = {}
        for name in ('native-inventory', 'native-values', 'native-ranges', 'native-xattr-names'):
            touch(host/name); files[name] = o.pair((host/name).stat())
        record['scratch'] = dict(parent=fields['input_identity'], repository=o.pair(repo.stat()), files=files)
        record['actors'] = [dict(input=dict(repository=o.pair(repo.stat())))]*5

    def pending_report(self, journal, record, error=None):
        save(journal, record)
        report = self.check()
        self.assertEqual(report['exit_code'], 1)
        self.assertFalse(report['maintenance_clearance'])
        if error:
            self.assertFalse(report['complete'])
            self.assertIn(error, self.codes(report))
        else:
            self.assertTrue(report['complete'], report)
            entry, = [e for e in report['roots'][0]['entries'] if e.get('operation') == 'native-create']
            self.assertEqual(entry['status'], 'pending')
            self.assertTrue(entry['blocking'])
        return report

    def test_observer_checks_resources_and_missing_results(self):
        fields, record, journal, _ = self.creation()
        budget = dict.fromkeys(o.BUDGET_KEYS, 1)
        resources = dict(policy='finite-traversal-v2', budget=budget)
        result = self.import_result()
        budgets = [None, [], {}, dict(budget, extra=1)]
        budgets.extend(dict(budget, checks=n) for n in (True, 1.0, -1, 1 << 64))
        cases = [None, [], {}, dict(result, resources=None), dict(result, resources=dict(resources, policy='wrong'))]
        cases.extend(dict(result, resources=dict(resources, budget=b)) for b in budgets)
        for invalid in cases:
            with self.subTest(result=invalid):
                save(journal, dict(record, result=invalid))
                self.assertIn('invalid-result-resources', self.codes(self.check()))
        for missing in (dict(record, outcome='candidate-created'), dict(record, writer={})):
            with self.assertRaisesRegex(o.Refusal, 'invalid-result-state'):
                o.check_budget(fields['budget'], missing)
        for invalid in (dict(result, candidate_complete=1), dict(result, import_committed=1)):
            with self.assertRaisesRegex(o.Refusal, 'invalid-result-state'):
                o.check_budget(fields['budget'], dict(result=invalid))
        for invalid in (dict(result, budget_explicit=True),
                        self.import_result(ok=False, verified=False, import_committed=False,
                                           candidate_complete=False, outcome='retained-incomplete')):
            with self.assertRaisesRegex(o.Refusal, 'result-budget-disagreement'):
                o.check_budget(fields['budget'], dict(result=invalid))
        explicit = {'explicit': budget}
        o.check_budget(explicit, dict(result=dict(result, budget_explicit=True)))
        with self.assertRaisesRegex(o.Refusal, 'result-budget-disagreement'):
            o.check_budget({'explicit': dict(budget, checks=2)}, dict(result=dict(result, budget_explicit=True)))
        resources['budget'] = dict.fromkeys(o.BUDGET_KEYS, 0)
        o.check_budget(explicit, dict(result=self.import_result(ok=False, verified=False, candidate_complete=False,
            import_committed=False, outcome='retained-incomplete', resources=resources)))

    def test_observer_reads_old_proofs_and_checks_recorded_budget_mode(self):
        path = self.root / 'native-create.json'
        def read(value):
            save(path, value)
            access = o.Existing(str(self.root), o.LIMITS)
            try:
                access.admit()
                return access.read(path)
            finally:
                self.assertFalse(access.finish())
        result = self.import_result(resources=dict(policy='finite-traversal-v2', budget=dict.fromkeys(o.BUDGET_KEYS, 7)))
        self.assertEqual(read(dict(result=result)), dict(result=result))
        writer = dict(spec=dict(budget=o.HISTORICAL_BUDGET))
        proof = dict(writer=writer, result=result)
        self.assertEqual(read(proof), proof)
        for mode in (True, 0, None):
            with self.subTest(mode=mode), self.assertRaises(o.Refusal) as caught:
                read(dict(proof, result=dict(result, budget_explicit=mode)))
            self.assertEqual(caught.exception.code, 'result-budget-disagreement')

    def test_pending_observer_checks_import_budget_mode_and_limits(self):
        fields, record, journal, stage = self.creation()
        limits = dict.fromkeys(o.BUDGET_KEYS, 7)
        fields['budget'] = {'explicit': limits}
        record.update(spec_digest=o.digest(fields), phase='import', creation_attempted=True,
                      outcome='retained-incomplete')
        self.scratch(fields, record, stage)
        save(stage / 'create-spec.json', fields)
        save(stage / 'native-create', o.marker(record))
        save(journal, record)
        self.assertIn('invalid-result-state', self.codes(self.check()))
        save(journal, dict(record, result=None))
        self.assertIn('invalid-result-resources', self.codes(self.check()))
        result = dict(ok=False, creation_attempted=True, outcome=record['outcome'], verified=False,
                      import_committed=True, candidate_complete=False, budget_explicit=True,
                      resources=dict(policy='finite-traversal-v2', budget=limits))
        save(journal, dict(record, result=result))
        self.assertTrue(self.check()['complete'])
        for bad in (dict(result, budget_explicit=1), dict(result, budget_explicit=False),
                    dict(result, resources=dict(result['resources'], budget=dict(limits, checks=8)))):
            with self.subTest(result=bad):
                save(journal, dict(record, result=bad))
                self.assertIn('result-budget-disagreement', self.codes(self.check()))

    def test_pending_observer_refuses_float_protocol_in_journal_spec_and_marker(self):
        fields, record, journal, stage = self.creation()
        fields.pop('input_contract', None)
        fields['budget'] = o.HISTORICAL_BUDGET
        for protocol in (2, 3):
            contract = o.LEGACY_GIT_CONTRACT if protocol == 2 else o.GIT_CONTRACT
            fields.update(protocol=protocol, method=o.LEGACY_METHOD if protocol == 2 else o.METHOD,
                          runtime={**{k: fields['runtime'][k] for k in ('input_inventory_sha256','payload_entries','payload_sha256',
                              'descriptor_sha256','executable_sha256','source_build_id','publisher')}, **contract})
            record.update(protocol=protocol, spec_digest=o.digest(fields))
            for location in ('journal','spec','marker'):
                with self.subTest(protocol=protocol, location=location):
                    spec, current = copy.deepcopy(fields), copy.deepcopy(record)
                    if location == 'spec': spec['protocol'] = float(protocol)
                    if location == 'journal': current['protocol'] = float(protocol)
                    current['spec_digest'] = o.digest(spec)
                    marker = o.marker(current)
                    if location == 'marker': marker['protocol'] = float(protocol)
                    save(stage/'create-spec.json', spec); save(stage/'native-create', marker)
                    report = self.pending_report(journal, current, {'journal': 'request-protocol', 'spec': 'request-schema', 'marker': 'marker-journal-disagreement'}[location])

    def test_pending_historical_missing_input_and_install_locations(self):
        fields, record, journal, stage = self.creation()
        host, source, final = stage/'input', stage/'owned', Path(record['final'])
        host.rename(self.base/'original-input')
        result = self.import_result()
        fields.pop('input_contract', None)
        fields['budget'] = o.HISTORICAL_BUDGET
        for protocol in (2, 3):
            contract = o.LEGACY_GIT_CONTRACT if protocol == 2 else o.GIT_CONTRACT
            fields.update(protocol=protocol, method=o.LEGACY_METHOD if protocol == 2 else o.METHOD,
                          budget=o.HISTORICAL_BUDGET,
                          runtime={**{k: fields['runtime'][k] for k in ('input_inventory_sha256','payload_entries','payload_sha256',
                              'descriptor_sha256','executable_sha256','source_build_id','publisher')}, **contract})
            record.update(protocol=protocol, spec_digest=o.digest(fields), phase='complete',
                          creation_attempted=True, outcome='candidate-created', result=result)
            save(stage/'create-spec.json', fields); save(stage/'native-create', o.marker(record))
            with self.subTest(protocol=protocol):
                (self.base/'original-input').rename(host)
                self.pending_report(journal, record)
                host.rename(self.base/'original-input')
                self.pending_report(journal, record)
                self.pending_report(journal, dict(record, phase='import'), 'FileNotFoundError')
                installation = dict(metadata={}, first_mount_attempted=False, rename_attempted=True,
                                    guard=None, outcome='rename-attempted')
                for phase in ('import','complete','install'):
                    current = dict(record, phase=phase, installation=installation)
                    if phase == 'import':
                        self.pending_report(journal, current, 'FileNotFoundError')
                        (self.base/'original-input').rename(host)
                        missing = {k: v for k,v in current.items() if k not in ('phase','outcome','creation_attempted')}
                        self.pending_report(journal, missing, 'invalid-result-state')
                        self.pending_report(journal, {k:v for k,v in missing.items() if k != 'installation'}, 'invalid-result-state')
                        prepared = dict(installation, rename_attempted=False, outcome='prepared')
                        self.pending_report(journal, dict(current, installation=prepared))
                    self.pending_report(journal, current)
                    source.rename(final)
                    self.pending_report(journal, current)
                    self.pending_report(journal, dict(current, installation=dict(installation, rename_attempted=False)), 'missing-rename-authority')
                    self.pending_report(journal, dict(current, installation=dict(installation, outcome='prepared')), 'missing-rename-authority')
                    self.pending_report(journal, dict(current, installation=dict(installation, first_mount_attempted=True)), 'missing-rename-authority')
                    self.pending_report(journal, dict(current, installation=None), 'missing-rename-authority')
                    if phase == 'import':
                        self.pending_report(journal, dict(current, installation=prepared), 'missing-rename-authority')
                        host.rename(self.base/'original-input')
                        self.pending_report(journal, current, 'FileNotFoundError')
                        (self.base/'original-input').rename(host)
                    source.mkdir(mode=0o700)
                    self.pending_report(journal, current, 'ambiguous-location')
                    source.rmdir()
                    final.rename(self.base/'original-owned')
                    final.mkdir(mode=0o700)
                    self.pending_report(journal, current, 'directory-substitution')
                    final.rmdir(); (self.base/'original-owned').rename(source)
                    if phase == 'import':
                        host.rename(self.base/'original-input')
                host.mkdir(mode=0o700)
                self.pending_report(journal, record, 'directory-substitution')
                host.rmdir()
                source.rename(self.base/'original-owned')
                self.pending_report(journal, record, 'ambiguous-location')
                (self.base/'original-owned').rename(source)

    def test_pending_rename_requires_the_installation_record(self):
        fields, record, journal, stage = self.creation()
        fields.pop('input_contract')
        fields['budget'] = o.HISTORICAL_BUDGET
        record.update(spec_digest=o.digest(fields), phase='import', creation_attempted=True,
                      outcome='candidate-created', result=self.import_result())
        save(stage/'create-spec.json', fields)
        save(stage/'native-create', o.marker(record))
        install = dict(metadata={}, guard=None, first_mount_attempted=False,
                       rename_attempted=True, outcome='rename-attempted')
        for moved in (False, True):
            if moved:
                (stage/'owned').rename(record['final'])
            self.pending_report(journal, dict(record, installation=install))
            receipt = dict(attempt='1'*32, outcome='guard-pending')
            self.pending_report(journal, dict(record, installation=dict(install, continuation_receipts=[receipt])))
            for key in install:
                with self.subTest(moved=moved, missing=key):
                    partial = dict(install)
                    del partial[key]
                    self.pending_report(journal, dict(record, installation=partial), 'missing-rename-authority')
            for change in (dict(metadata=None), dict(guard=1), dict(unknown=True), dict(rename_attempted=1),
                           dict(lifecycle=[]), dict(continuation_receipts={}), dict(continuation_receipts=[receipt]*128),
                           dict(continuation_receipts=[dict(receipt, outcome='consumed')]),
                           dict(continuation_receipts=[dict(receipt, extra=None)])):
                with self.subTest(moved=moved, changed=tuple(change)):
                    self.pending_report(journal, dict(record, installation=dict(install, **change)), 'missing-rename-authority')

    def test_pending_result_state_follows_producer_order(self):
        fields, record, journal, stage = self.creation()
        self.scratch(fields, record, stage)
        record.update(phase='import')
        self.pending_report(journal, record)
        attempted = dict(record, creation_attempted=True, outcome='creation-attempted')
        self.pending_report(journal, attempted)
        zero = dict(policy='finite-traversal-v2', budget=dict.fromkeys(o.BUDGET_KEYS, 0))
        no_create = self.import_result(ok=False, creation_attempted=False, verified=False, import_committed=False,
                                      candidate_complete=False, outcome='not-created', resources=zero)
        # Callback publication precedes the native creation attempt; either journal flag is possible.
        for before in (False, True):
            self.pending_report(journal, dict(record, creation_attempted=before, outcome='not-created', result=no_create))
        result = self.import_result()
        complete = dict(attempted, outcome='candidate-created', result=result)
        self.pending_report(journal, complete)
        self.pending_report(journal, dict(complete, phase='complete'))
        install = dict(metadata={}, guard=None, first_mount_attempted=False, rename_attempted=True,
                       outcome='rename-attempted')
        self.pending_report(journal, dict(complete, installation=install), 'invalid-result-state')
        self.pending_report(journal, {k:v for k,v in complete.items() if k not in
                                    ('phase','outcome','creation_attempted')}, 'invalid-result-state')
        for changes in (dict(phase='complete'), dict(phase='install'), dict(creation_attempted=True),
                        dict(outcome='creation-attempted'), dict(creation_attempted=1), dict(installation={})):
            self.pending_report(journal, dict(record, **changes), 'invalid-result-state')
        for key in ('phase','outcome','creation_attempted'):
            missing = dict(complete); del missing[key]
            self.pending_report(journal, missing, 'invalid-result-state')
        for changes in (dict(outcome='preparing'), dict(creation_attempted=False), dict(phase='branch'), dict(installation={})):
            self.pending_report(journal, dict(complete, **changes), 'invalid-result-state')
        for changes in (dict(ok=False), dict(verified=False), dict(outcome='retained-incomplete'),
                        dict(creation_attempted=False), dict(import_committed=False), dict(candidate_complete=1)):
            self.pending_report(journal, dict(complete, result=dict(result, **changes)), 'invalid-result-state')
        incomplete = self.import_result(ok=False, verified=False, candidate_complete=False, outcome='retained-incomplete')
        self.pending_report(journal, dict(attempted, outcome='retained-incomplete', result=incomplete))
        self.pending_report(journal, dict(attempted, phase='complete', outcome='retained-incomplete', result=incomplete), 'invalid-result-state')

    def test_pending_scratch_prefix_and_reverse_cleanup_remain_blocking(self):
        fields, record, journal, stage = self.creation()
        host = stage/'input'
        repo = host/'repo'
        repo.mkdir(mode=0o700)
        names = ('native-inventory', 'native-values', 'native-ranges', 'native-xattr-names')
        scratch = dict(parent=fields['input_identity'], repository=o.pair(repo.stat()), files={})
        record.update(phase='import', scratch=scratch, actors=[dict(input=dict(repository=scratch['repository']))]*5)

        def observe(error=None, **changes):
            save(journal, dict(record, **changes))
            report = self.check()
            self.assertEqual(report['exit_code'], 1)
            if error:
                self.assertIn(error, self.codes(report))
                self.assertFalse(report['complete'])
                return
            self.assertTrue(report['complete'], report)
            entry, = [e for e in report['roots'][0]['entries'] if e.get('operation') == 'native-create']
            self.assertEqual(entry['status'], 'pending')
            self.assertTrue(entry['blocking'])

        observe()
        observe('invalid-scratch', scratch=dict(scratch, parent=fields['stage_identity']))
        observe('invalid-scratch', phase='specified')
        observe('invalid-scratch', input_cleanup='repo')
        for name in names:
            touch(host/name)
            scratch['files'][name] = o.pair((host/name).stat())
            observe()
            if name != names[-1]:
                observe('invalid-scratch', creation_attempted=True, outcome='creation-attempted')
        touch(stage/names[0])
        observe('invalid-scratch')
        (stage/names[0]).unlink()
        (host/names[0]).chmod(0o400)
        observe('invalid-scratch')
        (host/names[0]).chmod(0o600)
        files = scratch['files'].copy()
        del files[names[0]]
        observe('invalid-scratch', scratch=dict(scratch, files=files))
        observe('invalid-scratch', scratch=dict(scratch, files=dict(files, **{names[0]: scratch['repository']})))
        observe('invalid-scratch', actors=[dict(input=dict(repository=fields['stage_identity']))]*5)
        record.update(phase='complete', creation_attempted=True, outcome='candidate-created',
                      result=self.import_result())
        observe()
        del record['scratch']
        observe('invalid-scratch')
        record['scratch'] = scratch
        for step in ('repo','input','complete','unknown',None):
            observe('invalid-scratch', input_cleanup=step)
        for name in reversed(names):
            observe(input_cleanup=name)
            (host/name).unlink()
            observe(input_cleanup=name)
            observe('invalid-scratch')
        observe(input_cleanup='repo')
        repo.rmdir()
        observe(input_cleanup='repo')
        observe(input_cleanup='input')
        host.rmdir()
        observe(input_cleanup='input')
        observe(input_cleanup='complete')
        observe('invalid-scratch', phase='install', input_cleanup='input')
        observe(phase='install', input_cleanup='complete')
        final = Path(record['final'])
        (stage/'owned').rename(final)
        install = dict(metadata={}, first_mount_attempted=False, rename_attempted=True,
                       guard=None, outcome='rename-attempted')
        observe(phase='install', input_cleanup='complete', installation=install)
        lock = self.root/'locks'/('workspace-'+fields['workspace'])
        original = self.base/'original-lock'; lock.rename(original); touch(lock)
        observe('lock-substitution', phase='install', input_cleanup='complete', installation=install)
        lock.unlink(); original.rename(lock)
        final.rename(stage/'owned')
        del record['scratch']
        observe('unknown-journal-schema', input_cleanup='complete')

    def test_O2_absence_and_unavailable_parent(self):
        self.request['roots']=[dict(literal=str(self.base/'absent'),reason='default')]
        self.request['root_contract']['default']=str(self.base/'absent')
        result=self.check(); self.assertEqual(result['exit_code'],0)
        self.request['roots']=[dict(literal=str(self.base/'offline'/'absent'),reason='default')]
        self.request['root_contract']['default']=str(self.base/'offline'/'absent')
        result=self.check(); self.assertEqual(result['exit_code'],1)
        self.assertFalse(result['complete'])
        parent=self.base/'unreadable';parent.mkdir(mode=0)
        self.request['roots']=[dict(literal=str(parent/'absent'),reason='default')]
        self.request['root_contract']['default']=str(parent/'absent')
        self.assertEqual(self.check()['exit_code'],1)

    def test_O3_denominator_and_duplicates(self):
        self.request['roots'] += [dict(literal=str(self.root),reason='environment'),
            dict(literal=str(self.root)+'/',reason='explicit'),dict(literal=str(self.base/'missing'),reason='explicit')]
        self.request['root_contract']['environment']=str(self.root)
        result=self.check(); self.assertEqual(len(result['roots']),4)
        self.assertEqual(result['roots'][1]['duplicate_of'],str(self.root))
        self.assertFalse(result['complete']);self.assertEqual(result['exit_code'],1)
        self.request['roots'].reverse()
        self.assertEqual(len(self.check()['roots']),4)

    def test_O4_alias_mode_hardlink_acl_volume(self):
        alias=self.base/'alias';alias.symlink_to(self.root, target_is_directory=True)
        for literal in (str(alias),str(alias/'nested')):
            request={**self.request,'roots':[dict(literal=literal,reason='explicit'),*self.request['roots']]}
            self.assertEqual(self.check(request)['exit_code'],1)
        marker=self.root/'store.json';marker.chmod(0o644)
        self.assertIn('unsafe-owner-mode',self.codes(self.check()));marker.chmod(0o600)
        os.link(marker,self.base/'linked-control')
        self.assertIn('unsafe-type-or-hardlink',self.codes(self.check()));(self.base/'linked-control').unlink()
        original=o.empty_acl
        def acl(fd,**kwargs):
            if o.pair(os.fstat(fd))==o.pair(marker.stat()):raise o.Refusal('unsupported-acl')
            return original(fd,**kwargs)
        with patch.object(o,'empty_acl',acl): self.assertIn('unsupported-acl',self.codes(self.check()))
        realstat=os.stat
        def foreign(path,*args,**kwargs):
            info=realstat(path,*args,**kwargs)
            if str(path)=='store.json':
                values={key:getattr(info,key) for key in ('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')}
                values['st_dev']+=1;return types.SimpleNamespace(**values)
            return info
        with patch.object(os,'stat',foreign):self.assertIn('foreign-volume',self.codes(self.check()))
        def foreign_owner(path,*args,**kwargs):
            info=realstat(path,*args,**kwargs)
            if str(path)=='store.json':
                values={key:getattr(info,key) for key in ('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')}
                values['st_uid']+=1;return types.SimpleNamespace(**values)
            return info
        with patch.object(os,'stat',foreign_owner):self.assertIn('unsafe-owner-mode',self.codes(self.check()))

    def test_O4_replacement_detected(self):
        marker=self.root/'store.json'; replacement=self.base/'replacement';save(replacement,{'application':'stallionfs'})
        a=o.Existing(str(self.root),o.LIMITS);a.admit();a.read(marker)
        os.replace(replacement,marker)
        self.assertTrue(a.finish())

    def test_O5_missing_and_busy_locks(self):
        (self.root/'.lock').unlink()
        self.assertEqual(self.check()['exit_code'],1);touch(self.root/'.lock')
        for prefix,length in (('seed-',64),('use-',32),('workspace-',32)):
            path=self.root/'locks'/(prefix+'a'*length);touch(path)
            with path.open('rb') as stream:
                fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
                self.assertIn('busy-lock',self.codes(self.check()))
            path.unlink()
        self.assertEqual(self.check()['exit_code'],0)

    def test_O6_terminal_pending_unknown_and_cleanup(self):
        touch(self.root/'journals'/('.'+'a'*32+'.json.'+'b'*32),'interrupted publication bytes')
        save(self.root/'cleanup.json',{'enabled':False})
        retained_result=self.check();self.assertEqual(retained_result['exit_code'],1)
        retained=retained_result['roots'][0]['entries'][0]
        self.assertEqual(retained['status'],'retained-publication-remnant');self.assertTrue(retained['blocking'])
        fields,record,journal,stage=self.creation()
        result=self.check();self.assertTrue(result['complete']);self.assertEqual(result['exit_code'],1)
        entry=next(e for e in result['roots'][0]['entries'] if e.get('operation')=='native-create')
        self.assertEqual(entry['helper_activity'],'terminal-retained')
        for altered in (dict(child_pending=True),dict(actors=[{'role':'00-config','child_pending':True}])):
            save(journal,{**record,**altered})
            result=self.check();self.assertEqual(result['exit_code'],1)
            entry=next(e for e in result['roots'][0]['entries'] if e.get('operation')=='native-create')
            if 'child_pending' in altered:self.assertEqual(entry['helper_activity'],'unresolved')
            else:self.assertEqual(entry['actor_activity'],'requires-exact-actor-and-OS-attribution')
        for operation in ('native-mount','native-unmount','snapshot','rollback','retire','native-purge','unknown'):
            save(journal,{**record,'operation':operation})
            self.assertIn('unsupported-journal-operation',self.codes(self.check()))

    def test_O7_limits_and_partial_findings(self):
        touch(self.root/'journals'/('.'+'a'*32+'.json.'+'b'*32),'retained')
        for limits,code in ((dict(entries=3),'entry-budget'),(dict(document=4),'document-budget'),
                            (dict(control_bytes=4),'control-byte-budget'),(dict(roots=0),'request-root-budget'),
                            (dict(output=10),'output-budget')):
            result=self.check(limits=limits);self.assertIn(code,self.codes(result));self.assertEqual(result['exit_code'],1)
            if code=='output-budget':
                with self.assertRaises(o.Refusal):o.serialize(result)
        save(self.root/'journals'/'bad.json',{'format':99})
        result=self.check();self.assertTrue(result['roots'][0]['entries']);self.assertTrue(result['roots'][0]['omitted'])

    def test_O7_close_failure(self):
        original=os.close; failed=[]
        def close(fd):
            original(fd)
            if not failed:failed.append(fd);raise OSError('injected close result uncertainty')
        with patch.object(os,'close',close):self.assertIn('close-failed',self.codes(self.check()))

    def test_O8_call_traps_and_import_boundary(self):
        with write_guard():
            for call in (lambda:os.open(str(self.root/'forbidden'),os.O_CREAT|os.O_WRONLY,0o600),
                         lambda:(self.root/'forbidden').write_text('bad'),lambda:os.mkdir(self.root/'forbidden'),
                         lambda:subprocess.Popen(['/usr/bin/true'])):
                with self.assertRaises(AssertionError):call()
        self.assertFalse((self.root/'forbidden').exists())
        # Only the inventoried loader may import the installed validators.
        tree = ast.parse(OBSERVER.read_text())
        loader, = (node for node in tree.body if isinstance(node, ast.FunctionDef)
                   and node.name == 'installed_validators')
        admitted = set(ast.walk(loader))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertFalse(any(a.name.split('.')[0] == 'stallionfs' for a in node.names))
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                if node.module.split('.')[0] == 'stallionfs':
                    self.assertIn(node, admitted)
        for prohibited in ('Store','reconcile','lease','git','mount','unmount','native_engine'):
            with self.assertRaises(AttributeError):getattr(o,prohibited)
        self.assertEqual(self.check()['exit_code'],0)

    def test_O9_exact_runtime_bound_pending(self):
        fields,record,journal,stage=self.creation()
        result=self.check();entry=next(e for e in result['roots'][0]['entries'] if e.get('operation')=='native-create')
        self.assertTrue(entry['runtime_matches']); self.assertEqual(entry['runtime'],fields['runtime'])
        for key in ('descriptor_sha256','source_build_id','payload_sha256'):
            runtime=copy.deepcopy(fields['runtime']);runtime[key]='0'*64;self.request['runtime']=runtime
            result=self.check();entry=next(e for e in result['roots'][0]['entries'] if e.get('operation')=='native-create')
            self.assertFalse(entry['runtime_matches']);self.assertEqual(entry['runtime'],fields['runtime'])
        for phase in ('complete','install','unknown'):
            save(journal,{**record,'phase':phase})
            self.assertEqual(self.check()['exit_code'],1)
        for key,value in (('profile','private-sfsro27'),('host','/fixture/Contents/MacOS/StallionFS')):
            changed={**fields,key:value};changed_record={**record,'spec_digest':o.digest(changed)}
            save(stage/'create-spec.json',changed);save(stage/'native-create',o.marker(changed_record));save(journal,changed_record)
            result=self.check();entry=next(e for e in result['roots'][0]['entries'] if e.get('operation')=='native-create')
            self.assertFalse(entry['configuration_matches'])
            self.assertEqual(entry[key],value)
        save(stage/'create-spec.json',fields);save(stage/'native-create',o.marker(record))
        for update in (dict(installation={}),dict(first_mount_attempted=False),dict(first_use={'accepted':False})):
            save(journal,{**record,**update});self.assertEqual(self.check()['exit_code'],1)

    def test_B2_runtime_contract(self):
        runtime=dict(flags=['-I','-B','-S'], version=[3,13,18], initial_paths=['/original/stdlib'],
            cache_tag='cpython-313', gil=True,
            executable='/Applications/StallionFS.app/Contents/Resources/Runtime/CPython/bin/python3.13')
        self.assertTrue(o.runtime_contract(runtime,runtime))
        for key,value in (('version',[3,13,3]),('flags',['-I','-S']),('initial_paths',['/hostile']),
                          ('cache_tag','cpython-314'),('gil',False),('executable','/candidate/python')):
            with self.assertRaises(o.Refusal):o.runtime_contract({**runtime,key:value},runtime)

    def test_O10_activity_and_snapshot_only(self):
        for key in ('mounts','helpers','descendants','uncertainties'):
            self.activity[key]=[{'identity':'fixture-known-or-uncertain','lifetime':'unresolved'}]
            self.assertIn('activity-busy-or-unresolved',self.codes(self.check()));self.activity[key]=[]
        self.assertEqual(self.check()['exit_code'],0)
        touch(self.root/'journals'/'later.json','new work after observation')
        self.assertEqual(self.check()['exit_code'],1)

    def test_R4_R5_policy_and_missing_app(self):
        for access in ('potentially-mutating','unknown'):
            self.assertEqual(o.recovery_policy(dict(candidate_access=access,downtime=True),self.request),'same-candidate-repair-only-after-downtime')
            self.assertEqual(o.recovery_policy(dict(candidate_access=access,downtime=True,old_pending=True),self.request),
                             'stop-mixed-runtime-preserve-all')
        state,retained_request=self.restore_state()
        self.assertEqual(o.recovery_policy({**state,'missing_or_broken':True},retained_request),
                         'stop-missing-app-uncertainty')
        self.assertEqual(o.recovery_policy({**state,'missing_or_broken':True,
            'missing_app_route_qualified':True,'last_exact_version_known':True},retained_request),'restore-exact-same-version-then-observe')

    def test_R7_link_states(self):
        link=self.base/'link';target=self.base/'target'
        self.assertEqual(o.inspect_link(link,target),'no-link')
        link.symlink_to(target);self.assertEqual(o.inspect_link(link,target),'owned-dangling')
        touch(target);self.assertEqual(o.inspect_link(link,target),'owned-link')
        self.assertEqual(o.inspect_link(link,self.base/'other'),'foreign-entry-preserve')
        link.unlink();touch(link);self.assertEqual(o.inspect_link(link,target),'foreign-entry-preserve')

    def test_regression_temporary_native_intent_is_not_terminal(self):
        path=self.root/'journals'/('.'+'a'*32+'.json.'+'b'*32)
        for contents in ('arbitrary partial bytes',json.dumps({'format':1,'operation':'native-create',
                         'child_pending':True,'helpers':[{'pid':123,'reaped':False}]})):
            touch(path,contents)
            report=self.check();self.assertEqual(report['exit_code'],1);self.assertTrue(report['complete'])
            entry=report['roots'][0]['entries'][0]
            self.assertEqual(entry['status'],'retained-publication-remnant')
            self.assertFalse(entry['authoritative']);self.assertTrue(entry['blocking'])

    def test_regression_empty_default_environment_contract(self):
        for roots in ([],None,{},'not-a-list'):
            report=self.check({**self.request,'roots':roots})
            self.assertIn('empty-or-invalid-root-request',self.codes(report))
            self.assertFalse(report['complete']);self.assertEqual(report['exit_code'],1)
        report=self.check({**self.request,'root_contract':None})
        self.assertIn('invalid-root-contract',self.codes(report));self.assertEqual(len(report['roots']),1)
        report=self.check({**self.request,'roots':[dict(literal=str(self.root),reason='explicit')]})
        self.assertIn('default-root-not-accounted',self.codes(report))
        report=self.check({**self.request,'root_contract':dict(default=str(self.root),environment=str(self.base/'env'))})
        self.assertIn('environment-root-not-accounted',self.codes(report))
        environment=dict(literal=str(self.base/'env'),reason='environment')
        report=self.check({**self.request,'roots':[*self.request['roots'],environment],
            'root_contract':dict(default=str(self.root),environment=environment['literal'])})
        self.assertFalse(report['complete']);self.assertEqual(len(report['roots']),2)

    def test_regression_double_slash_preserves_later_root(self):
        bad=dict(literal='/'+str(self.root),reason='explicit')
        report=self.check({**self.request,'roots':[bad,*self.request['roots']]})
        self.assertEqual(report['exit_code'],1);self.assertEqual(len(report['roots']),2)
        self.assertEqual(report['roots'][0]['input'],bad)
        self.assertIn('unsupported-root-spelling',[b['code'] for b in report['roots'][0]['blockers']])
        self.assertTrue(report['roots'][1]['complete']);self.assertEqual(report['roots'][1]['blockers'],[])

    def test_regression_restore_requires_complete_bound_denominator(self):
        state,retained_request=self.restore_state()
        self.assertEqual(o.recovery_policy(state,retained_request),'old-samepath-restore-eligible-for-qualified-manual-procedure')
        for update in (dict(complete=False),dict(requested_roots_unavailable=True),dict(root_access=[]),
                       dict(required_roots=[]),dict(request_binding='different'),dict(old_runtime={'different':True}),
                       dict(old_identity={'different':True}),dict(observation=None)):
            self.assertEqual(o.recovery_policy({**state,**update},retained_request),'stop-incomplete-required-root-evidence')
        for field,value in (('candidate_access','unknown'),('old_runtime',{'different':True}),
                            ('old_identity',{'different':True}),('physical_identity',[0,0]),
                            ('request_binding','different'),('input',{'different':True})):
            changed=copy.deepcopy(state);changed['root_access'][0][field]=value
            self.assertEqual(o.recovery_policy(changed,retained_request),'stop-incomplete-required-root-evidence')
        for key,value in (('complete',False),('omitted',['uninspected']),('blockers',[{'code':'unknown'}])):
            changed=copy.deepcopy(state);changed['observation']['roots'][0][key]=value
            self.assertEqual(o.recovery_policy(changed,retained_request),'stop-incomplete-required-root-evidence')
        # Exact independent raw reproduction cannot supply optimistic flags instead of evidence.
        self.assertEqual(o.recovery_policy(dict(candidate_access='provably-none',downtime=True,old_pending=True,
            complete=False,requested_roots_unavailable=True),retained_request),'stop-incomplete-required-root-evidence')

    def test_regression_actual_missing_root_blocks_restore(self):
        state,unused_request=self.restore_state()
        request={**self.request,'roots':[*self.request['roots'],dict(literal=str(self.base/'missing'),reason='explicit')]}
        retained_request=copy.deepcopy(request)
        report=self.check(retained_request)
        changed={**policy_state(report,retained_request),'old_pending':True}
        self.assertEqual(o.recovery_policy(changed,retained_request),'stop-incomplete-required-root-evidence')
        changed.update(missing_or_broken=True,missing_app_route_qualified=True,last_exact_version_known=True)
        self.assertEqual(o.recovery_policy(changed,retained_request),'stop-incomplete-required-root-evidence')

    def test_r3_dropped_root_with_original_request_unchanged(self):
        self.request['runtime']={'fixture':'original-runtime'}
        self.request['roots'].append(dict(literal=str(self.base/'missing'),reason='explicit'))
        retained_request=copy.deepcopy(self.request);before=copy.deepcopy(retained_request)
        report=self.check(retained_request);filtered=copy.deepcopy(report)
        filtered['declared_roots']=filtered['declared_roots'][:1];filtered['roots']=filtered['roots'][:1]
        filtered.update(complete=True,status='no-known-blockers-at-observation',exit_code=0)
        self.assertEqual(filtered['request_binding'],o.digest(retained_request))
        state=policy_state(filtered,retained_request)
        self.assertEqual(o.recovery_policy(state,retained_request),'stop-incomplete-required-root-evidence')
        state['required_roots']=copy.deepcopy(filtered['declared_roots'])
        self.assertEqual(o.recovery_policy(state,retained_request),'stop-incomplete-required-root-evidence')
        self.assertEqual(retained_request,before)

    def test_r3_changed_report_context_with_original_request_unchanged(self):
        state,retained_request=self.restore_state();report=state['observation'];before=copy.deepcopy(retained_request)
        self.assertEqual(o.recovery_policy(state,retained_request),'old-samepath-restore-eligible-for-qualified-manual-procedure')
        for key,value in (('runtime',{'fixture':'replacement-runtime'}),('old',{'fixture':'replacement-artifact'}),
            ('candidate',{'fixture':'replacement-candidate'}),('archives',{'fixture':'replacement-archives'}),
            ('root_contract',{'default':str(self.root),'environment':str(self.root)}),
            ('operation','removal'),('activity',{'cooperative_downtime':False})):
            changed=copy.deepcopy(report);changed[key]=value
            self.assertEqual(changed['request_binding'],o.digest(retained_request))
            changed_state=policy_state(changed,retained_request)
            self.assertEqual(o.recovery_policy(changed_state,retained_request),'stop-incomplete-required-root-evidence')
        changed=copy.deepcopy(report);changed['request_binding']='0'*64
        self.assertEqual(o.recovery_policy(policy_state(changed,retained_request),retained_request),'stop-incomplete-required-root-evidence')
        reordered=dict(reversed(list(retained_request.items())))
        self.assertEqual(o.digest(reordered),o.digest(retained_request))
        self.assertEqual(o.recovery_policy(state,reordered),'old-samepath-restore-eligible-for-qualified-manual-procedure')
        self.assertEqual(o.recovery_policy(state,None),'stop-incomplete-required-root-evidence')
        with self.assertRaises(TypeError):o.recovery_policy(state)
        self.assertEqual(retained_request,before)

class Compatibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            'compatibility_writer_fixture', HERE.parent/'tools/package_fskit.py')
        cls.package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.package)

    def setUp(self):
        self.observer = OBSERVER.read_bytes()
        self.build = dict(bundle_id='com.alvinhhh.stallionfs', bundle_version='9',
                          package_version='0.7.0', source_build_id='a'*64)
        self.data = self.create_compatibility(self.observer)
        self.value = json.loads(self.data)
        self.pair = dict(predecessor_descriptor_sha256='b'*64, candidate_build=self.build,
            runtime_contract=o.RUNTIME_CONTRACT, parser_contract=o.PARSER_CONTRACT,
            observer_sha256=hashlib.sha256(self.observer).hexdigest())

    def create_compatibility(self, observer, predecessors=None):
        return self.package.create_compatibility(observer, self.build, predecessors, maintenance=vars(o))

    def encode(self, value):
        return json.dumps(value).encode()

    def test_writer_binds_inert_observer_bytes_at_limit(self):
        observer = b'\xff' * o.OBSERVER_LIMIT
        data = self.create_compatibility(observer)
        value = o.validate_compatibility(data, observer, self.build)
        self.assertEqual(value['observer'],
                         dict(sha256=hashlib.sha256(observer).hexdigest(), size=o.OBSERVER_LIMIT))
        self.assertEqual(data, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode())
        oversized = observer + b'\xff'
        with self.assertRaises(o.Refusal) as refused:
            self.create_compatibility(oversized)
        self.assertEqual(refused.exception.code, 'compatibility-observer-size')
        oversized_resource = self.encode(dict(value, observer=dict(
            sha256=hashlib.sha256(oversized).hexdigest(), size=len(oversized))))
        with self.assertRaises(o.Refusal):
            o.validate_compatibility(oversized_resource, oversized, self.build)

        tampered = b'\xfe' + observer[1:]
        self.assertEqual(len(tampered), len(observer))
        self.assertNotEqual(tampered, observer)
        with self.assertRaises(o.Refusal):
            o.validate_compatibility(data, tampered, self.build)

    def test_empty_support_refuses_and_synthetic_exact_tuple_is_only_structural(self):
        self.assertEqual(o.validate_compatibility(self.data, self.observer, self.build), self.value)
        with self.assertRaises(o.Refusal):
            o.compatible_predecessor(self.data, self.observer, self.build, self.pair)
        self.value['public_upgrade_support'] = [self.pair]
        data = self.encode(self.value)
        self.assertEqual(o.compatible_predecessor(data, self.observer, self.build, self.pair),
                         dict(structurally_consistent=True, authenticated=False))
        for key, value in (('predecessor_descriptor_sha256', 'c'*64), ('observer_sha256','d'*64),
                           ('candidate_build',dict(self.build,bundle_version='10')),
                           ('runtime_contract',dict(o.RUNTIME_CONTRACT,architecture='x86_64')),
                           ('parser_contract',dict(o.PARSER_CONTRACT,store_format=2))):
            with self.subTest(key=key), self.assertRaises(o.Refusal):
                o.compatible_predecessor(data,self.observer,self.build,dict(self.pair,**{key:value}))
        for pair in (None, {}, {k:v for k,v in self.pair.items() if k!='observer_sha256'}):
            with self.assertRaises(o.Refusal): o.compatible_predecessor(data,self.observer,self.build,pair)

    def test_resource_refuses_malformed_unknown_aliases_and_authority(self):
        updates = [dict(schema=True), dict(schema=3), dict(verified=True), dict(publisher='candidate'),
            dict(roles=dict(o.RESOURCE_ROLES, observer='../observer.py')),
            dict(roles=dict(o.RESOURCE_ROLES, observer=o.RESOURCE_ROLES['compatibility'])),
            dict(roles=dict(o.RESOURCE_ROLES, observer='Contents/Resources/Maintenance/./observer.py')),
            dict(roles={'observer':o.RESOURCE_ROLES['observer']}),
            dict(build=dict(self.build,source_build_id='b'*64)),
            dict(observer=dict(self.value['observer'],size=True)),
            dict(observer=dict(self.value['observer'],sha256='0'*64)),
            dict(runtime_contract=dict(o.RUNTIME_CONTRACT,soabi='cpython-314-darwin')),
            dict(runtime_contract=dict(o.RUNTIME_CONTRACT,gil=1)),
            dict(runtime_contract=dict(o.RUNTIME_CONTRACT,flags=['-I','-S'])),
            dict(runtime_contract=dict(o.RUNTIME_CONTRACT,initial_paths=['/candidate'])),
            dict(parser_contract=dict(o.PARSER_CONTRACT,store_format=True)),
            dict(public_upgrade_support=[self.pair]*2), dict(public_upgrade_support=[self.pair]*17)]
        for update in updates:
            with self.subTest(update=update), self.assertRaises(o.Refusal):
                o.validate_compatibility(self.encode(dict(self.value,**update)), self.observer,self.build)
        for data in (b'', b'{', b'{"schema":1,"schema":1}', b'{"x":NaN}', b'\xff', b' '*32769,
                     b'['*2000+b']'*2000):
            with self.subTest(data=data[:30]), self.assertRaises(o.Refusal):
                o.validate_compatibility(data,self.observer,self.build)
        for observer in (b'',self.observer+b'\n',b'x'*(o.OBSERVER_LIMIT+1)):
            with self.assertRaises(o.Refusal):o.validate_compatibility(self.data,observer,self.build)
        with self.assertRaises(o.Refusal):
            o.validate_compatibility(self.data,self.observer,dict(self.build,package_version='0.8.0'))

    def test_exact_predecessor_inventory_and_descriptor_declaration(self):
        predecessor = dict(predecessor_artifact_id='1'*64, predecessor_descriptor_sha256='b'*64)
        data = self.create_compatibility(self.observer, [predecessor])
        value = o.validate_compatibility(data, self.observer, self.build)
        self.assertEqual(value['schema'], 2)
        pair = dict(self.pair, predecessor_artifact_id='1'*64)
        self.assertEqual(value['public_upgrade_support'], [pair])
        self.assertEqual(o.compatible_predecessor(data, self.observer, self.build, pair),
                         dict(structurally_consistent=True, authenticated=False))
        for field in ('predecessor_artifact_id', 'predecessor_descriptor_sha256'):
            with self.subTest(field=field), self.assertRaises(o.Refusal):
                o.compatible_predecessor(data, self.observer, self.build, dict(pair, **{field:'2'*64}))
        for rows in ([predecessor]*2, [dict(predecessor, qualified=True)], [dict(predecessor_artifact_id=True)]):
            with self.subTest(rows=rows), self.assertRaises(o.Refusal):
                self.create_compatibility(self.observer, rows)
        self.assertEqual(self.create_compatibility(self.observer), self.data)
        self.assertEqual(json.loads(self.data)['public_upgrade_support'], [])




class CleanupRegression(unittest.TestCase):
    """Deterministic ownership and propagation checks against the shipped helper."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='observer-cleanup-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.root.chmod(0o700)
        self.acl = patch.object(o, 'empty_acl'); self.acl.start(); self.addCleanup(self.acl.stop)

    def consume(self, failures):
        real = os.close; calls = []
        def close(fd):
            self.assertNotIn(fd, calls); calls.append(fd); real(fd)
            if len(calls) in failures: raise failures[len(calls)]
        return calls, close

    def retention(self):
        return o.Retention(self.root)

    def caught(self, call, expected, frame):
        try:
            call()
        except BaseException as error:
            self.assertIs(error, expected)
            frames = []; tb = error.__traceback__
            while tb:
                frames.append(tb.tb_frame.f_code.co_name); tb = tb.tb_next
            self.assertIn(frame, frames)
            return error
        self.fail('expected exception did not escape')

    def equal_close_records(self):
        records = []
        # Separate failures can reuse the same descriptor number and path.
        for unused in range(2):
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            owned = {self.root: fd}
            calls, close = self.consume({1: OSError(5, 'consumed')})
            with patch.object(o.os, 'close', side_effect=close):
                with self.assertRaises(o.Refusal) as caught: o.close_owned(owned)
            self.assertEqual(calls, [fd]); self.assertFalse(owned)
            records.append(caught.exception.cleanup_failures[0])
        self.assertIsNot(records[0], records[1]); self.assertEqual(*records)
        return records

    def test_main_marks_cleanup_incomplete_for_unresolved_owned_child(self):
        retention = self.retention()
        self.addCleanup(retention.close)
        child = types.SimpleNamespace(pid=987654321, poll=lambda: None)

        def acquisition(*args):
            o._UNRESOLVED_TOOLS.append(child)
            return dict(status='no-known-blockers-at-observation', exit_code=0,
                        cleanup_complete=True, cleanup_failures=[])

        output = io.StringIO()
        args = ['remove', '--authorization', '/inert', '--authorization-sha256', 'a'*64,
                '--publisher', 'inert', '--retain', str(self.root)]
        with patch.object(o, '_UNRESOLVED_TOOLS', []), \
             patch.object(o, 'retained_read', return_value=b'{}'), \
             patch.object(o, 'validate_authorization', return_value={}), \
             patch.object(o, 'Retention', return_value=retention), \
             patch.object(o, 'acquisition', side_effect=acquisition), \
             contextlib.redirect_stdout(output):
            status = o.main(args)
        result = json.loads(output.getvalue())
        self.assertEqual(status, 1)
        self.assertEqual(result['exit_code'], status)
        self.assertEqual(result['status'], 'blocked')
        self.assertEqual(result['owned_helpers_unresolved'], [child.pid])
        self.assertIs(result['cleanup_complete'], False)
        self.assertIs(result['maintenance_clearance'], False)
        self.assertFalse(retention.access.fds)

    def test_main_returned_final_close_history_once(self):
        import io
        r = self.retention(); count = len(r.access.fds)
        original = o.Refusal('acquisition', '/original')
        calls, close = self.consume({1: OSError(5, 'final consumed')})
        output = io.StringIO()
        args = ['remove', '--authorization', '/inert', '--authorization-sha256', 'a'*64,
                '--publisher', 'inert', '--retain', str(self.root)]
        with patch.object(o, 'retained_read', return_value=b'{}'), \
             patch.object(o, 'validate_authorization', return_value={}), \
             patch.object(o, 'Retention', return_value=r), \
             patch.object(o, 'acquisition', side_effect=original), \
             patch.object(o.os, 'close', side_effect=close), contextlib.redirect_stdout(output):
            status = o.main(args)
            with self.assertRaisesRegex(o.Refusal, '^retention-close-uncertainty$'): r.close()
        result = json.loads(output.getvalue())
        self.assertEqual(status, 1); self.assertEqual(result['exit_code'], 1)
        self.assertEqual(result['status'], 'blocked')
        self.assertFalse(result['cleanup_complete']); self.assertFalse(result['maintenance_clearance'])
        self.assertEqual((result['error']['code'], result['error']['path']), ('acquisition', '/original'))
        self.assertEqual(result['retention_close_error']['code'], 'retention-close-uncertainty')
        self.assertIsNotNone(original.__traceback__)
        self.assertEqual(len(result['cleanup_failures']), 1)
        self.assertEqual(result['cleanup_failures'], r.cleanup_failures)
        self.assertIs(original.cleanup_failures[0], r.cleanup_failures[0])
        self.assertEqual(len(calls), count); self.assertFalse(r.access.fds)

    def test_main_preserves_distinct_equal_close_records(self):
        import io
        first, second = self.equal_close_records()
        for route in ('primary', 'report', 'unexpected'):
            with self.subTest(route=route):
                r = self.retention(); count = len(r.access.fds)
                r.cleanup_failures.extend([second, first])
                original = o.Refusal('acquisition', '/original'); original.cleanup_failures = [first]
                final = RuntimeError('final consumed')
                calls, close = self.consume({1: final} if route == 'unexpected' else {})
                output = io.StringIO()
                args = ['remove', '--authorization', '/inert', '--authorization-sha256', 'a'*64,
                        '--publisher', 'inert', '--retain', str(self.root)]
                with patch.object(o, 'retained_read', return_value=b'{}'), \
                     patch.object(o, 'validate_authorization', return_value={}), \
                     patch.object(o, 'Retention', return_value=r), \
                     patch.object(o, 'acquisition', side_effect=None if route == 'report' else original,
                         return_value=dict(status='blocked', exit_code=1, cleanup_complete=False,
                                           cleanup_failures=[first, second, first])), \
                     patch.object(o.os, 'close', side_effect=close), contextlib.redirect_stdout(output):
                    if route == 'unexpected':
                        error = self.caught(lambda: o.main(args), final, 'close')
                        self.assertIs(error.primary_error, original)
                        self.assertEqual(len(error.cleanup_failures), 3)
                        self.assertIs(error.cleanup_failures[0], second)
                        self.assertIs(error.cleanup_failures[1], first)
                        self.assertIs(error.cleanup_failures[2], r.cleanup_failures[2])
                        self.assertEqual(output.getvalue(), '')
                    else:
                        self.assertEqual(o.main(args), 1)
                        result = json.loads(output.getvalue())
                        self.assertEqual(result['cleanup_failures'], [first, second])
                        self.assertEqual(result['status'], 'blocked')
                        self.assertEqual(result['exit_code'], 1)
                        self.assertFalse(result['cleanup_complete']); self.assertFalse(result['maintenance_clearance'])
                        if route == 'primary':
                            self.assertEqual((result['error']['code'], result['error']['path']),
                                             ('acquisition', '/original'))
                            self.assertEqual(result['retention_close_error']['code'], 'retention-close-uncertainty')
                            self.assertEqual(len(original.cleanup_failures), 2)
                            self.assertIs(original.cleanup_failures[0], first)
                            self.assertIs(original.cleanup_failures[1], second)
                    with self.assertRaisesRegex(o.Refusal, '^retention-close-uncertainty$'): r.close()
                self.assertEqual(len(calls), count); self.assertFalse(r.access.fds)

    def test_write_preserves_distinct_equal_readback_close_records(self):
        first, second = self.equal_close_records()
        r = self.retention(); r.cleanup_failures.append(first)
        primary = o.Refusal('readback', '/original'); primary.cleanup_failures = [second, first]
        with patch.object(o, 'retained_read', side_effect=primary):
            with self.assertRaises(o.Refusal) as caught: r.write('output', b'bytes')
        self.assertIs(caught.exception, primary)
        self.assertEqual(len(r.cleanup_failures), 2)
        self.assertIs(r.cleanup_failures[0], first); self.assertIs(r.cleanup_failures[1], second)
        count = len(r.access.fds); calls, close = self.consume({})
        with patch.object(o.os, 'close', side_effect=close):
            for unused in range(2):
                with self.assertRaisesRegex(o.Refusal, '^retention-close-uncertainty$'): r.close()
        self.assertEqual(len(calls), count); self.assertFalse(r.access.fds)

    def test_failure_retention_interrupt_survives_unexpected_final_close(self):
        import io
        r = self.retention(); r.safe_for_failures = True
        count = len(r.access.fds)
        original = o.Refusal('acquisition', '/original')
        interrupt = KeyboardInterrupt('failure readback')
        final = RuntimeError('final consumed')
        calls, close = self.consume({1: OSError(5, 'created consumed'), 2: final})
        def read(path, *args, **kwargs):
            if str(path) == '/inert': return b'{}'
            raise interrupt
        args = ['remove', '--authorization', '/inert', '--authorization-sha256', 'a'*64,
                '--publisher', 'inert', '--retain', str(self.root)]
        output = io.StringIO()
        with patch.object(o, 'retained_read', side_effect=read), patch.object(o, 'validate_authorization', return_value={}), \
             patch.object(o, 'Retention', return_value=r), patch.object(o, 'acquisition', side_effect=original), \
             patch.object(o.os, 'close', side_effect=close), contextlib.redirect_stdout(output):
            error = self.caught(lambda: o.main(args), interrupt, 'read')
            self.assertIs(error.primary_error, original)
            self.assertEqual((original.code, original.path), ('acquisition', '/original'))
            self.assertIs(error.__context__, original)
            self.assertEqual(len(error.cleanup_failures), 2)
            with self.assertRaises(o.Refusal): r.close()
        self.assertEqual(len(calls), count + 1); self.assertFalse(r.access.fds)
        self.assertEqual(output.getvalue(), '')

    def test_observation_interrupt_receives_returned_finish_failures(self):
        a = o.Existing(str(self.root), o.LIMITS); a.admit(); count = len(a.fds)
        primary = KeyboardInterrupt('observation')
        calls, close = self.consume({1: OSError(5, 'consumed')})
        with patch.object(o, 'Existing', return_value=a), patch.object(a, 'names', side_effect=primary), \
             patch.object(o.os, 'close', side_effect=close):
            error = self.caught(lambda: o.observe_root(dict(literal=str(self.root), reason='explicit'),
                                                     o.LIMITS, None), primary, 'observe_root')
            self.assertEqual(error.cleanup_failures, a.cleanup_failures)
            self.assertEqual(len(error.cleanup_failures), 1)
            a.finish()
        self.assertEqual(len(calls), count); self.assertFalse(a.fds)

    def test_handled_observation_refusal_survives_unexpected_finish(self):
        a = o.Existing(str(self.root), o.LIMITS); a.admit(); count = len(a.fds)
        primary = o.Refusal('observation', self.root/'store.json')
        final = RuntimeError('consumed')
        calls, close = self.consume({1: final})
        with patch.object(o, 'Existing', return_value=a), patch.object(a, 'names', side_effect=primary), \
             patch.object(o.os, 'close', side_effect=close):
            error = self.caught(lambda: o.observe_root(dict(literal=str(self.root), reason='explicit'),
                                                     o.LIMITS, None), final, 'close')
            self.assertIs(error.primary_error, primary)
            self.assertEqual((primary.code, primary.path), ('observation', str(self.root/'store.json')))
            self.assertIsNotNone(primary.__traceback__)
            self.assertEqual(error.observation_blockers[0]['code'], primary.code)
            self.assertEqual(error.cleanup_failures, a.cleanup_failures)
            a.finish()
        self.assertEqual(len(calls), count); self.assertFalse(a.fds)

    def test_exit_rechecks_persist_on_unexpected_close_escape(self):
        a = o.Existing(str(self.root), o.LIMITS); a.admit(); count = len(a.fds)
        primary = o.Refusal('security-binding-changed', self.root)
        final = RuntimeError('consumed')
        calls, close = self.consume({1: final, 2: OSError(5, 'also consumed')})
        with patch.object(a, 'check_one', side_effect=primary), patch.object(o.os, 'close', side_effect=close):
            error = self.caught(a.finish, final, 'close')
            self.assertIs(error.primary_error, primary)
            self.assertEqual((primary.code, primary.path), ('security-binding-changed', str(self.root)))
            self.assertIsNotNone(primary.__traceback__)
            self.assertEqual(error.cleanup_failures, a.cleanup_failures)
            self.assertEqual(sum(f['code']=='exit-recheck-failed' for f in error.cleanup_failures), count)
            self.assertEqual(sum(f['code']=='close-failed' for f in error.cleanup_failures), 2)
            self.assertEqual(a.finish(), error.cleanup_failures)
        self.assertEqual(len(calls), count); self.assertFalse(a.fds)

    def test_prior_finish_history_survives_unexpected_main_final_close(self, report=False):
        import io
        store = self.root/'store'; store.mkdir(mode=0o700)
        controls = self.root/'controls'; controls.mkdir(mode=0o700)
        a = o.Existing(str(store), o.LIMITS); a.admit(); count = len(a.fds)
        calls, close = self.consume({1: OSError(5, 'earlier consumed')})
        with patch.object(o.os, 'close', side_effect=close):
            earlier = a.finish(); a.finish()
        self.assertEqual(len(calls), count); self.assertFalse(a.fds)
        r = o.Retention(controls); r.cleanup_failures.extend(earlier)
        count = len(r.access.fds)
        primary = o.Refusal('acquisition', '/original')
        final = RuntimeError('final consumed')
        calls, close = self.consume({1: final, 2: OSError(5, 'also consumed')})
        args = ['remove', '--authorization', '/inert', '--authorization-sha256', 'a'*64,
                '--publisher', 'inert', '--retain', str(controls)]
        output = io.StringIO()
        with patch.object(o, 'retained_read', return_value=b'{}'), patch.object(o, 'validate_authorization', return_value={}), \
             patch.object(o, 'Retention', return_value=r), \
             patch.object(o, 'acquisition', side_effect=None if report else primary,
                          return_value=dict(status='blocked', exit_code=1, cleanup_complete=False, cleanup_failures=earlier)), \
             patch.object(r, 'write'), patch.object(o.os, 'close', side_effect=close), contextlib.redirect_stdout(output):
            error = self.caught(lambda: o.main(args), final, 'close')
            if not report:
                self.assertIs(error.primary_error, primary)
                self.assertEqual((primary.code, primary.path), ('acquisition', '/original'))
                self.assertIsNotNone(primary.__traceback__)
            for failure in earlier: self.assertIn(failure, error.cleanup_failures)
            for failure in r.cleanup_failures: self.assertIn(failure, error.cleanup_failures)
            self.assertEqual(len(r.cleanup_failures), 3)
            with self.assertRaises(o.Refusal): r.close()
        self.assertEqual(len(calls), count); self.assertFalse(r.access.fds)
        self.assertEqual(output.getvalue(), '')

    def test_blocked_report_history_survives_unexpected_main_final_close(self):
        self.test_prior_finish_history_survives_unexpected_main_final_close(report=True)

    def test_existing_finish_contract_and_repeated_cleanup(self):
        a = o.Existing(str(self.root), o.LIMITS); a.admit()
        calls, close = self.consume({1: OSError(5, 'consumed'), 2: OSError(5, 'consumed')})
        count = len(a.fds)
        with patch.object(a, 'check_one', side_effect=o.Refusal('recheck')), patch.object(o.os, 'close', side_effect=close):
            result = a.finish(); again = a.finish()
        self.assertEqual(len(calls), count); self.assertFalse(a.fds)
        self.assertEqual(sum(x['code']=='close-failed' for x in result), 2)
        self.assertTrue(any(x['code']=='exit-recheck-failed' for x in result))
        self.assertEqual(len(again), 2)

    def test_existing_interrupt_and_unexpected_close_persist(self):
        for location in ('recheck', 'close'):
            with self.subTest(location=location):
                a = o.Existing(str(self.root), o.LIMITS); a.admit(); count = len(a.fds)
                primary = KeyboardInterrupt() if location=='recheck' else RuntimeError('close')
                calls, close = self.consume({1: OSError(5,'consumed')} if location=='recheck' else {1:primary,2:OSError(5,'consumed')})
                with patch.object(a, 'check_one', side_effect=primary if location=='recheck' else None), patch.object(o.os,'close',side_effect=close):
                    with self.assertRaises(type(primary)) as caught: a.finish()
                    self.assertIs(caught.exception, primary); a.finish()
                self.assertEqual(len(calls),count); self.assertTrue(a.cleanup_failures)

    def test_constructor_failure_drains_partial_ownership(self):
        primary = o.Refusal('constructor', '/original'); realopen = os.open; opened=[]
        def opening(*args, **kw):
            fd=realopen(*args, **kw); opened.append(fd); return fd
        calls, close=self.consume({1:OSError(5,'consumed'),2:OSError(5,'consumed')})
        with patch.object(o.os,'open',side_effect=opening), patch.object(o.Retention,'check',side_effect=primary), patch.object(o.os,'close',side_effect=close):
            with self.assertRaises(o.Refusal) as caught: self.retention()
        self.assertIs(caught.exception,primary); self.assertEqual(set(opened),set(calls))
        self.assertEqual(len(primary.cleanup_failures),2)

    def test_retained_read_primary_and_all_closes(self):
        leaf=self.root/'leaf'; leaf.write_bytes(b'bytes'); leaf.chmod(0o600)
        primary=o.Refusal('read', leaf)
        calls,close=self.consume({i:OSError(5,'consumed') for i in range(1,5)})
        with patch.object(o.os,'pread',side_effect=primary),patch.object(o.os,'close',side_effect=close):
            try:o.retained_read(leaf)
            except o.Refusal as caught:
                self.assertIs(caught,primary)
                frames=[];tb=caught.__traceback__
                while tb:frames.append(tb.tb_frame.f_code.co_name);tb=tb.tb_next
            else:self.fail('read unexpectedly succeeded')
        self.assertEqual(primary.path,str(leaf))
        self.assertEqual(len(primary.cleanup_failures),min(4,len(calls)))
        self.assertIn('retained_read',frames)

    def test_physical_transfer_root_and_no_dup(self):
        for path in (Path('/'),self.root):
            with self.subTest(path=path),patch.object(o.os,'dup',side_effect=AssertionError('dup')):
                fd=o.physical_directory(path)
                self.assertEqual(o.pair(os.fstat(fd)),o.pair(path.stat()));os.close(fd)

    def test_physical_validation_and_close_failures_drain(self):
        for case in ('validation','ancestor','both'):
            with self.subTest(case=case):
                failures={1:OSError(5,'consumed')}
                if case=='both':failures[len(self.root.parts)]=OSError(5,'final consumed')
                calls,close=self.consume(failures)
                with patch.object(o.os,'close',side_effect=close),patch.object(o,'empty_acl',side_effect=o.Refusal('validation') if case=='validation' else None):
                    with self.assertRaises(o.Refusal):o.physical_directory(self.root)
                self.assertEqual(len(calls),1 if case=='validation' else len(self.root.parts))

    def test_inventory_primary_and_cleanup_only(self):
        (self.root/'file').write_bytes(b'bytes')
        for primary in (o.Refusal('inventory'),None):
            calls,close=self.consume({1:OSError(5,'child'),2:OSError(5,'root')})
            # Bypass ancestor acquisition to isolate the immediate transferred-fd consumer.
            rootfd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
            with patch.object(o,'physical_directory',return_value=rootfd),patch.object(o.os,'pread',side_effect=primary),patch.object(o.os,'close',side_effect=close):
                if primary is None:
                    # The cleanup-only path must complete the file read first.
                    o.os.pread.side_effect=None;o.os.pread.return_value=b'bytes'
                with self.assertRaises(o.Refusal) as caught:o.app_inventory(self.root)
            if primary is not None:self.assertIs(caught.exception,primary)
            self.assertEqual(len(calls),2);self.assertEqual(len(caught.exception.cleanup_failures),2)

    def test_write_join_original_and_replacements(self):
        for case in ('original','readback-replacement','after-readback'):
            r=self.retention();name=case;realread=o.retained_read
            def read(path,*args,**kw):
                def replace():
                    other=self.root/'replacement';other.write_bytes(b'bytes');other.chmod(0o600);os.replace(other,path)
                if case=='readback-replacement':replace()
                data=realread(path,*args,**kw)
                if case=='after-readback':replace()
                return data
            try:
                with patch.object(o,'retained_read',side_effect=read):
                    if case=='original':self.assertEqual(r.write(name,b'bytes'),hashlib.sha256(b'bytes').hexdigest())
                    else:
                        with self.assertRaises(o.Refusal):r.write(name,b'bytes')
            finally:r.close()

    def test_write_primary_and_close_persist(self):
        r=self.retention();primary=o.Refusal('readback');calls,close=self.consume({1:OSError(5,'consumed')})
        with patch.object(o,'retained_read',side_effect=primary),patch.object(o.os,'close',side_effect=close):
            with self.assertRaises(o.Refusal) as caught:r.write('output',b'bytes')
        self.assertIs(caught.exception,primary);self.assertTrue(r.cleanup_failures)
        with self.assertRaisesRegex(o.Refusal,'retention-close-uncertainty'):r.close()
        with self.assertRaises(o.Refusal):r.close()

    def test_retention_final_check_drains_and_repeated_uncertainty(self):
        for unexpected in (False,True):
            r=self.retention();count=len(r.access.fds)
            failure=RuntimeError('unexpected') if unexpected else OSError(5,'consumed')
            calls,close=self.consume({1:failure,2:OSError(5,'consumed')})
            with patch.object(o.os,'close',side_effect=close):
                with self.assertRaises(RuntimeError if unexpected else o.Refusal):r.close()
                with self.assertRaisesRegex(o.Refusal,'retention-close-uncertainty'):r.close()
            self.assertEqual(len(calls),count)
        r=self.retention();primary=o.Refusal('final-check')
        with patch.object(r,'check',side_effect=primary):
            with self.assertRaises(o.Refusal) as caught:r.close()
        self.assertIs(caught.exception,primary);self.assertFalse(r.access.fds)

    def test_retention_security_identity_and_acl_rechecks(self):
        r=self.retention();ancestor=next(p for p in r.access.fds if p!=self.root)
        # Shared ancestor metadata may change while the security identity stays fixed.
        r.access.stamps[ancestor][5:]=[-1]*4;r.check()
        r.access.stamps[self.root][3]+=1
        with self.assertRaises(o.Refusal):r.write('blocked',b'bytes')
        with self.assertRaises(o.Refusal):r.close()
        self.assertFalse(r.access.fds)
        r=self.retention()
        with patch.object(o,'empty_acl',side_effect=o.Refusal('unsupported-acl')):
            with self.assertRaises(o.Refusal):r.close()
        self.assertFalse(r.access.fds)

    def test_final_read_acl_rechecks(self):
        leaf=self.root/'acl';leaf.write_bytes(b'bytes');leaf.chmod(0o600)
        count=len(leaf.parts);calls=[]
        def acl(fd,*,ancestor=False):
            calls.append(ancestor)
            if len(calls)==count+1:raise o.Refusal('unsupported-acl')
        with patch.object(o,'empty_acl',side_effect=acl),self.assertRaisesRegex(o.Refusal,'unsupported-acl'):
            o.retained_read(leaf)
        with patch.object(o,'empty_acl') as allowed:self.assertEqual(o.retained_read(leaf),b'bytes')
        self.assertEqual(allowed.call_count,2*count)

    def test_main_primary_failure_json_and_final_close(self):
        import io
        args=['remove','--authorization','/inert','--authorization-sha256','a'*64,'--publisher','inert','--retain',str(self.root)]
        for case in ('constructor','success-close','primary-close','failure-json','interrupt','primary-unexpected-close'):
            r=self.retention();r.safe_for_failures=True;primary=KeyboardInterrupt() if case=='interrupt' else o.Refusal('acquisition','/primary')
            calls,close=self.consume({1:RuntimeError('final') if case in ('interrupt','primary-unexpected-close') else OSError(5,'consumed')})
            output=io.StringIO()
            def write(*args,**kw):
                error=o.Refusal('failure-json');error.cleanup_failures=[dict(code='close-failed',path='failure.json')]
                r.cleanup_failures.extend(error.cleanup_failures);raise error
            with patch.object(o,'retained_read',return_value=b'{}'),patch.object(o,'validate_authorization',return_value={}),patch.object(o,'Retention',side_effect=primary if case=='constructor' else lambda _:r),patch.object(o,'acquisition',side_effect=None if case=='success-close' else primary,return_value=dict(status='clear',exit_code=0)),patch.object(r,'write',side_effect=write),patch.object(o.os,'close',side_effect=close),contextlib.redirect_stdout(output):
                if case=='interrupt':
                    with self.assertRaises(KeyboardInterrupt) as caught:o.main(args)
                    self.assertIs(caught.exception,primary)
                elif case=='primary-unexpected-close':
                    with self.assertRaises(RuntimeError) as caught:o.main(args)
                    self.assertIs(caught.exception.primary_error,primary)
                    self.assertTrue(r.cleanup_failures)
                else:
                    self.assertEqual(o.main(args),1);result=json.loads(output.getvalue())
                    if case!='constructor':self.assertFalse(result['cleanup_complete'])
                    if case in ('primary-close','failure-json','constructor'):self.assertEqual(result['error']['code'],'acquisition')
            if r.access.fds:r.close()

    def test_report_finish_cleanup_reaches_main(self, fail_report=False):
        import io
        controls=self.root/'controls';controls.mkdir(mode=0o700)
        store=self.root/'store';store.mkdir(mode=0o700)
        r=o.Retention(controls)
        a=o.Existing(str(store),o.LIMITS);a.admit()
        realclose=os.close;calls=[];store_fds=set(a.fds.values())
        def close(fd):
            realclose(fd)
            if fd in store_fds:
                self.assertNotIn(fd,calls);calls.append(fd)
                if len(calls)==1:raise OSError(5,'consumed')
        activity=dict(cooperative_downtime=True,mounts=[],helpers=[],descendants=[],uncertainties=[])
        request=dict(operation='remove',roots=[dict(literal=str(store),reason='default')],
                     root_contract=dict(default=str(store),environment=None),activity=activity)
        pin=hashlib.sha256(b'{}').hexdigest()
        auth=dict(home=str(self.root),publisher=o.PUBLISHER_TEAM,runtime={},inventory=[],
                  artifact={key:pin for key in ('observer_sha256','descriptor_sha256','compatibility_sha256','native_sha256')})
        args=['remove','--authorization','/inert','--authorization-sha256',pin,
              '--publisher',o.PUBLISHER_TEAM,'--retain',str(controls)]
        output=io.StringIO()
        plan = dict(software_only_eligible=False, software_blockers=[], store_blockers=[])
        writes = []
        def write(name, *args):
            writes.append(name)
            if fail_report and name == 'observation.json':
                raise o.Refusal('report-write')
        with patch.object(o,'Existing',return_value=a),patch.object(a,'names',side_effect=o.Refusal('read')), \
             patch.object(o.os,'close',side_effect=close),patch.object(o,'Retention',return_value=r), \
             patch.object(o,'original_request',return_value=request),patch.object(o,'retained_read',return_value=b'{}'), \
             patch.object(o,'validate_authorization',return_value=auth),patch.object(r,'write',side_effect=write), \
             patch.object(o,'actual_runtime',return_value={}),patch.object(o,'app_inventory',return_value=[]), \
             patch.object(o,'static_signature'),patch.object(o,'acquire_native',return_value=activity), \
             patch.object(o,'software_plan',return_value=plan),contextlib.redirect_stdout(output):
            self.assertEqual(o.main(args),1)
        result=json.loads(output.getvalue())
        self.assertEqual(writes.count('observation.json'), 1)
        if fail_report:
            self.assertEqual(result['error']['code'], 'report-write')
        self.assertFalse(result['cleanup_complete']);self.assertTrue(result['cleanup_failures'])
        self.assertEqual(len(calls),len(store_fds));self.assertFalse(r.access.fds)

    def test_report_cleanup_survives_later_report_write_failure(self):
        self.test_report_finish_cleanup_reaches_main(fail_report=True)


class InstalledAnchor(unittest.TestCase):
    @contextlib.contextmanager
    def filesystem(self, path=o.APP, *, anchor_mode=0o775, anchor_uid=0,
                   anchor_gid=80, app_mode=0o755, symlink=None, changed=None,
                   acl_failure=False, admin=None, member=False,
                   contents=None, group_writable=None):
        path = Path(path)
        nodes = {}
        for index, current in enumerate(reversed([path, *path.parents])):
            mode = anchor_mode if current.name == 'Applications' else app_mode if current == path else 0o755
            uid = anchor_uid if current.name == 'Applications' else 501 if current == path else 0
            gid = anchor_gid if current.name == 'Applications' else 20 if current == path else 0
            if current == group_writable:
                mode, uid, gid = 0o775, 0, 80
            file = contents is not None and current == path
            nodes[current] = types.SimpleNamespace(st_dev=1, st_ino=100+index,
                st_uid=uid, st_gid=gid, st_mode=stat.S_IFREG|0o644 if file else stat.S_IFDIR|mode,
                st_nlink=1 if file else 2, st_size=len(contents) if file else 0, st_mtime_ns=1, st_ctime_ns=1)
        opened = {}; closed = []; flags_seen = []; acl_seen = []
        def opening(name, flags, *, dir_fd=None):
            current = Path('/') if dir_fd is None else opened[dir_fd]/name
            flags_seen.append(flags)
            self.assertTrue(flags & os.O_NOFOLLOW)
            self.assertEqual(bool(flags & os.O_DIRECTORY), stat.S_ISDIR(nodes[current].st_mode))
            if current == symlink:
                raise OSError(40, 'symlink rejected')
            fd = nodes[current].st_ino; opened[fd] = current
            return fd
        def named(name, *, dir_fd=None, follow_symlinks=True):
            self.assertFalse(follow_symlinks)
            current = Path(name) if dir_fd is None else opened[dir_fd]/name
            if member and current == path/'unsafe':
                return types.SimpleNamespace(st_uid=501, st_mode=stat.S_IFREG|0o664)
            info = nodes[current]
            return types.SimpleNamespace(**{**vars(info), 'st_ino':info.st_ino+1}) if current == changed else info
        def acl(fd, *, ancestor=False):
            acl_seen.append((opened[fd], ancestor))
            if acl_failure and opened[fd] == Path('/Applications'):
                raise o.Refusal('unsupported-acl')
        def pread(fd, size, offset):
            self.assertEqual(opened[fd], path)
            return contents[offset:offset+size]
        group = admin if admin is not None else types.SimpleNamespace(gr_name='admin', gr_gid=80)
        lookup = unittest.mock.Mock(return_value=group)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {'grp':types.SimpleNamespace(getgrnam=lookup)}))
            stack.enter_context(patch.object(o.os, 'open', side_effect=opening))
            stack.enter_context(patch.object(o.os, 'fstat', side_effect=lambda fd:nodes[opened[fd]]))
            stack.enter_context(patch.object(o.os, 'stat', side_effect=named))
            stack.enter_context(patch.object(o.os, 'close', side_effect=closed.append))
            stack.enter_context(patch.object(o.os, 'getuid', return_value=501))
            stack.enter_context(patch.object(o.os, 'listdir', return_value=['unsafe'] if member else []))
            if contents is not None:
                stack.enter_context(patch.object(o.os, 'pread', side_effect=pread))
            stack.enter_context(patch.object(o, 'empty_acl', side_effect=acl))
            yield dict(opened=opened, closed=closed, flags=flags_seen, acl=acl_seen, lookup=lookup)
        self.assertEqual(set(opened), set(closed))
        self.assertEqual(len(closed), len(set(closed)))

    def test_fixed_installed_inventory_accepts_root_named_admin_anchor(self):
        for mode in (0o755, 0o775):
            with self.subTest(mode=oct(mode)), self.filesystem(anchor_mode=mode) as fs:
                self.assertEqual(o.app_inventory(o.APP), [])
                fs['lookup'].assert_called_once_with('admin')
                self.assertEqual([ancestor for path,ancestor in fs['acl']
                                  if path == Path('/Applications')], [True, True])
                self.assertTrue(all(not ancestor for path,ancestor in fs['acl']
                                    if path == Path(o.APP)))

    def test_anchor_exception_requires_exact_fixed_app_prefix(self):
        for path in ('/Applications', '/Applications/Other.app',
                     '/Applications/StallionFS.app-copy', '/tmp/Applications/StallionFS.app'):
            with self.subTest(path=path), self.filesystem(path) as fs:
                with self.assertRaises(o.Refusal) as caught: o.physical_directory(path)
                self.assertEqual(caught.exception.code, 'physical-directory-owner-mode')
                fs['lookup'].assert_not_called()

    def test_fixed_app_descendant_keeps_only_applications_exception(self):
        with self.filesystem(Path(o.APP)/'Contents') as fs:
            fd = o.physical_directory(Path(o.APP)/'Contents'); o.os.close(fd)
            fs['lookup'].assert_called_once_with('admin')

    def test_anchor_rejects_wrong_owner_group_and_modes(self):
        for settings in (dict(anchor_uid=501), dict(anchor_gid=20),
                         dict(anchor_mode=0o777), dict(anchor_mode=0o2775)):
            with self.subTest(settings=settings), self.filesystem(**settings):
                with self.assertRaises(o.Refusal) as caught: o.app_inventory(o.APP)
                self.assertEqual(caught.exception.code, 'physical-directory-owner-mode')

    def test_anchor_rejects_invalid_named_admin_group(self):
        for group in (types.SimpleNamespace(gr_name='wheel',gr_gid=80),
                      types.SimpleNamespace(gr_name='admin',gr_gid=True),
                      types.SimpleNamespace(gr_name='admin',gr_gid=-1)):
            with self.subTest(group=group), self.filesystem(admin=group):
                with self.assertRaises(o.Refusal) as caught: o.app_inventory(o.APP)
                self.assertEqual(caught.exception.code, 'physical-directory-admin-group')

    def test_app_root_and_members_remain_nonwritable(self):
        for settings,code in ((dict(app_mode=0o775),'physical-directory-owner-mode'),
                              (dict(member=True),'app-member-owner-mode')):
            with self.subTest(settings=settings), self.filesystem(**settings):
                with self.assertRaises(o.Refusal) as caught: o.app_inventory(o.APP)
                self.assertEqual(caught.exception.code, code)

    def test_anchor_and_app_symlinks_are_not_followed(self):
        for path in (Path('/Applications'), Path(o.APP)):
            with self.subTest(path=path), self.filesystem(symlink=path):
                with self.assertRaises(OSError): o.app_inventory(o.APP)

    def test_anchor_named_identity_and_acl_guards_remain(self):
        for settings,code in ((dict(changed=Path('/Applications')),'physical-directory-changed'),
                              (dict(acl_failure=True),'unsupported-acl')):
            with self.subTest(settings=settings), self.filesystem(**settings):
                with self.assertRaises(o.Refusal) as caught: o.app_inventory(o.APP)
                self.assertEqual(caught.exception.code, code)

    def test_retained_fixed_role_accepts_exact_applications_anchor(self):
        app = Path(o.APP)
        leaf = app/o.DESCRIPTOR
        anchor = Path('/Applications')
        data = b'inert descriptor'
        artifact = dict(descriptor_sha256=hashlib.sha256(data).hexdigest())
        with self.filesystem(leaf, contents=data) as fs:
            self.assertEqual(o.admitted_role(app, artifact, 'descriptor', 'installed-role-digest'), data)
            fs['lookup'].assert_any_call('admin')
            self.assertEqual([ancestor for path, ancestor in fs['acl'] if path == anchor], [True, True])
            self.assertEqual([ancestor for path, ancestor in fs['acl'] if path == leaf], [False, False])

        for settings in (dict(anchor_mode=0o777), dict(anchor_mode=0o2775),
                         dict(anchor_uid=501), dict(anchor_gid=20),
                         dict(admin=types.SimpleNamespace(gr_name='wheel', gr_gid=80)),
                         dict(changed=anchor), dict(acl_failure=True)):
            with self.subTest(settings=settings), self.filesystem(leaf, contents=data, **settings):
                with self.assertRaises(o.Refusal):
                    o.admitted_role(app, artifact, 'descriptor', 'installed-role-digest')

    def test_retained_fixed_role_keeps_other_group_writable_ancestors_unsafe(self):
        app = Path(o.APP)
        data = b'inert descriptor'
        artifact = dict(descriptor_sha256=hashlib.sha256(data).hexdigest())
        with self.filesystem(app/o.DESCRIPTOR, contents=data, group_writable=app/'Contents'):
            with self.assertRaises(o.Refusal):
                o.admitted_role(app, artifact, 'descriptor', 'installed-role-digest')

        for other_app in ('/Applications/Other.app', '/opt/Applications/StallionFS.app'):
            leaf = Path(other_app)/o.DESCRIPTOR
            with self.subTest(app=other_app), self.filesystem(leaf, contents=data):
                with self.assertRaises(o.Refusal):
                    o.retained_read(leaf)


if __name__ == '__main__':
    unittest.main()
