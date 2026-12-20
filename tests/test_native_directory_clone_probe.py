"""Pure/mock safety checks. This module never executes a clone helper."""
from contextlib import ExitStack
from copy import deepcopy
import ast
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

PERF = Path(__file__).parent / 'perf'
with mock.patch.object(sys, 'path', [str(PERF), *sys.path]):
    spec = importlib.util.spec_from_file_location('directory_probe_under_test', PERF / 'native_directory_clone_probe.py')
    probe = importlib.util.module_from_spec(spec); spec.loader.exec_module(probe)
    import fileops, native_correctness, native_fixtures, native_suite
    import native_directory_restore as restoration_support


def native(calls=1, error=0):
    return {'schema': 1, 'marker': probe.MARKER, 'native_return': (-1 if error else 0) if calls else None,
            'native_errno': error if calls else None, 'admission_errno': error if not calls else 0,
            'clone_calls': calls, 'close_error': 0}


def detail_entry(kind='file', *, flags=0, mtime=100, acl=None):
    return {'kind': kind, 'flags': flags, 'mtime_ns': mtime,
            'acl': {'text_hex': acl, 'unavailable': None}, 'device_inode': [234567891, 987654321],
            'uid': 123456789, 'xattrs': {'PRIVATE-xattr': 'PRIVATE-value'}, 'sha256': 'deadbeef' * 8}


def detail_snapshot(entries=None, groups=None):
    return {'entries': entries if entries is not None else {'': detail_entry('directory'), 'PRIVATE-name': detail_entry()},
            'hardlink_groups': groups if groups is not None else [], 'unavailable_fields': []}


class FirstRecipeDetail(unittest.TestCase):
    def detail(self, source, destination, *, source_ok=True, outside_ok=True, independent=True):
        return probe.first_recipe_detail(source, destination,
            {'source_unchanged': source_ok, 'outside_sentinel_unchanged': outside_ok}, independent)

    def test_full_sharing_summary_checks_late_pairs_without_retaining_raw_observations(self):
        source = {'entries': {f'private-file-{index:03}': dict(kind='file', size=3, sha256='a' * 64,
                    holes={'ranges': []}, device_inode=[7, index + 100],
                    clone_attributes=dict(available=True, clone_id=index + 1, extended_flags=0x40))
                    for index in range(70)}}
        target = deepcopy(source)
        for item in target['entries'].values(): item['device_inode'][1] += 10000
        full = native_correctness.clone_sharing(source, target)
        budget = native_correctness.SnapshotBudget(); ticket = budget.begin()
        summary = native_correctness.clone_sharing(source, target, summary_only=True, budget=budget, ticket=ticket)
        self.assertTrue(summary['full_data_stream_sharing'])
        self.assertEqual(summary['counts']['shared'], 70)
        self.assertEqual(summary['observations_sha256'], full['observations_sha256'])
        self.assertNotIn('observations_gzip_b64', summary); self.assertNotIn('exceptions', summary)
        self.assertNotIn('private-file', json.dumps(summary))
        last = target['entries']['private-file-069']['clone_attributes']
        for value, outcome, field in ((0, None, 'unknown'), (1000, False, 'not_shared')):
            last['clone_id'] = value
            result = native_correctness.clone_sharing(source, target, summary_only=True, budget=budget, ticket=ticket)
            self.assertIs(result['full_data_stream_sharing'], outcome)
            self.assertEqual(result['counts'][field], 1)
        self.assertEqual(budget.live, 0); budget.discard(ticket)

    def test_all_entries_flags_signed_deltas_acl_states_and_unchanged_entries_are_allowlisted(self):
        secret_acl = b'!#acl 1\ngroup:PRIVATE-user:PRIVATE-id:allow:read\n'.hex()
        source = detail_snapshot({'': detail_entry('directory'), 'PRIVATE-A': detail_entry(flags=64, mtime=100, acl=secret_acl),
                                  'PRIVATE-B': detail_entry('symlink', flags=2, mtime=200)})
        destination = deepcopy(source)
        destination['entries']['PRIVATE-A'] = detail_entry(flags=0, mtime=93)
        destination['entries']['PRIVATE-B']['mtime_ns'] = 205
        value = self.detail(source, destination)
        self.assertEqual(set(value), probe.DETAIL_FIELDS)
        self.assertEqual(value['status'], 'available'); self.assertEqual(value['entry_count'], 3)
        self.assertEqual([entry['entry_id'] for entry in value['entries']], ['e0001', 'e0002', 'e0003'])
        unchanged, a, b = value['entries']
        self.assertTrue(unchanged['mtime_equal']); self.assertEqual(unchanged['mtime_delta_ns'], 0)
        self.assertEqual((a['source_flags'], a['destination_flags'], a['mtime_delta_ns']), (64, 0, -7))
        self.assertEqual((a['source_acl'], a['destination_acl'], a['acl_equal']), ('nonempty', 'empty', False))
        self.assertEqual((b['source_kind'], b['mtime_delta_ns']), ('symlink', 5))
        self.assertTrue(all(set(entry) == probe.DETAIL_ENTRY_FIELDS for entry in value['entries']))
        encoded = json.dumps(value)
        for secret in ('PRIVATE', '234567891', '987654321', '123456789', 'deadbeef', secret_acl):
            self.assertNotIn(secret, encoded)
        self.assertLessEqual(len(encoded.encode()), probe.DETAIL_MAX_BYTES)

    def test_normalized_topology_preserves_split_merge_and_symlink_classes_without_inode_ids(self):
        entries = {'': detail_entry('directory'), **{f'PRIVATE-{name}': detail_entry() for name in 'ABCD'},
                   'PRIVATE-E': detail_entry('symlink'), 'PRIVATE-F': detail_entry('symlink')}
        source = detail_snapshot(entries, [['PRIVATE-A', 'PRIVATE-B'], ['PRIVATE-C', 'PRIVATE-D'], ['PRIVATE-E', 'PRIVATE-F']])
        destination = detail_snapshot(deepcopy(entries), [['PRIVATE-D', 'PRIVATE-B'], ['PRIVATE-C', 'PRIVATE-A']])
        value = self.detail(source, destination)
        self.assertEqual(value['entry_count'], 7)
        self.assertEqual(value['source_hardlink_groups'], [['e0002', 'e0003'], ['e0004', 'e0005'], ['e0006', 'e0007']])
        self.assertEqual(value['destination_hardlink_groups'], [['e0002', 'e0004'], ['e0003', 'e0005']])
        self.assertNotIn('PRIVATE', json.dumps(value))

    def test_missing_and_extra_entries_have_explicit_absence_without_partial_timestamp_claims(self):
        source = detail_snapshot()
        destination = detail_snapshot({'': detail_entry('directory'), 'PRIVATE-extra': detail_entry('symlink')})
        value = self.detail(source, destination)
        self.assertEqual(value['entry_count'], 3)
        absent = [entry for entry in value['entries'] if entry['source_kind'] is None or entry['destination_kind'] is None]
        self.assertEqual(len(absent), 2)
        self.assertTrue(all(entry['mtime_equal'] is None and entry['mtime_delta_ns'] is None and entry['acl_equal'] is None for entry in absent))

    def test_empty_acl_state_does_not_erase_serialization_difference(self):
        source = detail_snapshot(); destination = deepcopy(source)
        destination['entries']['PRIVATE-name']['acl']['text_hex'] = b'!#acl 1\n\x00'.hex()
        entry = self.detail(source, destination)['entries'][1]
        self.assertEqual((entry['source_acl'], entry['destination_acl']), ('empty', 'empty'))
        self.assertFalse(entry['acl_equal'])

    def test_unknown_identity_or_outside_closure_suppresses_all_detail(self):
        for options in ({'source_ok': False}, {'outside_ok': False}, {'independent': False}, {'independent': None}):
            with self.subTest(options=options):
                self.assertEqual(self.detail({}, {}, **options), {'schema': 1, 'status': 'unavailable', 'reason': 'identity_unverified'})

    def test_invalid_metadata_and_topology_fail_closed_without_private_values(self):
        bad = []
        for field, value in (('flags', True), ('flags', -1), ('flags', 1 << 32), ('mtime_ns', True), ('kind', 'PRIVATE-kind')):
            source = detail_snapshot(); source['entries']['PRIVATE-name'][field] = value; bad.append(source)
        source = detail_snapshot(); source['entries']['PRIVATE-name']['acl']['unavailable'] = 'PRIVATE exception /private/path'; bad.append(source)
        source = detail_snapshot(); source['entries']['PRIVATE-name']['acl']['text_hex'] = 'PRIVATE-invalid'; bad.append(source)
        source = detail_snapshot(); source['entries']['PRIVATE-name'] = None; bad.append(source)
        source = detail_snapshot(); source['unavailable_fields'] = None; bad.append(source)
        for groups in ([['PRIVATE-name', 'PRIVATE-name']], [['PRIVATE-name', 'missing']], [['', 'PRIVATE-name']], [['PRIVATE-name']]):
            bad.append(detail_snapshot(groups=groups))
        for source in bad:
            with self.subTest(source=source):
                value = self.detail(source, detail_snapshot())
                self.assertEqual(value, {'schema': 1, 'status': 'unavailable', 'reason': 'detail_schema_invalid'})

    def test_entry_and_serialized_bounds_never_export_truncated_detail(self):
        entries = {'': detail_entry('directory'), **{f'PRIVATE-{i:03}': detail_entry() for i in range(probe.DETAIL_MAX_ENTRIES - 1)}}
        source = detail_snapshot(entries)
        value = self.detail(source, deepcopy(source))
        self.assertEqual(value['entry_count'], probe.DETAIL_MAX_ENTRIES)
        self.assertLessEqual(len(json.dumps(value).encode()), probe.DETAIL_MAX_BYTES)
        source['entries']['PRIVATE-over-limit'] = detail_entry()
        self.assertEqual(self.detail(source, source), {'schema': 1, 'status': 'unavailable', 'reason': 'detail_bounds_exceeded'})
        with mock.patch.object(probe, 'DETAIL_MAX_BYTES', 1):
            self.assertEqual(self.detail(detail_snapshot(), detail_snapshot()),
                             {'schema': 1, 'status': 'unavailable', 'reason': 'detail_bounds_exceeded'})


class DirectoryProbe(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='directory-probe-mock-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.scratch = self.root / 'scratch'; self.scratch.mkdir()
        self.binary = self.root / 'stallionfs'; self.binary.write_bytes(b'mocked binary'); self.binary.chmod(0o700)
        self.helper = self.root / 'helper'; self.helper.write_bytes(b'NEVER EXECUTE'); self.helper.chmod(0o700)
        self.wheel = self.root / 'package.whl'; self.wheel.write_bytes(b'not installed')
        self.commands = []; self.docs = mock.Mock(); self.last_snapshot_count = None

    def run_probe(self, *, response=None, capture=None, missing_coverage=False, changed_pin=False,
                  source_changed=False, host=True, expected_error=None, sharing=True, pin_unavailable=False,
                  first_recipe_only=False, destination_preserved=True, restore_first_recipe=False,
                  restore_status='restored_pending_final_verifiers', restore_final_preserved=True, restore_close=True,
                  admission_error=None, setup_capture=False, restore_small_recipes_only=False, fail_case=None,
                  restore_docs_only=False, long_alias_peer=False):
        cases = [(probe.FIRST_RECIPE if first_recipe_only and i == 0 else f'controlled-{i:02}',
                  expected_error if i == 0 else None) for i in range(probe.MAX_SMALL_CASES)]
        prepared_errors = dict(cases)
        if restore_small_recipes_only:
            cases = probe.recipes(); prepared_errors = dict(cases)
            prepared_errors.update({name: (errno.EPERM,) for name in
                ('inherit-foreign-read', 'inherit-foreign-xattr', 'parent-shared', 'parent-other-principal')})
        self.prepared_cases, self.constructed_cases, self.restorers, self.cleanup_decisions = [], [], [], []
        self.peer_read_sizes = []
        def prepare(base, name, *_):
            self.prepared_cases.append(name)
            for entry in ('source', 'parent', 'outside'): (base / entry).mkdir()
            checks['strict_equal'] = destination_preserved
            if first_recipe_only or restore_small_recipes_only and name == probe.FIRST_RECIPE:
                for directory in ('a', 'b', 'c'): (base / 'source' / directory).mkdir()
                (base / 'source/a/file').write_bytes(b'original')
                for directory in ('b', 'c'): os.link(base / 'source/a/file', base / 'source' / directory / 'file')
            if restore_small_recipes_only and name.startswith('existing-'):
                destination = base / 'parent/output'
                if name == 'existing-directory': destination.mkdir()
                elif name in ('existing-link', 'existing-dangling'): destination.symlink_to('missing')
                else: destination.write_bytes(b'keep')
            return (base / 'source', base / 'parent', base / 'outside', prepared_errors[name], [],
                    {field: not missing_coverage for field in probe.COVERAGE})
        def docs(base, name, specification):
            self.docs(name, specification)
            path = base / name; path.mkdir(); return path
        snapshot = detail_snapshot() if first_recipe_only else {'entries': {}, 'unavailable_fields': []}
        snapshots = mock.Mock(return_value=snapshot)
        if restore_docs_only:
            from test_native_directory_restore import docs_model, row, snapshot as model_snapshot
            full, raw_docs = docs_model()
            restored_docs = deepcopy(full)
            for item in restored_docs['entries'].values(): item['device_inode'][1] += 1000000
            auxiliary = model_snapshot({'': row('directory', 5000000, mode=0o700),
                                        'sentinel': row('file', 5000001)})
            self.docs_budgets = []
            def observed_docs(path, **options):
                value = deepcopy((restored_docs if checks['strict_equal'] else raw_docs) if Path(path).name == 'output'
                                 else full if Path(path).name == 'docs_5k_100mb' else auxiliary)
                self.assertIs(options['docs'], Path(path).name in ('output', 'docs_5k_100mb'))
                owner = options['budget']; self.docs_budgets.append(owner)
                ticket = owner.begin(); owner.reserve(ticket, 512 * len(value['entries']))
                return owner.retain(value, ticket)
            snapshots.side_effect = observed_docs
        if restore_small_recipes_only:
            # Full first18 report shape; all other unchanged recipes have two
            # source names (the special refusal's extra name is never projected).
            from test_native_directory_restore_fd_observer import first_recipe_model
            full, _ = first_recipe_model()
            for row in full['entries'].values():
                if row['acl']['text_hex'] is not None:
                    row['acl']['text_hex'] = b'!#acl 1\nuser:fixture-owner allow read\n'.hex()
            small = detail_snapshot({'': detail_entry('directory'), 'file': detail_entry('file')})
            def observed(path, **_):
                case = next(part for part in Path(path).parts if part.startswith('case-'))
                return deepcopy(full if case == 'case-00' else small)
            snapshots.side_effect = observed
        checks = {'strict_equal': destination_preserved, 'sparse_preserved': True, 'independent_clone': True, 'candidate_losses': []}
        self.restorer = mock.Mock()
        self.restorer.summary = {'status': 'incomplete', 'error': 'restoration_close_failed'}
        self.restorer.close.return_value = restore_close
        def admission_report():
            closed = self.restorer.close.called
            return {'status': 'complete', 'phase': 'complete', 'refusal_code': None, 'errno': None,
                    'close': {'status': ('complete' if restore_close else 'incomplete') if closed else 'deferred',
                              'attempts': int(closed), 'failures': int(closed and not restore_close),
                              'errno': 5 if closed and not restore_close else None}}
        self.restorer.admission_report.side_effect = admission_report
        def reconstruct(_):
            checks['strict_equal'] = restore_final_preserved
            if restore_docs_only:
                # Full report structure; these are model counters, not timings or observations.
                self.restorer.summary = dict(status=restore_status, mutation_attempts=107,
                    alias_replacements=1, acl_repairs=1, tracking_repairs=0, directory_times=105,
                    mode_repairs=0, recovery='not_needed',
                    lease_counts=dict({key: 326848 for key in ('open_attempts', 'opened', 'close_attempts',
                        'closed', 'fstat', 'named')}, peak=15, live=0, uncertain=0),
                    close=dict(status='complete', attempts=326848, failures=0, errno=None))
                return deepcopy(self.restorer.summary)
            return {'status': restore_status}
        self.restorer.restore.side_effect = reconstruct
        restoration_module = types.ModuleType('native_directory_restore')
        restoration_module.Session = mock.Mock(return_value=self.restorer)
        self.session_factory = restoration_module.Session
        restoration_module.Session.side_effect = admission_error
        if restore_small_recipes_only:
            def session(base, *_args, **_kwargs):
                name = cases[int(Path(base).name.removeprefix('case-'))][0]
                self.assertIsNone(prepared_errors[name])
                self.assertTrue(all(item.close.called for item in self.restorers))
                self.constructed_cases.append(name)
                item = mock.Mock(); item.case = name; item.closed = False
                item.summary = dict(status=restore_status, mutation_attempts=27, alias_replacements=5,
                    acl_repairs=1, tracking_repairs=6, directory_times=6, mode_repairs=int(name == 'setid'),
                    recovery='not_needed', lease_counts=dict(open_attempts=336, opened=336, close_attempts=336,
                        closed=336, fstat=1557, named=862, peak=13, live=0, uncertain=0))
                def reconstruct_case(_snapshot):
                    checks['strict_equal'] = restore_final_preserved
                    return deepcopy(item.summary)
                def closing():
                    item.closed = True; return restore_close
                def report():
                    return dict(status='complete', phase='complete', refusal_code=None, errno=None,
                        close=dict(status=('complete' if restore_close else 'incomplete') if item.closed else 'deferred',
                            attempts=336 if item.closed else 0, failures=int(item.closed and not restore_close),
                            errno=errno.EIO if item.closed and not restore_close else None))
                item.restore.side_effect = reconstruct_case; item.close.side_effect = closing
                item.admission_report.side_effect = report; self.restorers.append(item)
                return item
            restoration_module.Session.side_effect = session
        restoration_module.AdmissionError = restoration_support.AdmissionError
        restoration_module.refusal_report = restoration_support.refusal_report
        product = types.ModuleType('stallionfs'); product.__file__ = '/private/tmp/installed/stallionfs/__init__.py'
        budget = types.ModuleType('stallionfs._benchmark_budget')
        pin_count = 0
        def pins(_):
            nonlocal pin_count
            pin_count += 1
            if pin_unavailable: raise FileNotFoundError('PRIVATE missing source /private/source-path')
            if restore_small_recipes_only or restore_docs_only: return {name: 'a' * 64 for name in probe.PIN_PATHS}
            return {'source': ('b' if changed_pin and any(row[0][0] == str(self.helper) for row in self.commands) else 'a') * 64}
        def command(argv, **options):
            self.commands.append((argv, options))
            options['receipt'].update(pid=1234, exit_code=0, completion_uncertain=False)
            if argv[0] == str(self.helper):
                self.last_snapshot_count = snapshots.call_count
                if capture == 'exception': raise RuntimeError('PRIVATE raw capture diagnostic')
                if capture == 'uncertain': options['receipt']['completion_uncertain'] = True
                if capture == 'exit': options['receipt']['exit_code'] = 1
                value = response if response is not None else native()
                name = cases[int(Path(argv[1]).name.removeprefix('case-'))][0] if restore_small_recipes_only else None
                if restore_small_recipes_only:
                    if name == fail_case: return subprocess.CompletedProcess(argv, 0, b'not JSON', b'')
                    if prepared_errors[name] is not None: value = native(0, prepared_errors[name][0])
                    elif name != probe.FIRST_RECIPE: (Path(argv[1]) / argv[5] / argv[6]).mkdir()
                if expected_error and len([row for row in self.commands if row[0][0] == str(self.helper)]) == 1:
                    value = native(0, expected_error[0])
                if first_recipe_only or restore_small_recipes_only and name == probe.FIRST_RECIPE:
                    target = Path(argv[1]) / argv[5] / argv[6]; target.mkdir()
                    for directory in ('a', 'b', 'c'): (target / directory).mkdir()
                    (target / 'a/file').write_bytes(b'original')
                    for directory in ('b', 'c'): os.link(target / 'a/file', target / directory / 'file')
                if restore_docs_only:
                    self.assertEqual(argv[-1], '--docs-profile')
                    target = Path(argv[1]) / argv[5] / argv[6]
                    (target / 'metadata-fixture/subdir').mkdir(parents=True)
                    (target / 'metadata-fixture/sparse').write_bytes(b'original')
                    if long_alias_peer:
                        (target / 'metadata-fixture/subdir/alias').write_bytes(b'changed' + b'X' * 32)
                    else:
                        os.link(target / 'metadata-fixture/sparse', target / 'metadata-fixture/subdir/alias')
                raw = value if isinstance(value, bytes) else json.dumps(value).encode()
                return subprocess.CompletedProcess(argv, 0, raw, b'')
            if argv[0] == '/usr/bin/sw_vers': return subprocess.CompletedProcess(argv, 0, b'26B118\n', b'')
            if setup_capture: options['receipt']['completion_uncertain'] = True
            return subprocess.CompletedProcess(argv, 0, b'[]', b'')
        budget.command = command
        source_verifications = 0
        original_verify_source = native_correctness.verify_source
        def verify_source(*_):
            nonlocal source_verifications
            source_verifications += 1
            if source_changed and source_verifications == 2: return {'unchanged': False}
            return original_verify_source(*_) if restore_docs_only else {'unchanged': True}
        output = self.root / 'status.json'
        with ExitStack() as stack:
            if restore_docs_only:
                real_open = Path.open
                test = self
                class PeerRead:
                    def __init__(self, stream): self.stream = stream
                    def __enter__(self): return self
                    def __exit__(self, *_): self.stream.close()
                    def read(self, size=-1):
                        test.peer_read_sizes.append(size)
                        test.assertEqual(size, len(b'changed') + 1)
                        return self.stream.read(size)
                def open_path(path, mode='r', *args, **kwargs):
                    stream = real_open(path, mode, *args, **kwargs)
                    return PeerRead(stream) if path.name == 'alias' and mode == 'rb' else stream
                stack.enter_context(mock.patch.object(Path, 'open', new=open_path))
            stack.enter_context(mock.patch.dict(sys.modules, {'stallionfs': product, 'stallionfs._benchmark_budget': budget,
                                                              'native_directory_restore': restoration_module}))
            stack.enter_context(mock.patch.dict(os.environ, {'GITHUB_ACTIONS': 'true' if host else 'false',
                'STALLIONFS_DIRECTORY_FEASIBILITY_HOSTED': '1', 'RUNNER_TEMP': str(self.root)}))
            stack.enter_context(mock.patch.object(sys, 'platform', 'darwin'))
            stack.enter_context(mock.patch.object(probe, 'pins', side_effect=pins))
            stack.enter_context(mock.patch.object(probe, 'recipes', return_value=cases))
            stack.enter_context(mock.patch.object(probe, 'prepare', side_effect=prepare))
            stack.enter_context(mock.patch.object(fileops, 'scratch_volume', return_value={'ignore_ownership': False}))
            self.mounts = stack.enter_context(mock.patch.object(fileops, 'no_mounts_below'))
            stack.enter_context(mock.patch.object(fileops, 'large_fixture', side_effect=docs))
            def enrich(_source, *, receipt):
                receipt['hardlinks'] = ['metadata-fixture/sparse', 'metadata-fixture/subdir/alias']
            stack.enter_context(mock.patch.object(native_fixtures, 'enrich_metadata', side_effect=enrich if restore_docs_only else None))
            stack.enter_context(mock.patch.object(native_fixtures, 'verify_metadata_coverage', return_value={'populated': True}))
            stack.enter_context(mock.patch.object(native_correctness, 'snapshot', snapshots))
            if not restore_docs_only:
                stack.enter_context(mock.patch.object(native_correctness, 'verify_clone', return_value=checks))
            stack.enter_context(mock.patch.object(native_correctness, 'verify_source', side_effect=verify_source))
            sharing_result = {'full_data_stream_sharing': sharing}
            if restore_docs_only:
                sharing_result.update(counts={'shared': 5002, 'not_shared': 0, 'unknown': 0, 'not_applicable': 0},
                                      observations_sha256='c' * 64)
            stack.enter_context(mock.patch.object(native_correctness, 'clone_sharing', return_value=sharing_result))
            stack.enter_context(mock.patch.object(native_suite, 'cache_prepare', side_effect=AssertionError('No cache/timing work')))
            if restore_small_recipes_only:
                def capture_cleanup(item, guard):
                    guard.update(session=item, report=dict(status='deferred', opened=2, close_attempts=0,
                        closed=0, uncertain=0, clear_attempts=0, acl_cleared=False))
                    return guard
                def finish_cleanup(guard, *, clear):
                    self.assertTrue(guard['session'].closed)
                    self.cleanup_decisions.append(clear)
                    guard['report'].update(status='complete' if clear else 'not_cleared', close_attempts=2,
                        closed=2, clear_attempts=int(clear), acl_cleared=clear)
                    return True
                stack.enter_context(mock.patch.object(probe, 'capture_parent_cleanup', side_effect=capture_cleanup))
                stack.enter_context(mock.patch.object(probe, 'finish_parent_cleanup', side_effect=finish_cleanup))
            self.removals = stack.enter_context(mock.patch.object(probe.shutil, 'rmtree', wraps=shutil.rmtree))
            code = probe.probe(self.binary, self.wheel, self.helper, self.scratch, output, 'a' * 40,
                               first_recipe_only=first_recipe_only, restore_first_recipe=restore_first_recipe,
                               restore_small_recipes_only=restore_small_recipes_only, restore_docs_only=restore_docs_only)
        return code, json.loads(output.read_text()), snapshots

    def test_explicit_docs_only_uses_full_verifiers_one_profile_call_and_bounded_safe_summary(self):
        code, value, snapshots = self.run_probe(restore_docs_only=True, destination_preserved=False)
        self.assertEqual(code, 0); self.assertEqual(value['status'], 'docs_recipe_restoration_complete')
        self.assertTrue(value['docs_gate_qualified']); self.assertFalse(value['full_gate_qualified'])
        self.assertEqual((value['helper_invocations'], value['clone_calls'], value['restoration_sessions_started'],
                          value['restoration_sessions_closed']), (1, 1, 1, 1))
        self.assertEqual(self.prepared_cases, [])
        self.assertEqual(self.session_factory.call_args.kwargs['profile'], 'docs')
        self.assertIs(self.session_factory.call_args.kwargs['budget'], self.docs_budgets[0])
        self.docs.assert_called_once_with('docs_5k_100mb', {'files': 5000, 'bytes': 100000000})
        self.assertTrue(value['cases'][0]['passed']); self.assertFalse(value['cases'][0]['raw_clone']['passed'])
        self.assertTrue(value['cases'][0]['destination_independent'])
        self.assertTrue(value['cases'][0]['alias_isolation_tested'])
        self.assertEqual(self.peer_read_sizes, [8])
        self.assertNotIn('first_recipe_detail', value['cases'][0]['raw_clone'])
        self.assertEqual(value['cleanup'], 'complete')
        self.assertGreater(snapshots.call_count, 6)
        self.assertTrue(all(owner.live == 0 and not owner.snapshots for owner in self.docs_budgets))
        encoded = json.dumps(value, indent=2).encode()
        self.assertLessEqual(len(encoded), 65536)
        for private in (str(self.root).encode(), b'metadata-fixture', b'20000', b'com.apple.ResourceFork'):
            self.assertNotIn(private, encoded)

    def test_docs_final_verifier_or_alias_long_content_failure_retains_evidence_and_cannot_qualify(self):
        for final_ok, long_peer in ((False, False), (True, True)):
            with self.subTest(final_ok=final_ok, long_peer=long_peer):
                self.setUp()
                code, value, _ = self.run_probe(restore_docs_only=True, destination_preserved=False,
                                               restore_final_preserved=final_ok, long_alias_peer=long_peer)
                self.assertEqual(code, 1); self.assertFalse(value['docs_gate_qualified'])
                self.assertEqual(value['cleanup'], 'retained_ephemeral')
                self.assertEqual(value['restoration_sessions_closed'], 1)
                self.assertTrue(all(owner.live == 0 for owner in self.docs_budgets))
                self.assertEqual(value['error'], 'alias_isolation_failed' if long_peer else 'correctness_failed')
                helper = next(argv for argv, _ in self.commands if argv[0] == str(self.helper))
                first = Path(helper[1]) / helper[5] / 'output/metadata-fixture/sparse'
                if not final_ok: self.assertEqual(first.read_bytes(), b'original')
                self.assertEqual(self.peer_read_sizes, [8] if long_peer else [])
                self.assertFalse(value['cases'][0].get('alias_isolation_tested', False))

    def test_docs_unknown_helper_does_not_restore_observe_again_or_clean_and_closes_budget(self):
        code, value, snapshots = self.run_probe(restore_docs_only=True, capture='uncertain')
        self.assertEqual(code, 1); self.assertFalse(value['docs_gate_qualified'])
        self.assertEqual(value['target_completion'], 'unknown')
        self.assertEqual(value['cleanup'], 'retained_ephemeral')
        self.restorer.restore.assert_not_called()
        self.assertEqual(snapshots.call_count, self.last_snapshot_count)
        self.assertTrue(all(owner.live == 0 for owner in self.docs_budgets))

    def test_docs_scope_is_exclusive_before_commands_or_fixture_creation(self):
        code, value, _ = self.run_probe(restore_docs_only=True, restore_small_recipes_only=True)
        self.assertEqual(code, 1); self.assertEqual(value['error'], 'restoration_scope_invalid')
        self.assertEqual(self.commands, []); self.docs.assert_not_called()
        self.assertEqual(value['helper_invocations'], 0)

    def test_restoration_keeps_raw_negative_and_runs_final_verifiers_with_exactly_one_helper_and_no_docs(self):
        code, value, _ = self.run_probe(first_recipe_only=True, restore_first_recipe=True, destination_preserved=False)
        self.assertEqual(code, 0); self.assertEqual(value['status'], 'first_recipe_restoration_complete')
        self.assertFalse(value['full_gate_qualified']); self.assertFalse(value['docs_attempted'])
        self.assertEqual(value['helper_invocations'], 1); self.assertEqual(value['clone_calls'], 1)
        self.assertFalse(value['cases'][0]['raw_clone']['passed']); self.assertTrue(value['cases'][0]['passed'])
        self.restorer.restore.assert_called_once(); self.restorer.close.assert_called_once()
        self.assertEqual((value['setup_completion'], value['target_completion'], value['helper_launch']),
                         ('complete', 'complete', 'observed'))
        self.assertEqual(value['restoration_completion'], 'restored_pending_final_verifiers')
        self.assertEqual((value['restoration_admission']['status'], value['restoration_admission']['phase']), ('complete', 'complete'))
        self.assertEqual(value['restoration_admission']['close']['status'], 'complete')
        self.docs.assert_not_called()

    def test_nineteen_restoration_uses_returned_control_errors_closes_each_positive_and_fits_status_limit(self):
        code, value, _ = self.run_probe(restore_small_recipes_only=True, destination_preserved=False)
        positives = [probe.FIRST_RECIPE, 'setid', 'inherit-clean', 'inherit-parent-read', 'inherit-owner',
                     'parent-sticky', 'parent-deny', 'parent-current-user']
        self.assertEqual((code, value['status']), (0, 'small_recipe_restoration_complete'))
        self.assertEqual(self.prepared_cases, [name for name, _ in probe.recipes()])
        self.assertEqual(self.constructed_cases, positives)
        self.assertEqual(len(self.restorers), 8)
        for item in self.restorers: item.close.assert_called_once()
        self.assertEqual((value['positive_cases'], value['expected_refusal_cases'], value['helper_invocations']), (8, 11, 19))
        self.assertEqual((value['restoration_sessions_started'], value['restoration_sessions_closed']), (8, 8))
        self.assertTrue(value['small_gate_qualified']); self.assertFalse(value['full_gate_qualified'])
        self.assertFalse(value['docs_attempted']); self.docs.assert_not_called()
        self.assertTrue(all(row['passed'] for row in value['cases']))
        restored = [row for row in value['cases'] if 'restoration' in row]
        self.assertEqual(len(restored), 8)
        self.assertTrue(all(row['restoration_admission']['close']['status'] == 'complete' for row in restored))
        self.assertTrue(all(not row['raw_clone']['passed'] for row in restored))
        self.assertEqual(self.cleanup_decisions, [True])
        self.assertEqual(value['cases'][0]['first_recipe_detail']['entry_count'], 18)
        self.assertEqual(len(value['source_sha256']), 21)
        # This is the actual full driver result shape, including both first18
        # projections, all19 rows, 8 complete summaries/close records and21 pins.
        self.assertLessEqual(len(json.dumps(value, indent=2).encode()), 65536)

    def test_nineteen_unknown_parent_deny_target_closes_but_never_clears_or_continues(self):
        _, value, snapshots = self.run_probe(restore_small_recipes_only=True, fail_case='parent-deny')
        self.assertEqual(value['target_completion'], 'unknown')
        self.assertEqual(value['cleanup'], 'retained_ephemeral')
        self.assertFalse(value['small_gate_qualified']); self.assertEqual(self.cleanup_decisions, [False])
        self.assertEqual(self.prepared_cases[-1], 'parent-deny')
        self.assertNotIn('parent-current-user', self.prepared_cases)
        self.assertEqual(snapshots.call_count, self.last_snapshot_count)
        self.removals.assert_not_called(); self.docs.assert_not_called()
        for item in self.restorers: item.close.assert_called_once()

    def test_nineteen_close_failure_stops_before_next_case_or_helper(self):
        _, value, _ = self.run_probe(restore_small_recipes_only=True, restore_close=False)
        self.assertEqual(value['cleanup'], 'retained_ephemeral')
        self.assertEqual(value['error'], 'restoration_close_failed')
        self.assertEqual((value['helper_invocations'], self.prepared_cases), (1, [probe.FIRST_RECIPE]))
        self.assertEqual(self.constructed_cases, [probe.FIRST_RECIPE]); self.restorers[0].close.assert_called_once()
        self.assertFalse(value['small_gate_qualified']); self.removals.assert_not_called(); self.docs.assert_not_called()

    def test_nineteen_scope_rejects_first_only_flags_before_commands_or_sessions(self):
        _, value, snapshots = self.run_probe(restore_small_recipes_only=True, first_recipe_only=True)
        self.assertEqual(value['error'], 'restoration_scope_invalid')
        self.assertEqual(self.commands, []); self.assertEqual(self.constructed_cases, [])
        self.assertEqual(snapshots.call_count, 0); self.docs.assert_not_called()

    def test_real_prepare_classifies_original_eight_positives_and_eleven_controls_without_native_calls(self):
        class Entry:
            def __init__(self, name='case', state=None):
                self.name = name; self.state = {} if state is None else state
            def __truediv__(self, name): return Entry(self.name + '/' + name, self.state)
            def __str__(self): return self.name
            def mkdir(self, mode=0o777): self.state[self.name] = (stat.S_IFDIR | mode, 0)
            def write_bytes(self, _): self.state[self.name] = (stat.S_IFREG | 0o644, 0)
            def unlink(self): self.state.pop(self.name)
            def symlink_to(self, *_args, **_kwargs): self.state[self.name] = (stat.S_IFLNK | 0o777, 0)
            def relative_to(self, base): return self.name.removeprefix(str(base) + '/')
            def chmod(self, mode): self.state[self.name] = (stat.S_IFMT(self.stat().st_mode) | mode, self.stat().st_flags)
            def stat(self):
                mode, flags = self.state[self.name]
                return types.SimpleNamespace(st_mode=mode, st_flags=flags)
            lstat = stat
        def chflags(path, flags, **_): path.state[path.name] = (path.stat().st_mode, flags)
        observed = {'hardlink_groups': [['a', 'b'], ['c', 'd'], ['e', 'f']],
                    'entries': {name: {'flags': 64} for name in ('', 'a', 'a/file', 'a/link')}}
        fixture = types.SimpleNamespace(enrich_metadata=mock.Mock(), verify_metadata_coverage=mock.Mock(return_value={'populated': True}))
        correct = types.SimpleNamespace(snapshot=mock.Mock(return_value=observed))
        returned = {}
        with mock.patch.object(probe.os, 'chown'), mock.patch.object(probe.os, 'link'), \
             mock.patch.object(probe.os, 'chflags', side_effect=chflags, create=True), \
             mock.patch.object(probe.os, 'mkfifo'), mock.patch.object(probe.pwd, 'getpwuid', return_value=types.SimpleNamespace(pw_name='fixture-owner')):
            for name, _ in probe.recipes():
                returned[name] = probe.prepare(Entry(), name, fixture, correct, mock.Mock())[3]
        positives = [probe.FIRST_RECIPE, 'setid', 'inherit-clean', 'inherit-parent-read', 'inherit-owner',
                     'parent-sticky', 'parent-deny', 'parent-current-user']
        self.assertEqual([name for name, error in returned.items() if error is None], positives)
        self.assertEqual(len([error for error in returned.values() if error is not None]), 11)
        for name in ('inherit-foreign-read', 'inherit-foreign-xattr', 'parent-shared', 'parent-other-principal'):
            self.assertEqual(returned[name], (errno.EPERM,))

    def test_restoration_failure_or_unknown_completion_never_rescans_or_starts_later_work(self):
        _, value, snapshots = self.run_probe(first_recipe_only=True, restore_first_recipe=True, capture='uncertain')
        self.restorer.restore.assert_not_called()
        self.assertEqual(snapshots.call_count, self.last_snapshot_count)
        self.assertEqual(value['target_completion'], 'unknown'); self.assertEqual(value['cleanup'], 'retained_ephemeral')
        self.assertEqual(value['helper_launch'], 'observed'); self.assertEqual(value['restoration_completion'], 'not_started')
        self.setUp()
        _, value, snapshots = self.run_probe(first_recipe_only=True, restore_first_recipe=True, restore_status='incomplete')
        self.assertEqual(value['error'], 'restoration_incomplete'); self.assertEqual(value['cleanup'], 'retained_ephemeral')
        self.assertEqual(snapshots.call_count, self.last_snapshot_count + 3)
        self.docs.assert_not_called()

    def test_restoration_cannot_override_failed_final_verifier_or_close_failure(self):
        for options, error in (({'restore_final_preserved': False}, 'correctness_failed'),
                               ({'restore_close': False}, 'restoration_close_failed')):
            with self.subTest(options=options):
                self.setUp()
                code, value, _ = self.run_probe(first_recipe_only=True, restore_first_recipe=True, **options)
                self.assertEqual(code, 1); self.assertEqual(value['status'], 'incomplete')
                self.assertEqual(value['error'], error); self.assertEqual(value['cleanup'], 'retained_ephemeral')
                if not options.get('restore_close', True):
                    self.assertEqual(value['restoration_admission']['status'], 'complete')
                    self.assertEqual(value['restoration_admission']['close']['status'], 'incomplete')

    def test_restoration_flag_requires_first_recipe_scope_before_any_helper(self):
        code, value, _ = self.run_probe(restore_first_recipe=True)
        self.assertEqual(code, 1); self.assertEqual(value['error'], 'restoration_scope_invalid')
        self.assertEqual(value['helper_invocations'], 0); self.assertFalse(value['docs_attempted'])

    def test_constructor_refusal_preserves_report_close_failure_and_no_helper_or_method_start(self):
        report = {'status': 'refused', 'phase': 'acl', 'refusal_code': 'native_error', 'errno': 45,
                  'close': {'status': 'incomplete', 'attempts': 3, 'failures': 1, 'errno': 9}}
        error = restoration_support.AdmissionError(report)
        code, value, snapshots = self.run_probe(first_recipe_only=True, restore_first_recipe=True, admission_error=error)
        self.assertEqual(code, 1); self.assertEqual(value['stage'], 'restoration_admission')
        self.assertEqual(value['error'], 'restoration_admission_failed')
        self.assertEqual(value['restoration_admission'], report)
        self.assertEqual((value['setup_completion'], value['target_completion'], value['helper_launch'], value['restoration_completion']),
                         ('complete', 'not_started', 'not_started', 'not_started'))
        self.assertEqual(value['cases'], []); self.assertEqual(value['helper_invocations'], 0); self.assertEqual(value['clone_calls'], 0)
        self.assertFalse(value['docs_attempted']); self.assertEqual(value['cleanup'], 'retained_ephemeral')
        self.assertEqual(snapshots.call_count, 3); self.restorer.restore.assert_not_called()
        self.removals.assert_not_called(); self.docs.assert_not_called()
        self.assertLessEqual(len(json.dumps(value).encode()), 65536)

    def test_unclassified_constructor_exception_is_redacted_with_unproved_close(self):
        _, value, snapshots = self.run_probe(first_recipe_only=True, restore_first_recipe=True,
            admission_error=RuntimeError('PRIVATE /private/path ACL contents'))
        report = value['restoration_admission']
        self.assertEqual((report['phase'], report['refusal_code'], report['errno']), ('unknown', 'admission_error', None))
        self.assertEqual(report['close'], {'status': 'unknown', 'attempts': 0, 'failures': 0, 'errno': None})
        self.assertEqual(value['target_completion'], 'not_started'); self.assertEqual(snapshots.call_count, 3)
        self.assertNotIn('PRIVATE', json.dumps(value)); self.assertNotIn('/private/path', json.dumps(value))
        self.assertNotIn('ACL contents', json.dumps(value)); self.removals.assert_not_called()

    def test_uncertain_setup_capture_does_not_manufacture_helper_or_method_completion(self):
        code, value, snapshots = self.run_probe(first_recipe_only=True, restore_first_recipe=True, setup_capture=True)
        self.assertEqual(code, 1); self.assertEqual(value['setup_completion'], 'unknown')
        self.assertEqual(value['error'], 'setup_completion_unknown')
        self.assertEqual((value['target_completion'], value['helper_launch'], value['restoration_completion']),
                         ('not_started', 'not_started', 'not_started'))
        self.assertEqual(value['cases'], []); self.assertEqual(value['helper_invocations'], 0)
        self.assertEqual(snapshots.call_count, 0); self.assertEqual(value['cleanup'], 'retained_ephemeral')
        self.restorer.restore.assert_not_called(); self.removals.assert_not_called()

    def test_successful_first_recipe_only_stops_after_one_invocation_without_qualifying_full_gate(self):
        code, value, _ = self.run_probe(first_recipe_only=True)
        self.assertEqual(code, 0); self.assertEqual(value['status'], 'first_recipe_diagnostic_complete')
        self.assertTrue(value['first_recipe_only']); self.assertFalse(value['full_gate_qualified'])
        self.assertEqual((value['helper_invocations'], value['clone_calls'], len(value['cases'])), (1, 1, 1))
        self.assertEqual(value['cases'][0]['case'], probe.FIRST_RECIPE)
        self.assertTrue(value['cases'][0]['passed'])
        self.assertEqual(value['cases'][0]['first_recipe_detail']['status'], 'available')
        self.assertFalse(value['docs_attempted']); self.docs.assert_not_called()
        self.assertLessEqual(len(json.dumps(value).encode()), 65536)

    def test_first_recipe_failure_keeps_strict_stop_and_detail_without_later_work(self):
        code, value, _ = self.run_probe(first_recipe_only=True, destination_preserved=False)
        self.assertEqual(code, 1); self.assertEqual(value['error'], 'correctness_failed')
        self.assertEqual(value['status'], 'incomplete'); self.assertFalse(value['full_gate_qualified'])
        self.assertEqual((value['helper_invocations'], value['clone_calls'], len(value['cases'])), (1, 1, 1))
        self.assertEqual(value['cases'][0]['first_recipe_detail']['status'], 'available')
        self.assertFalse(value['docs_attempted']); self.docs.assert_not_called(); self.removals.assert_not_called()

    def test_first_recipe_unknown_capture_never_builds_detail_or_rescans(self):
        with mock.patch.object(probe, 'first_recipe_detail', wraps=probe.first_recipe_detail) as detail:
            _, value, snapshots = self.run_probe(first_recipe_only=True, capture='uncertain')
        detail.assert_not_called(); self.assertEqual(snapshots.call_count, self.last_snapshot_count)
        self.assertEqual(value['target_completion'], 'unknown'); self.assertIsNone(value['clone_calls'])
        self.assertEqual(value['helper_invocations'], 1); self.assertFalse(value['full_gate_qualified'])
        self.assertFalse(value['docs_attempted']); self.docs.assert_not_called(); self.removals.assert_not_called()

    def test_first_recipe_identity_failure_suppresses_detail_without_additional_snapshots(self):
        _, value, snapshots = self.run_probe(first_recipe_only=True, source_changed=True)
        self.assertEqual(value['error'], 'correctness_failed')
        self.assertEqual(value['cases'][0]['first_recipe_detail'],
                         {'schema': 1, 'status': 'unavailable', 'reason': 'identity_unverified'})
        self.assertEqual(snapshots.call_count, self.last_snapshot_count + 3)
        self.assertFalse(value['docs_attempted']); self.docs.assert_not_called(); self.removals.assert_not_called()

    def test_first_recipe_missing_detail_cannot_claim_diagnostic_completion(self):
        with mock.patch.object(probe, 'first_recipe_detail', return_value={'schema': 1, 'status': 'unavailable', 'reason': 'detail_bounds_exceeded'}):
            code, value, _ = self.run_probe(first_recipe_only=True)
        self.assertEqual(code, 1); self.assertEqual(value['status'], 'incomplete')
        self.assertEqual(value['error'], 'first_recipe_detail_unavailable')
        self.assertEqual(value['helper_invocations'], 1); self.assertFalse(value['full_gate_qualified'])
        self.assertFalse(value['docs_attempted']); self.docs.assert_not_called()

    def test_complete_gate_permits_exactly_one_unchanged_docs_fixture_and_only_sanitized_status(self):
        code, value, _ = self.run_probe()
        self.assertEqual(code, 0); self.assertEqual(value['clone_calls'], 20)
        self.assertEqual(value['status'], 'feasible_controlled_fixture_only')
        self.assertEqual(value['cleanup'], 'complete'); self.assertEqual(len(value['cases']), 20)
        self.docs.assert_called_once_with('docs_5k_100mb', {'files': 5000, 'bytes': 100000000})
        self.assertEqual(value['benchmark_verdict'], 'not_applicable')
        self.assertEqual(value['concurrency_and_cancellation'], 'unresolved')
        self.assertNotIn(str(self.root), json.dumps(value)); self.assertNotIn('PRIVATE', json.dumps(value))
        for argv, options in self.commands:
            self.assertLessEqual(len(argv), 11); self.assertLessEqual(options['timeout'], 60)
            self.assertEqual(options['output_limit'], 65536)

    def test_expected_admission_refusal_is_completed_and_has_no_manufactured_native_return(self):
        code, value, _ = self.run_probe(expected_error=(13,))
        self.assertEqual(code, 0); self.assertEqual(value['target_completion'], 'complete')
        first = value['cases'][0]
        self.assertTrue(first['passed']); self.assertIsNone(first['native_return'])
        self.assertIsNone(first['native_errno']); self.assertEqual(first['admission_errno'], 13)
        self.assertEqual(first['clone_calls'], 0); self.assertEqual(value['clone_calls'], 19)

    def test_unexpected_completed_native_error_stops_without_retry_or_post_observation(self):
        code, value, snapshots = self.run_probe(response=native(1, 5))
        self.assertEqual(code, 1); self.assertEqual(value['error'], 'clone_failed')
        self.assertEqual(value['target_completion'], 'complete')
        self.assertEqual(snapshots.call_count, self.last_snapshot_count)
        self.assertEqual(value['clone_calls'], 1); self.assertFalse(value['docs_attempted'])
        self.removals.assert_not_called(); self.docs.assert_not_called()

    def test_uncertain_capture_never_observes_or_cleans_or_retries(self):
        code, value, snapshots = self.run_probe(capture='uncertain')
        self.assertEqual(code, 1); self.assertEqual(value['target_completion'], 'unknown')
        self.assertEqual(snapshots.call_count, self.last_snapshot_count)
        self.removals.assert_not_called(); self.docs.assert_not_called()
        self.assertIsNone(value['clone_calls']); self.assertIsNone(value['cases'][0]['clone_calls'])
        self.assertEqual(len(self.commands), 3); self.assertEqual(self.mounts.call_count, 1)

    def test_capture_exception_remains_private_and_retained(self):
        _, value, snapshots = self.run_probe(capture='exception')
        self.assertEqual(value['target_completion'], 'unknown'); self.assertNotIn('PRIVATE', json.dumps(value))
        self.assertEqual(snapshots.call_count, self.last_snapshot_count); self.removals.assert_not_called()

    def test_protocol_failure_retains_root_without_post_observation(self):
        _, value, snapshots = self.run_probe(response=b'PRIVATE invalid JSON')
        self.assertEqual(value['target_completion'], 'unknown'); self.assertEqual(value['error'], 'protocol_invalid')
        self.assertEqual(snapshots.call_count, self.last_snapshot_count); self.removals.assert_not_called()

    def test_changed_source_pin_after_call_stops_before_verification_or_cleanup(self):
        _, value, snapshots = self.run_probe(changed_pin=True)
        self.assertEqual(value['error'], 'source_changed'); self.assertFalse(value['docs_attempted'])
        self.assertEqual(snapshots.call_count, self.last_snapshot_count); self.removals.assert_not_called()

    def test_missing_material_coverage_stops_before_document_fixture(self):
        _, value, _ = self.run_probe(missing_coverage=True)
        self.assertEqual(value['error'], 'coverage_incomplete'); self.assertFalse(value['docs_attempted'])
        self.docs.assert_not_called()

    def test_source_change_or_unproven_sharing_cannot_pass(self):
        _, value, _ = self.run_probe(source_changed=True)
        self.assertEqual(value['error'], 'correctness_failed'); self.assertFalse(value['docs_attempted'])
        self.removals.assert_not_called()

    def test_unproven_sharing_stops_before_docs_and_retains_fixture(self):
        _, value, _ = self.run_probe(sharing=False)
        self.assertEqual(value['error'], 'correctness_failed'); self.assertFalse(value['docs_attempted'])
        self.removals.assert_not_called(); self.docs.assert_not_called()

    def test_close_error_stops_before_post_observation_and_cleanup(self):
        _, value, snapshots = self.run_probe(response=dict(native(), close_error=5))
        self.assertEqual(value['error'], 'descriptor_close_failed'); self.assertEqual(value['target_completion'], 'complete')
        self.assertEqual(snapshots.call_count, self.last_snapshot_count); self.removals.assert_not_called()

    def test_host_refusal_precedes_all_commands_and_fixture_creation(self):
        _, value, _ = self.run_probe(host=False)
        self.assertEqual(value['error'], 'host_invalid'); self.assertEqual(self.commands, [])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_real_source_pins_use_committed_inputs_without_generated_install_directory(self):
        checkout = Path(__file__).parents[1]
        observed = probe.pins(checkout)
        self.assertEqual(set(observed), set(probe.PIN_PATHS))
        self.assertIn('tests/test_native_directory_restore_fd_observer.py', observed)
        self.assertIn('tests/test_native_directory_restore_policy.py', observed)
        self.assertIn('tests/test_native_directory_type_preflight.py', observed)
        self.assertIn('tests/test_native_document_reader_limits.py', observed)
        self.assertEqual(len(observed), 21)
        self.assertNotIn('stallionfs/_benchmark_runtime/native_metrics.py', observed)
        self.assertEqual(observed['tests/perf/native_metrics.py'],
                         hashlib.sha256((checkout / 'tests/perf/native_metrics.py').read_bytes()).hexdigest())
        self.assertTrue(all(len(value) == 64 for value in observed.values()))

    def test_missing_real_pin_uses_fixed_error_without_exporting_path(self):
        with self.assertRaises(probe.ProbeError) as caught: probe.pins(self.root)
        self.assertEqual(str(caught.exception), 'pin_unavailable')

    def test_source_pin_failure_records_stage_before_commands_or_fixture_creation(self):
        _, value, _ = self.run_probe(pin_unavailable=True)
        self.assertEqual((value['stage'], value['error']), ('source_pins', 'pin_unavailable'))
        self.assertEqual(value['target_completion'], 'not_started')
        self.assertEqual((value['helper_invocations'], value['clone_calls']), (0, 0))
        self.assertEqual(value['cases'], []); self.assertFalse(value['docs_attempted'])
        self.assertEqual(value['cleanup'], 'not_started'); self.assertEqual(self.commands, [])
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.assertNotIn('PRIVATE', json.dumps(value)); self.assertNotIn('/private/source-path', json.dumps(value))

    def test_protocol_rejects_duplicate_unknown_boolean_and_contradictory_fields(self):
        self.assertEqual(probe.protocol(json.dumps(native()).encode()), native())
        self.assertEqual(probe.protocol(json.dumps(native(0, 1)).encode()), native(0, 1))
        invalid = [dict(native(), extra='PRIVATE'), dict(native(), clone_calls=True),
                   dict(native(), native_errno=1), dict(native(0, 1), native_return=-1),
                   dict(native(0, 1), admission_errno=0), dict(native(), native_return=True)]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(probe.ProbeError): probe.protocol(json.dumps(value).encode())
        with self.assertRaises(probe.ProbeError): probe.protocol(b'{"schema":1,"schema":1}')

    def test_workflow_routes_each_mode_and_artifact_explicitly(self):
        text = (Path(__file__).parents[1] / '.github/workflows/checks.yml').read_text()
        self.assertNotIn("inputs.mode != 'thread-cpu'", text)
        options = next(line.strip() for line in text.splitlines() if line.strip().startswith('options: '))
        self.assertEqual(options, 'options: [compare, thread-cpu, directory-feasibility, directory-docs-feasibility, delete-thread-cpu, unsigned-app-artifact, native-git-qualification, registered-git-recheck, image-space-repeat, image-space-repeat-intel, native-scan, source-install, image-workloads]')
        for mode in ('compare', 'thread-cpu', 'directory-feasibility', 'delete-thread-cpu'):
            self.assertIn(f"if: inputs.mode == '{mode}'", text)
        docs_job, artifact_job = text.split('  hosted-docs-screen:\n')[1].split('  unsigned-app-artifact:\n')
        self.assertIn("if: github.event_name == 'workflow_dispatch' && contains(fromJSON('[\"compare\",\"thread-cpu\",\"directory-feasibility\",\"directory-docs-feasibility\",\"delete-thread-cpu\"]'), inputs.mode)", docs_job)
        docs_gate = docs_job.split('    runs-on:', 1)[0]
        for mode in ('unsigned-app-artifact', 'native-git-qualification', 'registered-git-recheck', 'image-space-repeat', 'image-space-repeat-intel', 'native-scan', 'source-install', 'image-workloads'):
            self.assertNotIn(mode, docs_gate)
        for mode in ('native-git-qualification', 'registered-git-recheck'):
            native_gate = text.split('  ' + mode + ':\n', 1)[1].split('    runs-on:', 1)[0]
            self.assertIn(f"if: github.event_name == 'workflow_dispatch' && inputs.mode == '{mode}'", native_gate)
        image_gate = text.split('  image-space-repeat:\n', 1)[1].split('    runs-on:', 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch' && (inputs.mode == 'image-space-repeat' || inputs.mode == 'image-space-repeat-intel')", image_gate)
        workloads = text.split('  image-workloads:\n', 1)[1].split('  test-execution:\n', 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch' && inputs.mode == 'image-workloads'", workloads)
        self.assertIn('test "$EXPECTED" = "$GITHUB_SHA"', workloads)
        self.assertEqual(workloads.count('persist-credentials: false'), 2)
        self.assertIn("runs-on: ${{ inputs.workload-platform == 'macos-26-intel' && 'macos-26-intel' "
                      "|| inputs.workload-platform == 'xcode-27' && 'xcode-27' || 'macos-15' }}", workloads)
        callbacks = workloads.split('      - name: Check Swift callbacks', 1)[1].split('      - name:', 1)[0]
        self.assertIn("if: always() && !cancelled() && inputs.workload-platform == 'xcode-27'", callbacks)
        self.assertIn('python -I -B tests/perf/image_checks.py fskit', callbacks)
        for group in ('reports', 'routing', 'image', 'diagnostics', 'workflow', 'import', 'sanitized', 'fskit'):
            self.assertEqual(workloads.count(f' -I -B tests/perf/image_checks.py {group}\n'), 1)
        self.assertIn('candidate/tests/perf/image_workloads.py', workloads)
        self.assertIn('path: ${{ runner.temp }}/image-workloads.json', workloads)
        scan_gate = text.split('  hosted-native-scan:\n', 1)[1].split('    runs-on:', 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch' && inputs.mode == 'native-scan'", scan_gate)
        source_gate = text.split('  hosted-source-install:\n', 1)[1].split('    runs-on:', 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch' && inputs.mode == 'source-install' "
                      "&& github.repository == 'alvinhhh/stallionfs' && toJSON(github.event.repository.private) == 'false'",
                      source_gate)
        before_source, source_job = text.split('  hosted-source-install:\n')
        upgrade = 'tools/ci_source_upgrade.py'
        self.assertNotIn(upgrade, before_source)
        self.assertEqual(source_job.count(upgrade), 1)
        doctor, alpha = source_job.split('      - name: Check out the public alpha.2 source\n')
        self.assertIn('tools/ci_source_install.py" "$scratch/source"', doctor)
        self.assertIn('uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262', alpha)
        self.assertIn('ref: 6606c6fd9fbd1eba7831a11244896a020e0696d4', alpha)
        self.assertIn('persist-credentials: false', alpha)
        self.assertIn("if: github.event_name == 'workflow_dispatch' && inputs.mode == 'unsigned-app-artifact'", artifact_job)
        self.assertIn('tools/build_fskit_artifact.py', artifact_job)
        self.assertIn('unsigned-app-components/StallionFS-unsigned-arm64.tar.gz', artifact_job)
        self.assertNotIn('PHASE_MODE', artifact_job)
        self.assertNotIn('native_suite.py', artifact_job)
        unsigned = artifact_job.split('  native-git-qualification:\n', 1)[0]
        steps = unsigned.split('    steps:\n', 1)[1]
        measurement = '      - name: Measure selected Git build tools\n'
        self.assertEqual(text.count(measurement), 1)
        self.assertTrue(steps.startswith(measurement))
        provenance, following = steps.split('      - uses: actions/checkout@', 1)
        self.assertEqual(sum(line.startswith('      - ') for line in provenance.splitlines()), 1)
        self.assertNotIn('        if:', provenance)
        self.assertIn('        timeout-minutes: 3\n', provenance)
        self.assertIn("/usr/bin/python3 -I -S -B - <<'PYTHON'\n", provenance)
        self.assertLess(following.index('actions/setup-python@'), following.index('Check artifact boundaries'))
        self.assertLess(following.index('Check artifact boundaries'), following.index('Build and verify unsigned components'))
        body = provenance.split("<<'PYTHON'\n", 1)[1].rsplit('          PYTHON\n', 1)[0]
        body = '\n'.join(line[10:] for line in body.splitlines())
        tree = ast.parse(body)
        self.assertEqual([alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names],
                         ['hashlib', 'json', 'os', 're', 'stat', 'subprocess', 'tempfile'])
        self.assertEqual([(node.module, [alias.name for alias in node.names]) for node in ast.walk(tree)
                          if isinstance(node, ast.ImportFrom)], [('pathlib', ['Path'])])
        assignments = {ast.unparse(node.targets[0]): node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)}
        recipe = ast.parse((Path(__file__).parents[1] / 'tools/build_git_runtime.py').read_text())
        recipe_environment, = [node.value for node in ast.walk(recipe) if isinstance(node, ast.Assign)
                               and any(isinstance(target, ast.Name) and target.id == 'environment' for target in node.targets)]
        minimum, = [ast.literal_eval(node.value) for node in recipe.body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'MINIMUM' for target in node.targets)]
        expected_environment = {ast.literal_eval(key): ast.unparse(value) if ast.unparse(value) != 'MINIMUM' else repr(minimum)
                                for key, value in zip(recipe_environment.keys, recipe_environment.values)}
        observed_environment = {ast.literal_eval(key): ast.unparse(value)
                                for key, value in zip(assignments['environment'].keys, assignments['environment'].values)}
        self.assertEqual(observed_environment, expected_environment)
        environment_reads = [ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.Subscript)
                             and ast.unparse(node.value) == 'os.environ']
        self.assertEqual(environment_reads, ["os.environ['DEVELOPER_DIR']"])
        self.assertIn("if 'DEVELOPER_DIR' in os.environ:", body)
        self.assertIn("environment['DEVELOPER_DIR'] = public_path(os.environ['DEVELOPER_DIR'])", body)
        selection = assignments["record['tools']"]
        self.assertIsInstance(selection, ast.DictComp)
        recipe_selection, = [node.value for node in ast.walk(recipe) if isinstance(node, ast.Assign)
                             and isinstance(node.value, ast.DictComp)
                             and any(isinstance(target, ast.Name) and target.id == 'tools' for target in node.targets)]
        expected_tools = ast.literal_eval(recipe_selection.generators[0].iter)
        self.assertEqual(expected_tools, ('clang', 'ar', 'ranlib', 'ld', 'make'))
        self.assertEqual(ast.literal_eval(selection.generators[0].iter), expected_tools)
        self.assertEqual(ast.unparse(recipe_selection.value.args[0]), "['/usr/bin/xcrun', '--find', name]")
        self.assertEqual(ast.unparse(selection.value),
                         "measure(public_path(query(['/usr/bin/xcrun', '--find', name], environment, work)))")
        functions = {node.name: ast.unparse(node) for node in tree.body if isinstance(node, ast.FunctionDef)}
        for required in ("Path(selected).resolve(strict=True)", "open(selected, 'rb')", 'stat.S_ISREG(before.st_mode)',
                         'before.st_size <= 1024 ** 3', 'digest = hashlib.sha256()',
                         'selected_path=selected', 'resolved_path=resolved', 'size=before.st_size', 'sha256=digest.hexdigest()'):
            self.assertIn(required, functions['measure'])
        for forbidden in ('is_symlink', 'lstat', 'O_NOFOLLOW'):
            self.assertNotIn(forbidden, functions['measure'])
        for required in ('timeout=15', 'output.read(4097)', 'len(data) > 4096', 'stderr=subprocess.DEVNULL'):
            self.assertIn(required, functions['query'])
        self.assertIn('len(value) <= 128', functions['field'])
        self.assertIn("'/Applications/', '/Library/Developer/', '/usr/bin/', '/bin/'", functions['public_path'])
        self.assertIn("value.rstrip('/')", functions['public_path'])
        for required in ("source_sha=field('GITHUB_SHA', r'[0-9a-f]{40}')", "job=field('GITHUB_JOB', r'unsigned-app-artifact')",
                         "'GITHUB_RUN_ID'", "'GITHUB_RUN_ATTEMPT'", "'ImageOS', 'ImageVersion', 'RUNNER_OS', 'RUNNER_ARCH', 'RUNNER_ENVIRONMENT'",
                         "['/usr/bin/xcodebuild', '-version']", "'--show-sdk-path'", "'--show-sdk-version'", "'--show-sdk-build-version'",
                         "raise SystemExit('Hosted tool provenance refused') from None"):
            self.assertIn(required, body)
        prints = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and ast.unparse(node.func) == 'print']
        self.assertEqual(len(prints), 1)
        self.assertEqual(ast.literal_eval(prints[0].args[0].left), 'STALLIONFS_HOSTED_GIT_TOOLS_V1 ')
        self.assertIn("json.dumps(record, sort_keys=True, separators=(',', ':'))", body)
        directory_step = text.split('      - name: Collect hosted directory feasibility\n')[1].split('      - name: Show correctness')[0]
        self.assertNotIn('native_suite.py', directory_step); self.assertNotIn('thread-cpu', directory_step)
        self.assertIn("'--restore-docs-only' if docs_only else '--restore-small-recipes-only']", directory_step)
        self.assertIn("DIRECTORY_DOCS_ONLY: ${{ inputs.mode == 'directory-docs-feasibility' }}", directory_step)
        self.assertIn("docs_only = os.environ['DIRECTORY_DOCS_ONLY'] == 'true'", directory_step)
        self.assertIn('time.monotonic() + (900 if docs_only else 210)', directory_step)
        self.assertIn('timeout=890 if docs_only else 200', directory_step)
        driver = (Path(__file__).parent / 'perf/native_directory_clone_probe.py').read_text()
        self.assertIn('time.monotonic() + (870 if restore_docs_only else 180)', driver)
        self.assertIn('output_limit=65536', directory_step)
        self.assertIn("elif [ \"$PHASE_MODE\" = 'directory-feasibility' ] || [ \"$PHASE_MODE\" = 'directory-docs-feasibility' ]; then", text)
        self.assertIn("if: always() && (inputs.mode == 'directory-feasibility' || inputs.mode == 'directory-docs-feasibility')", text)
        self.assertEqual(text.count("'--restore-small-recipes-only'"), 1)
        self.assertNotIn("'--first-recipe-only'", text)
        self.assertNotIn("'--restore-first-recipe'", text)
        self.assertIn('directory-feasibility-status.json', directory_step)
        fallback = directory_step.split('          if not output.exists():\n')[1]
        self.assertIn("'scope': 'hosted nineteen-recipe selective restoration only'", fallback)
        self.assertIn("'first_recipe_only': False, 'small_recipes_only': True, 'restoration_only': True", fallback)
        self.assertIn("'small_gate_qualified': False, 'full_gate_qualified': False", fallback)
        self.assertIn("'docs_attempted': None", fallback)
        self.assertIn("'helper_invocations': None", fallback)
        self.assertIn("'clone_calls': None", fallback)
        self.assertNotIn("'docs_attempted': False", fallback)
        self.assertIn("if docs_only:\n                  fallback.update(scope='hosted fixed-docs selective restoration only', small_recipes_only=False,", fallback)
        self.assertIn('docs_only=True, docs_gate_qualified=False', fallback)

    def test_inherited_acl_preparation_uses_bounded_xattr_command_without_os_setxattr(self):
        base = self.scratch / 'preparation'; base.mkdir(mode=0o700)
        run = mock.Mock()
        with mock.patch.dict(probe.os.__dict__):
            probe.os.__dict__.pop('setxattr', None)
            prepared = probe.prepare(base, 'inherit-clean', native_fixtures, native_correctness, run)
        run.assert_called_once_with(['/usr/bin/xattr', '-w', 'com.apple.ResourceFork',
                                     'private resource fork', str(base / 'source/file')])
        self.assertIsNone(prepared[3])
        self.assertTrue(prepared[5]['inherited_acl'])
        self.assertEqual((base / 'source/file').read_bytes(), b'original')


class FixtureParentCleanup(unittest.TestCase):
    def model(self):
        from test_native_directory_restore import FakeOps, fixtures
        source, destination = fixtures(); ops = FakeOps(source, destination)
        base = ops.open('private', 0); parent = ops.open('parent', 0, dir_fd=base)
        session = types.SimpleNamespace(ops=ops, root=base, parent=parent)
        acl = [b'complete private ACL including flags and qualifier']
        ops.acl_fingerprint = mock.Mock(side_effect=lambda _fd: acl[0])
        def clear(fd): ops.called('clear_fixture_acl', fd); acl[0] = b'empty'
        ops.clear_fixture_acl = mock.Mock(side_effect=clear)
        return session, ops, acl

    def test_cleanup_keeps_held_base_parent_after_session_close_and_clears_once(self):
        session, ops, _ = self.model(); guard = probe.capture_parent_cleanup(session)
        ops.close(session.parent); ops.close(session.root)
        self.assertTrue(probe.finish_parent_cleanup(guard, clear=True))
        report = guard['report']
        self.assertEqual((report['opened'], report['closed'], report['uncertain'], report['clear_attempts']), (2, 2, 0, 1))
        self.assertEqual(report['status'], 'complete'); self.assertTrue(report['acl_cleared'])
        ops.clear_fixture_acl.assert_called_once_with(guard['parent']); self.assertEqual(ops.descriptors, {})
        before = list(ops.calls)
        self.assertTrue(probe.finish_parent_cleanup(guard, clear=True)); self.assertEqual(ops.calls, before)

    def test_changed_named_parent_held_owner_base_mode_or_acl_prevents_clear(self):
        for change in ('name', 'owner', 'base_mode', 'acl'):
            with self.subTest(change=change):
                session, ops, acl = self.model(); guard = probe.capture_parent_cleanup(session)
                if change == 'name':
                    replacement = deepcopy(ops.names[(80, 'parent')]); replacement['info'].st_ino += 1
                    ops.names[(80, 'parent')] = replacement
                elif change == 'owner': ops.descriptors[guard['parent']]['info'].st_uid += 1
                elif change == 'base_mode': ops.descriptors[guard['base']]['info'].st_mode ^= 0o010
                else: acl[0] += b'changed'
                self.assertFalse(probe.finish_parent_cleanup(guard, clear=True))
                ops.clear_fixture_acl.assert_not_called()
                self.assertEqual((guard['report']['status'], guard['report']['closed']), ('incomplete', 2))
                ops.close(session.parent); ops.close(session.root)

    def test_failed_or_unknown_case_only_closes_guards_without_scans_or_setters(self):
        session, ops, _ = self.model(); guard = probe.capture_parent_cleanup(session)
        for name in ('fstat', 'named', 'acl_fingerprint', 'clear_fixture_acl'):
            setattr(ops, name, mock.Mock(side_effect=AssertionError('follow-up after unknown completion')))
        self.assertTrue(probe.finish_parent_cleanup(guard, clear=False))
        self.assertEqual((guard['report']['status'], guard['report']['clear_attempts'], guard['report']['closed']), ('not_cleared', 0, 2))
        ops.close(session.parent); ops.close(session.root)

    def test_partial_guard_capture_accounts_returned_handle_and_preserves_close_uncertainty(self):
        for uncertain in (False, True):
            with self.subTest(uncertain=uncertain):
                session, ops, _ = self.model(); statting, closing = ops.fstat, ops.close; guard = {}; attempts = []
                def stat(fd):
                    if fd not in (session.root, session.parent): raise OSError(errno.EIO, 'mock provisional admission')
                    return statting(fd)
                def close(fd):
                    attempts.append(fd)
                    if uncertain and fd not in (session.root, session.parent): raise OSError(errno.EINTR, 'mock uncertain close')
                    closing(fd)
                ops.fstat, ops.close = stat, close
                with self.assertRaises(OSError): probe.capture_parent_cleanup(session, guard)
                self.assertEqual((guard['report']['opened'], guard['report']['close_attempts']), (1, 1))
                self.assertEqual(guard['report']['uncertain'], int(uncertain))
                self.assertEqual(attempts, [guard['base']])
                self.assertEqual(guard['base'] in ops.descriptors, uncertain)
                before = list(ops.calls)
                self.assertEqual(probe.finish_parent_cleanup(guard, clear=False), not uncertain)
                self.assertEqual(ops.calls, before); ops.clear_fixture_acl.assert_not_called()
                closing(session.parent); closing(session.root)

    def test_setter_and_close_failures_stop_with_once_only_ownership_accounting(self):
        for failure in ('setter', 'close-before', 'close-after'):
            with self.subTest(failure=failure):
                session, ops, _ = self.model(); guard = probe.capture_parent_cleanup(session)
                attempts = []; closing = ops.close
                if failure == 'setter': ops.clear_fixture_acl.side_effect = OSError(errno.EIO, 'mock setter')
                else:
                    def close(fd):
                        attempts.append(fd)
                        if fd == guard['parent']:
                            if failure == 'close-after': closing(fd)
                            raise OSError(errno.EINTR, 'mock uncertain close')
                        closing(fd)
                    ops.close = close
                self.assertFalse(probe.finish_parent_cleanup(guard, clear=True))
                self.assertEqual(guard['report']['status'], 'incomplete')
                self.assertEqual(guard['report']['close_attempts'], 2)
                self.assertEqual(guard['report']['uncertain'], int(failure != 'setter'))
                if failure != 'setter':
                    self.assertEqual(attempts, [guard['parent'], guard['base']])
                    self.assertEqual(guard['parent'] in ops.descriptors, failure == 'close-before')
                before = list(ops.calls)
                self.assertFalse(probe.finish_parent_cleanup(guard, clear=True)); self.assertEqual(ops.calls, before)
                ops.clear_fixture_acl.assert_called_once()
                closing(session.parent); closing(session.root)


if __name__ == '__main__': unittest.main()
