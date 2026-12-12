"""Native-suite orchestration on tiny fixtures with all command execution mocked."""
from contextlib import ExitStack, redirect_stdout
import base64
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PERF = Path(__file__).parent / 'perf'
with mock.patch.object(sys, 'path', [str(PERF), *sys.path]):
    spec = importlib.util.spec_from_file_location('native_suite_under_test', PERF / 'native_suite.py')
    suite = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(suite)

JOURNAL = suite.native_report.ReportJournal
SNAPSHOT = suite.native_correctness.snapshot
COMPARE = suite.native_correctness.compare
VERIFY_CLONE = suite.native_correctness.verify_clone
VERIFY_SOURCE = suite.native_correctness.verify_source
SCAN_FIXTURE = suite.native_fixtures.scan_fixture

# Native time -lp field labels; values are synthetic.
TIME_FOOTER = b'''real 0.25
user 0.04
sys 0.02
16384 maximum resident set size
0 average shared memory size
0 average unshared data size
0 average unshared stack size
1 page reclaims
0 page faults
0 swaps
0 block input operations
2 block output operations
0 messages sent
0 messages received
0 signals received
1 voluntary context switches
1 involuntary context switches
1 instructions retired
1 cycles elapsed
16384 peak memory footprint
'''


class NativeSuite(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='native-suite-test-')
        self.root = Path(self.temporary.name).resolve()
        self.binary = self.root / 'stallionfs'
        self.binary.write_bytes(b'not executed\n')
        self.binary.chmod(0o700)
        self.binary.with_name('stallionfs-python').write_bytes(b'not executed helper\n')
        self.output = self.root / 'result.json'
        self.commands = []
        self.measured = []
        self.fixture_calls = []
        self.large_fixture_calls = []
        self.cache_calls = []
        self.snapshot_calls = []
        self.snapshot_options = []
        self.snapshot_results = []
        self.scan_fixture_calls = []
        self.scan_expected = {}
        self.metadata_calls = []
        self.coverage_calls = []
        self.counter_boundaries = []
        self.digest_reads = []

    def tearDown(self):
        self.temporary.cleanup()

    def snapshot(self, path, **options):
        path = Path(path)
        self.snapshot_calls.append(path)
        self.snapshot_options.append(options)
        if path.is_dir():
            result = SNAPSHOT(path, **options)
        else:
            info = path.stat()
            result = {'payload': path.read_bytes().hex(), 'mode': info.st_mode,
                      'identity': (info.st_dev, info.st_ino),
                      'entries': {'': {'kind': 'file', 'uid': info.st_uid, 'gid': info.st_gid, 'size': info.st_size,
                                       'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns,
                                       'device_inode': [info.st_dev, info.st_ino], 'link_count': info.st_nlink}}}
        self.snapshot_results.append(result)
        return result

    @staticmethod
    def compare(before, after, baseline=None):
        if 'payload' not in before: return COMPARE(before, after, baseline)
        equal = (before['payload'], before['mode']) == (after['payload'], after['mode'])
        return {'strict_equal': equal, 'independent_clone': True,
                'sparse_preserved': True, 'differences': [] if equal else ['payload or mode']}

    @staticmethod
    def verify_clone(before, after):
        if 'payload' not in before: return VERIFY_CLONE(before, after)
        return NativeSuite.compare(before, after) | {'independent_clone': before['identity'] != after['identity']}

    @staticmethod
    def verify_source(before, after):
        if 'payload' not in before: return VERIFY_SOURCE(before, after)
        differences = [key for key in ('payload', 'mode', 'identity') if before[key] != after[key]]
        if before['entries']['']['link_count'] != after['entries']['']['link_count']:
            differences.append('link_count')
        return {'unchanged': not differences, 'differences': differences}

    def fixtures(self, base, names, *, bind):
        self.assertEqual(names, ['tiny_4kib'])
        self.fixture_calls.append(tuple(names))
        folder = base / 'fixtures'; folder.mkdir()
        bind(folder)
        source = folder / 'tiny'
        source.write_bytes(b'tiny fixture payload')
        bind(source)
        return {'tiny_4kib': source}

    def scan_fixture(self, root, files, layout, *, bind):
        self.scan_fixture_calls.append((root, files, layout))
        expected = SCAN_FIXTURE(root, 2, layout, bind=bind)  # Coordinator test; no 20k workload is executed.
        self.scan_expected[str(root)] = expected
        return expected

    def enrich_metadata(self, root, *, receipt, bind, scan_layout=None, precision_links=()):
        self.assertEqual(tuple(precision_links), suite.native_fixtures.precision_link_paths(root.name))
        self.metadata_calls.append((root, scan_layout, len(self.snapshot_calls)))
        current = list(self.journal.iter_latest('metadata_preparation'))
        self.assertEqual(current[-1]['status'], 'preparing')
        self.assertFalse(self.output.exists())
        receipt.update(path='', test_receipt=len(self.metadata_calls))
        return receipt

    def verify_metadata_coverage(self, observed, receipt, *, precision_links, precision_scope):
        root, scan_layout, _ = self.metadata_calls[-1]
        self.assertEqual(tuple(precision_links), suite.native_fixtures.precision_link_paths(root.name))
        self.assertEqual(precision_scope, "scan-only" if scan_layout else "copy-clone")
        self.assertIs(observed, self.snapshot_results[-1])
        self.assertEqual(receipt['test_receipt'], len(self.metadata_calls))
        self.assertEqual(len(self.snapshot_calls), self.metadata_calls[-1][2] + 1)
        self.coverage_calls.append(receipt)
        return {'populated': True, 'seeded_acl_text_bytes': 76, 'counts_include_root': True,
                'regular_files': 1, 'directories': 0, 'symlinks': 0, 'special_entries': 0,
                'logical_bytes': len(bytes.fromhex(observed['payload'])) if 'payload' in observed else 0}

    def command(self, argv, **kwargs):
        argv = [os.fspath(value) for value in argv]
        self.commands.append(argv)
        if argv == ['/bin/cp', '--version']:
            return subprocess.CompletedProcess(argv, 0, b'cp (GNU coreutils) 9.7\n', b'')
        if argv == ['/usr/bin/time', '--version']:
            return subprocess.CompletedProcess(argv, 0, b'time (GNU Time) 1.9\n', b'')
        if argv == [suite.ZPOOL, 'get', '-Hp', '-o', 'property,value',
                    'guid,feature@block_cloning,bcloneused,bclonesaved,bcloneratio', 'testpool']:
            destination_present = bool(self.measured) and Path(self.measured[0][-1]).exists()
            self.counter_boundaries.append((len(self.measured), destination_present))
            if self.measured:
                self.assertTrue(list(self.journal.iter_latest('rows'))[0]['validated'])
            values = ('active', 4096, '2.00') if self.measured else ('enabled', 0, '1.00')
            text = ('guid\t17\nfeature@block_cloning\t%s\nbcloneused\t%d\n'
                    'bclonesaved\t%d\nbcloneratio\t%s\n') % (values[0], values[1], values[1], values[2])
            return subprocess.CompletedProcess(argv, 0, text.encode(), b'')
        if argv[:1] == [str(self.binary)] and argv[1:] == ['--json', 'volumes']:
            return subprocess.CompletedProcess(argv, 0, b'{}', b'')
        if argv == [str(self.binary), '--version']:
            return subprocess.CompletedProcess(argv, 0, b'stallionfs test-version\n', b'')
        if argv[:3] == ['/usr/bin/sudo', '-n', '/usr/sbin/purge']:
            return subprocess.CompletedProcess(argv, 1, b'', b'purge unavailable')
        if argv[0] == '/usr/bin/ditto':
            shutil.copy2(argv[-2], argv[-1])
            return subprocess.CompletedProcess(argv, 0, b'', b'')
        raise AssertionError(f'Unexpected setup command {argv}')

    def collect(self, argv, **kwargs):
        argv = [os.fspath(value) for value in argv]
        self.measured.append(argv)
        candidate = argv[0] == str(self.binary)
        operation = ('scan' if argv[0] == '/usr/bin/find' or (candidate and argv[1:3] == ['--json', 'scan']) else
                     argv[1] if candidate else 'move' if argv[0] == '/bin/mv' else 'delete' if argv[0] == '/bin/rm' else 'clone')
        stdout = b''
        if operation in ('clone', 'copy'): shutil.copy2(argv[-2], argv[-1])
        elif operation == 'move': Path(argv[-2]).rename(argv[-1])
        elif operation == 'delete': Path(argv[-1]).unlink()
        elif operation == 'scan':
            source = Path(argv[-1] if candidate else argv[3])
            if candidate: stdout = json.dumps(self.scan_expected[str(source)]).encode()
            else:
                records = []
                for path in source.rglob('*'):
                    info = path.lstat()
                    records.append(f'{info.st_mode:o}\t{info.st_size}\t{info.st_dev}\n')
                stdout = ''.join(records).encode('ascii')
        else: raise AssertionError(operation)
        return {'argv': argv, 'phase': kwargs['phase'], 'exit_code': 0, 'ok': True, 'completion_uncertain': False,
                'stdout_b64': base64.b64encode(stdout).decode('ascii'), 'stderr_b64': '',
                'wall_s': 1.0 if candidate else 2.0, 'user_s': 0.1, 'system_s': 0.1,
                'cpu_s': 0.2, 'rss_bytes': 16384, 'io_input_blocks': 0, 'io_output_blocks': 1,
                'precision_floor': {'wall_s': 1e-9, 'user_s': 0.01, 'system_s': 0.01, 'cpu_s': 0.02}}

    def run_suite(self, *, operations=('clone',), cache=('warm',), copy_tools=('cp-clone',), collector=None, command=None, fixture='tiny_4kib', extra=(), fixture_names=None, sharing=None, enrich=None, coverage=None, digest=None, system='Darwin', free_space=None, check_mounts=False):
        fixture_names = (fixture,) if fixture_names is None else fixture_names
        argv = ['native_suite.py', *([] if system == 'Linux' else ['--binary', str(self.binary)]), '--scratch', str(self.root),
                '--output', str(self.output), '--fixtures', *fixture_names, '--copy-tools', *copy_tools,
                '--operations', *operations, '--cache', *cache, '--runs', '1' if system == 'Linux' else '3', '--samples', '10', *extra]
        def warm_manifest(path):
            self.cache_calls.append(str(path))
            return {'hash': Path(path).read_bytes().hex()}
        def pinned_digest(path):
            self.digest_reads.append(str(path))
            return 'digest:' + str(path)
        owner = self
        class CapturingJournal(JOURNAL):
            def __init__(self, output):
                super().__init__(output)
                owner.journal = self
        with ExitStack() as stack:
            patches = [
                mock.patch.object(suite.native_report, 'ReportJournal', CapturingJournal),
                mock.patch.object(sys, 'argv', argv),
                mock.patch.object(suite.platform, 'system', return_value=system),
                mock.patch.object(suite.fileops, 'command', side_effect=command or self.command),
                mock.patch.object(suite, 'restore_setup_symlink_times', return_value=[]),
                mock.patch.object(suite.fileops, 'scratch_volume', return_value={'fstype': 'apfs'}),
                mock.patch.object(suite.fileops, 'fingerprint_sources', return_value={'product': 'pinned'}),
                mock.patch.object(suite.fileops, 'digest', side_effect=digest or pinned_digest),
                mock.patch.object(suite.fileops, 'fixtures', side_effect=self.fixtures),
                mock.patch.object(suite.native_fixtures, 'scan_fixture', side_effect=self.scan_fixture),
                mock.patch.object(suite.native_fixtures, 'enrich_metadata', side_effect=enrich or self.enrich_metadata),
                mock.patch.object(suite.native_fixtures, 'verify_metadata_coverage', side_effect=coverage or self.verify_metadata_coverage),
                mock.patch.object(suite.fileops, 'no_mounts_below',
                                  side_effect=suite.fileops.no_mounts_below if check_mounts else None),
                mock.patch.object(suite.fileops, 'manifest', side_effect=warm_manifest),
                mock.patch.object(suite.shutil, 'disk_usage', return_value=shutil._ntuple_diskusage(2**60, 0, 2**60 if free_space is None else free_space)),
                mock.patch.object(suite.native_metrics, 'collect', side_effect=collector or self.collect),
                mock.patch.object(suite.native_correctness, 'snapshot', side_effect=self.snapshot),
                mock.patch.object(suite.native_correctness, 'compare', side_effect=self.compare),
                mock.patch.object(suite.native_correctness, 'verify_clone', side_effect=self.verify_clone),
                mock.patch.object(suite.native_correctness, 'clone_sharing',
                                  side_effect=sharing or (lambda source_after, destination: {'full_data_stream_sharing': True})),
                mock.patch.object(suite.native_correctness, 'verify_move', side_effect=lambda before, after: self.compare(before, after) | {'move_identity': before['identity'] == after['identity']}),
                mock.patch.object(suite.native_correctness, 'verify_source', side_effect=self.verify_source),
            ]
            for patch in patches: stack.enter_context(patch)
            if system == 'Linux':
                def tiny_large(base, name, specification, *, bind):
                    self.large_fixture_calls.append((name, dict(specification)))
                    path = base/name; path.write_bytes(b'tiny Linux coordinator fixture')
                    bind(path)
                    return path
                read_text = Path.read_text
                stack.enter_context(mock.patch.object(suite.fileops, 'linux_mounts', return_value=[]))
                stack.enter_context(mock.patch.object(suite.fileops, 'linux_scratch_volume',
                    return_value={'filesystem': 'zfs', 'zfs_executable': '/usr/sbin/zfs', 'dataset': 'testpool/bench'}))
                stack.enter_context(mock.patch.object(suite.fileops, 'large_fixture', side_effect=tiny_large))
                stack.enter_context(mock.patch.object(Path, 'read_text', autospec=True,
                    side_effect=lambda path, *args, **kwargs: 'MemTotal:       4194304 kB\n' if str(path) == '/proc/meminfo'
                    else read_text(path, *args, **kwargs)))
            stack.enter_context(redirect_stdout(io.StringIO()))
            self.exit_code = suite.main()
        return json.loads(self.output.read_text())

    def test_linux_single_native_method_has_twenty_rows_and_descriptive_summaries(self):
        for fixture, specification in (('docs_5k_100mb', {'files': 5000, 'bytes': 100000000}),
                                       ('dependencies_100k', {'files': 100000, 'bytes': 102400000})):
            with self.subTest(fixture=fixture), mock.patch.object(suite.native_metrics, 'compare_paired', side_effect=AssertionError('Linux must not compare pairs')):
                self.output = self.root/(fixture + '.json'); self.measured.clear()
                report = self.run_suite(system='Linux', operations=('copy',), copy_tools=('cp',), fixture=fixture)
                # The real original specification reaches the generator; this
                # coordinator test substitutes only a tiny payload, not a 100k run.
                self.assertEqual(self.large_fixture_calls[-1], (fixture, specification))
                self.assertEqual(self.exit_code, 0)
                self.assertTrue(report['passed'])
                self.assertNotIn('all_metrics_won', report)
                self.assertNotIn('binary', report['selection'])
                self.assertNotIn('version', report)
                self.assertEqual(len(report['rows']), 20)
                for phase in ('timing', 'resources'):
                    rows = [row for row in report['rows'] if row['phase'] == phase]
                    self.assertEqual([row['sample'] for row in rows], list(range(10)))
                    self.assertEqual({row['method'] for row in rows}, {'gnu-cp'})
                    self.assertTrue(all(row['fixture'] == fixture and row['validated'] and row['source_unchanged']
                                        and 'pair_id' not in row for row in rows))
                base = Path(report['fixture_root'])
                self.assertEqual(self.measured, [['/bin/cp', '-a', '--reflink=never', '--',
                                                 str(base/fixture), str(base/'destination')]] * 20)
                self.assertEqual(len(report['comparisons']), 2)
                self.assertTrue(all(row['complete'] and row['kind'] == 'descriptive' for row in report['comparisons']))
                self.assertEqual(report['comparisons'][0]['metrics']['wall_s']['n'], 10)
                self.assertEqual(set(report['executables']), {'/bin/cp', '/usr/bin/time', '/usr/sbin/zfs'})
                self.assertEqual(report['environment']['memory_bytes'], 4*1024**3)
                self.assertEqual(report['environment']['host_storage'], 'unobserved by guest')
                self.assertFalse(any(str(self.binary) in argv for argv in self.commands))

    def test_linux_dependencies_reserve_boundary_precedes_generation(self):
        with self.assertRaisesRegex(RuntimeError, 'Insufficient space for dependencies_100k'):
            self.run_suite(system='Linux', operations=('copy',), copy_tools=('cp',),
                           fixture='dependencies_100k', free_space=3171483647)
        self.assertEqual(self.large_fixture_calls, [])
        self.assertEqual(self.metadata_calls, [])
        self.assertEqual(self.measured, [])
        self.output = self.root/'reserve-admitted.json'
        report = self.run_suite(system='Linux', operations=('copy',), copy_tools=('cp',),
                                fixture='dependencies_100k', free_space=3171483648)
        self.assertTrue(report['passed'])
        self.assertEqual(self.exit_code, 0)
        self.assertEqual(self.large_fixture_calls, [('dependencies_100k', {'files': 100000, 'bytes': 102400000})])
        self.assertEqual(len(self.metadata_calls), 1)
        self.assertEqual(len(self.coverage_calls), 1)
        self.assertEqual(len(self.measured), 20)

    def test_linux_required_reflink_has_separate_api_and_pool_evidence(self):
        def no_darwin_sharing(*_args):
            self.fail('Linux required-reflink must not query Darwin sharing attributes')
        with mock.patch.object(suite.native_metrics, 'compare_paired', side_effect=AssertionError('No Linux pairs')):
            report = self.run_suite(system='Linux', operations=('clone',), copy_tools=('cp-clone',),
                                    fixture='docs_5k_100mb', sharing=no_darwin_sharing)
        self.assertTrue(report['passed'] and report['cleanup_passed'])
        self.assertEqual(self.exit_code, 0)
        self.assertEqual(len(report['rows']), 20)
        self.assertEqual({row['method'] for row in report['rows']}, {'gnu-cp-reflink'})
        self.assertTrue(all(argv[:4] == ['/bin/cp', '-a', '--reflink=always', '--'] for argv in self.measured))
        self.assertTrue(all(row['validated'] and row['source_unchanged'] and 'pair_id' not in row
                            and row['clone_evidence']['api_accepted'] is True
                            and row['clone_evidence']['full_data_stream_sharing'] is None
                            and 'data_stream_sharing' not in row for row in report['rows']))
        self.assertTrue(all(not options.get('observe_sharing', False) for options in self.snapshot_options))
        self.assertEqual(len(report['comparisons']), 2)
        self.assertTrue(all(item['method'] == 'gnu-cp-reflink' and item['kind'] == 'descriptive'
                            and item['complete'] and item['metrics']['wall_s']['n'] == 10
                            for item in report['comparisons']))
        self.assertNotIn('all_metrics_won', report)
        self.assertEqual(self.counter_boundaries, [(0, False), (1, True)])
        self.assertEqual(report['clone_pool_evidence']['corroboration']['status'], 'corroborated')
        self.assertTrue(report['clone_pool_evidence']['corroboration']['same_pool_guid'])
        self.assertIn(suite.ZPOOL, report['executables'])
        self.assertEqual(self.digest_reads.count(suite.ZPOOL), 2)

    def test_linux_reflink_stale_or_unavailable_counters_do_not_negate_api_acceptance(self):
        for failure in ('stale', 'unavailable', 'malformed'):
            self.output = self.root / f'clone-counter-{failure}.json'
            self.measured.clear(); self.counter_boundaries.clear()
            def command(argv, **kwargs):
                result = self.command(argv, **kwargs)
                if argv[0] == suite.ZPOOL and self.measured:
                    if failure == 'stale':
                        result.stdout = result.stdout.replace(b'4096', b'0')
                    elif failure == 'unavailable':
                        result.returncode, result.stderr = 1, b'counter unavailable\xff'
                    else:
                        result.stdout += b'guid\t17\n'
                return result
            with self.subTest(failure=failure):
                report = self.run_suite(system='Linux', operations=('clone',), copy_tools=('cp-clone',),
                                        fixture='docs_5k_100mb', command=command)
                self.assertTrue(report['passed'])
                self.assertEqual(len(report['rows']), 20)
                self.assertTrue(all(row['clone_evidence']['api_accepted'] is True for row in report['rows']))
                self.assertEqual(report['clone_pool_evidence']['corroboration']['status'], 'inconclusive')
                self.assertIsNone(report['clone_pool_evidence']['corroboration']['full_data_stream_sharing'])
                self.assertEqual(self.counter_boundaries, [(0, False), (1, True)])
                if failure == 'unavailable':
                    self.assertEqual(base64.b64decode(report['clone_pool_evidence']['after']['stderr_b64']),
                                     b'counter unavailable\xff')

    def test_linux_reflink_pool_guid_change_retains_validated_destination(self):
        for failure in ('none', 'after malformed', 'after missing', 'after disabled', 'before malformed', 'after error'):
            self.output = self.root / f'clone-guid-{failure}.json'
            self.measured.clear(); self.counter_boundaries.clear()
            def command(argv, **kwargs):
                result = self.command(argv, **kwargs)
                if argv[0] == suite.ZPOOL:
                    if self.measured:
                        result.stdout = result.stdout.replace(b'guid\t17\n', b'guid\t18\n')
                        if failure == 'after malformed':
                            result.stdout = result.stdout.replace(b'bcloneused\t4096\n', b'bcloneused\t-\n')
                        elif failure == 'after missing':
                            result.stdout = result.stdout.replace(b'bcloneused\t4096\n', b'')
                        elif failure == 'after disabled':
                            result.stdout = result.stdout.replace(b'\tactive\n', b'\tdisabled\n')
                        elif failure == 'after error':
                            result.returncode, result.stderr = 1, b'optional counter unavailable'
                    elif failure == 'before malformed':
                        result.stdout = result.stdout.replace(b'bcloneused\t0\n', b'bcloneused\t-\n')
                return result
            with self.subTest(failure=failure), self.assertRaisesRegex(RuntimeError, 'pool GUID changed'):
                self.run_suite(system='Linux', operations=('clone',), copy_tools=('cp-clone',),
                               fixture='docs_5k_100mb', command=command)
            report = json.loads(self.output.read_text())
            evidence = report['clone_pool_evidence']
            self.assertEqual(len(self.measured), 1)
            self.assertTrue(report['rows'][0]['validated'])
            self.assertTrue(report['rows'][0]['clone_evidence']['api_accepted'])
            self.assertEqual((evidence['before']['guid'], evidence['after']['guid']), ('17', '18'))
            self.assertFalse(evidence['corroboration']['same_pool_guid'])
            self.assertEqual(evidence['corroboration']['status'], 'inconclusive')
            if failure.startswith('after'): self.assertFalse(evidence['after']['valid'])
            elif failure == 'before malformed': self.assertFalse(evidence['before']['valid'])
            self.assertTrue((Path(report['retained_fixture'])/'destination').exists())
            self.assertFalse(report.get('cleanup_passed', False))

    def test_linux_reflink_raw_failures_are_checkpointed_and_retained_without_fallback(self):
        for failure in ('unsupported', 'resource parse', 'uncertain'):
            self.output = self.root / f'clone-raw-{failure}.json'
            self.measured.clear(); self.counter_boundaries.clear()
            def collect(argv, **kwargs):
                row = self.collect(argv, **kwargs)
                row.update(ok=False, stderr_b64=base64.b64encode(b'reflink raw failure\xff').decode())
                if failure == 'unsupported': row['exit_code'] = 1
                elif failure == 'resource parse': row['parse_errors'] = ['rss_bytes']
                else: row.update(exit_code=None, completion_uncertain=True, timed_out=True)
                return row
            with self.subTest(failure=failure), self.assertRaises(RuntimeError):
                self.run_suite(system='Linux', operations=('clone',), copy_tools=('cp-clone',),
                               fixture='docs_5k_100mb', collector=collect)
            report = json.loads(self.output.read_text())
            self.assertEqual(len(self.measured), 1)
            self.assertEqual(self.measured[0][2], '--reflink=always')
            self.assertTrue((Path(report['retained_fixture'])/'destination').exists())
            self.assertFalse(report['rows'][0]['validated'])
            self.assertFalse(report.get('cleanup_passed', False))
            self.assertIs(report['rows'][0]['clone_evidence']['api_accepted'],
                          False if failure == 'unsupported' else True if failure == 'resource parse' else None)
            self.assertEqual(base64.b64decode(report['rows'][0]['stderr_b64']), b'reflink raw failure\xff')
            journal = JOURNAL.open_existing(self.output)
            try: self.assertEqual(list(journal.iter_latest('rows')), report['rows'])
            finally: journal.close()
            self.assertEqual(self.counter_boundaries, [(0, False)])

    def test_linux_reflink_semantic_failures_retain_source_and_destination(self):
        verify = self.verify_clone
        for failure in ('metadata', 'hardlink_groups', 'sparse_lost', 'sparse_unknown', 'source alias', 'source mutation'):
            self.output = self.root / f'clone-semantic-{failure}.json'; self.measured.clear()
            def reject(before, after):
                result = verify(before, after)
                if failure.startswith('sparse'):
                    result['sparse_preserved'] = False if failure == 'sparse_lost' else None
                elif failure in ('metadata', 'hardlink_groups'):
                    result.update(strict_equal=False, candidate_losses=[{'field': failure}])
                return result
            def collect(argv, **kwargs):
                row = self.collect(argv, **kwargs)
                if failure == 'source alias':
                    Path(argv[-1]).unlink(); os.link(argv[-2], argv[-1])
                elif failure == 'source mutation': Path(argv[-2]).write_bytes(b'changed source')
                return row
            reason = 'Unaccounted destination entry' if failure == 'source alias' else 'validation failed'
            with self.subTest(failure=failure), mock.patch.object(self, 'verify_clone', side_effect=reject), \
                    self.assertRaisesRegex(RuntimeError, reason):
                self.run_suite(system='Linux', operations=('clone',), copy_tools=('cp-clone',),
                               fixture='docs_5k_100mb', collector=collect)
            report = json.loads(self.output.read_text())
            self.assertEqual(len(self.measured), 1)
            self.assertTrue(report['rows'][0]['clone_evidence']['api_accepted'])
            self.assertFalse(report['rows'][0]['validated'])
            self.assertTrue((Path(report['retained_fixture'])/'docs_5k_100mb').exists())
            self.assertTrue((Path(report['retained_fixture'])/'destination').exists())
            self.assertFalse(report.get('cleanup_passed', False))

    def test_linux_reflink_zpool_hash_change_retains_fixture(self):
        reads = []
        def digest(path):
            reads.append(str(path))
            return 'changed' if str(path) == suite.ZPOOL and reads.count(suite.ZPOOL) == 2 else 'digest:' + str(path)
        with self.assertRaisesRegex(RuntimeError, 'Executable changed'):
            self.run_suite(system='Linux', operations=('clone',), copy_tools=('cp-clone',),
                           fixture='docs_5k_100mb', digest=digest)
        report = json.loads(self.output.read_text())
        self.assertEqual(len(self.measured), 20)
        self.assertTrue((Path(report['retained_fixture'])/'docs_5k_100mb').exists())
        self.assertFalse(report.get('cleanup_passed', False))

    def test_pool_ratio_feature_or_one_byte_counter_alone_is_not_corroboration(self):
        before = {'valid': True, 'guid': '17', 'feature': 'active', 'bcloneused': 10, 'bclonesaved': 10}
        for used, saved in ((10, 10), (11, 10), (10, 11), (9, 12)):
            after = before | {'bcloneused': used, 'bclonesaved': saved, 'bcloneratio': '999.00'}
            self.assertEqual(suite.clone_pool_corroboration(before, after)['status'], 'inconclusive')

    def test_linux_unsupported_selections_fail_before_artifacts_or_commands(self):
        for options in ({'fixture': 'tiny_4kib'}, {'operations': ('scan',)}, {'operations': ('clone',)},
                        {'fixture': 'git_50k_2gb'}, {'fixture': 'cache_200k_10gb'}, {'fixture': 'dataset_2k_50gb'},
                        {'fixture': 'dependencies_100k', 'operations': ('clone',), 'copy_tools': ('cp-clone',)},
                        {'fixture_names': ('docs_5k_100mb', 'dependencies_100k')},
                        {'operations': ('clone', 'copy'), 'copy_tools': ('cp-clone', 'cp')},
                        {'operations': ('move',)}, {'operations': ('delete',)}, {'cache': ('cold',)},
                        {'copy_tools': ('cp-clone',)}, {'extra': ('--jobs', '1')},
                        {'extra': ('--runs', '2')}, {'extra': ('--samples', '11')},
                        {'extra': ('--binary', str(self.binary))},
                        {'fixture': 'dependencies_100k', 'cache': ('cold',)},
                        {'fixture': 'dependencies_100k', 'extra': ('--runs', '2')},
                        {'fixture': 'dependencies_100k', 'extra': ('--jobs', '1')},
                        {'fixture': 'dependencies_100k', 'extra': ('--binary', str(self.binary))},
                        {'fixture': 'dependencies_100k', 'extra': ('--node', str(self.binary))},
                        {'fixture': 'dependencies_100k', 'extra': ('--npm', str(self.binary))},
                        {'fixture': 'dependencies_100k', 'extra': ('--npm-cache', str(self.root))}):
            defaults = {'system': 'Linux', 'operations': ('copy',), 'copy_tools': ('cp',), 'fixture': 'docs_5k_100mb'}
            with self.subTest(options=options), self.assertRaisesRegex(RuntimeError, 'Linux admits only'):
                self.run_suite(**(defaults | options))
            self.assertFalse(self.output.exists())
            self.assertFalse(self.output.with_name(self.output.name + '.journal').exists())
            self.assertFalse(list(self.root.glob('native-suite-*')))
        self.assertEqual(self.commands, [])
        self.assertEqual(self.measured, [])

    def test_linux_failure_is_retained_once_and_not_given_a_complete_summary(self):
        collect = self.collect
        def failure(argv, **kwargs):
            row = collect(argv, **kwargs)
            row['ok'] = False
            return row
        report = self.run_suite(system='Linux', operations=('copy',), copy_tools=('cp',), fixture='dependencies_100k', collector=failure)
        self.assertEqual(self.exit_code, 1)
        self.assertFalse(report['passed'])
        self.assertEqual(len(report['rows']), 1)
        self.assertEqual(len(self.measured), 1)
        self.assertFalse(report['comparisons'][0]['complete'])
        self.assertIsNone(report['comparisons'][0]['metrics']['wall_s'])

    def test_linux_qualification_failure_retains_fixture_before_measurement(self):
        def unavailable(*_args, **_kwargs): raise RuntimeError('POSIX ACL or sparse hole unavailable')
        with self.assertRaisesRegex(RuntimeError, 'POSIX ACL or sparse hole unavailable'):
            self.run_suite(system='Linux', operations=('copy',), copy_tools=('cp',), fixture='dependencies_100k', coverage=unavailable)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertFalse(report['passed'])
        self.assertEqual(self.measured, [])

    def test_linux_timeout_or_source_mutation_retains_fixture_without_retry(self):
        for failure in ('timeout', 'source mutation'):
            self.output = self.root/(failure + '.json'); self.measured.clear()
            def collect(argv, **kwargs):
                row = self.collect(argv, **kwargs)
                if failure == 'timeout': row.update(ok=False, completion_uncertain=True, timed_out=True)
                else: Path(argv[-2]).write_bytes(b'source changed')
                return row
            with self.subTest(failure=failure), self.assertRaises(RuntimeError):
                self.run_suite(system='Linux', operations=('copy',), copy_tools=('cp',), fixture='dependencies_100k', collector=collect)
            report = json.loads(self.output.read_text())
            self.assertTrue(Path(report['retained_fixture']).is_dir())
            self.assertFalse(report.get('cleanup_passed', False))
            self.assertFalse(report['passed'])
            self.assertEqual(len(self.measured), 1)

    def test_duplicate_selectors_fail_before_creating_evidence(self):
        for options in ({'cache': ('warm', 'warm')}, {'copy_tools': ('cp', 'cp')},
                        {'operations': ('clone', 'clone')}, {'fixture_names': ('tiny_4kib', 'tiny_4kib')}):
            with self.subTest(options=options), self.assertRaisesRegex(RuntimeError, 'Duplicate benchmark selectors'):
                self.run_suite(**options)
            self.assertFalse(self.output.exists())
            self.assertFalse(self.output.with_name(self.output.name + '.journal').exists())
        self.assertEqual(self.measured, [])

    def test_unknown_operation_fails_before_creating_or_removing_operands(self):
        source = self.root / 'source'; source.write_bytes(b'keep source')
        destination = self.root / 'destination'; destination.write_bytes(b'keep destination')
        for method in ('stallionfs', 'cp', 'delete'):
            with self.subTest(method=method), self.assertRaisesRegex(ValueError, 'Unknown operation'):
                suite.arguments(method, 'unsupported', self.binary, source, destination)
        with self.assertRaises(SystemExit) as caught, redirect_stdout(io.StringIO()), \
                mock.patch.object(sys, 'stderr', io.StringIO()):
            self.run_suite(operations=('unsupported',))
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(source.read_bytes(), b'keep source')
        self.assertEqual(destination.read_bytes(), b'keep destination')
        self.assertEqual(self.commands, [])
        self.assertEqual(self.fixture_calls, [])
        self.assertEqual(self.measured, [])
        self.assertFalse(list(self.root.glob('native-suite-*')))
        self.assertFalse(self.output.exists())

    def test_scratch_creation_failure_closes_and_finalizes_failed_report(self):
        with mock.patch.object(suite.tempfile, 'mkdtemp', side_effect=OSError('scratch denied')):
            with self.assertRaisesRegex(OSError, 'scratch denied'):
                self.run_suite()
        report = json.loads(self.output.read_text())
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['rows'], [])
        self.assertTrue(self.journal._stream.closed)

    def test_journal_failure_retains_fixture_without_retry_or_masking(self):
        append, close = JOURNAL.append, JOURNAL.close
        failed = []
        def fail(journal, kind, index, payload):
            self.assertFalse(failed, 'A failed journal was retried')
            if kind == 'rows':
                failed.append(True)
                raise OSError('injected report write')
            return append(journal, kind, index, payload)
        def close_failure(journal):
            close(journal)
            raise OSError('secondary close error')
        with mock.patch.object(JOURNAL, 'append', fail), mock.patch.object(JOURNAL, 'close', close_failure):
            with self.assertRaisesRegex(OSError, '^injected report write$'):
                self.run_suite()
        self.assertFalse(self.output.exists())
        self.assertEqual(len(self.measured), 1)
        self.assertTrue(self.journal._stream.closed)
        retained = list(self.root.glob('native-suite-*'))
        self.assertEqual(len(retained), 1)
        self.assertTrue((retained[0] / 'fixtures/tiny').exists())
        recovered = JOURNAL.open_existing(self.output)
        try:
            self.assertIn('active_operation', recovered.state)
            self.assertEqual(list(recovered.iter_latest('rows')), [])
        finally:
            recovered.close()

    def test_cache_conditioning_is_the_last_step_before_collection(self):
        timeline = []
        checkpoint = JOURNAL.checkpoint
        snapshot = self.snapshot
        def save(journal, state):
            timeline.append('checkpoint')
            return checkpoint(journal, state)
        def read(path, **options):
            result = snapshot(path, **options)
            timeline.append('snapshot')
            return result
        def cache(mode, timeout):
            self.assertEqual(timeline[-1], 'snapshot')
            timeline.append('cache')
            return {'mode': mode, 'policy': 'test'}
        def collect(argv, **kwargs):
            self.assertEqual(timeline[-1], 'cache')
            self.assertEqual(self.journal.state['active_operation']['argv'], argv)
            return self.collect(argv, **kwargs)
        with mock.patch.object(JOURNAL, 'checkpoint', save), mock.patch.object(suite, 'cache_prepare', cache), \
                mock.patch.object(self, 'snapshot', side_effect=read):
            self.run_suite(collector=collect)

    def test_single_run_is_partial_collection_with_ten_pairs(self):
        report = self.run_suite(extra=('--runs', '1'))
        self.assertEqual(report['selection']['runs'], 1)
        self.assertNotIn('jobs', report['selection'])
        self.assertTrue(all('--jobs' not in row['argv'] for row in report['rows']))
        self.assertEqual(len(self.fixture_calls), 1)
        self.assertEqual(len(report['rows']), 40)
        self.assertTrue(report['passed'])
        self.assertFalse(report['all_metrics_won'])
        self.assertIn('three consecutive complete campaigns', report['limits'][0])
        self.assertTrue(report['cleanup_passed'])

    def test_jobs_selection_reaches_collector_and_report(self):
        for jobs in range(1, 5):
            for scan in (False, True):
                with self.subTest(jobs=jobs, scan=scan):
                    self.output = self.root / f'jobs-{jobs}-scan-{scan}.json'
                    self.measured.clear()
                    report = self.run_suite(
                        operations=('scan',) if scan else ('clone', 'copy', 'move', 'delete'),
                        fixture='scan_flat_20k' if scan else 'tiny_4kib',
                        extra=('--runs', '1', '--jobs', str(jobs)))
                    self.assertEqual(self.exit_code, 0)
                    self.assertTrue(report['passed'])
                    self.assertTrue(report['cleanup_passed'])
                    self.assertEqual(report['selection']['jobs'], jobs)
                    self.assertEqual([row['argv'] for row in report['rows']], self.measured)
                    self.assertEqual(len(report['rows']), 40 if scan else 160)
                    for row in report['rows']:
                        if row['method'] == 'stallionfs' and row['operation'] != 'move':
                            index = {'clone': 2, 'copy': 2, 'delete': 3, 'scan': 3}[row['operation']]
                            self.assertEqual(row['argv'][index:index + 2], ['--jobs', str(jobs)])
                        else:
                            self.assertNotIn('--jobs', row['argv'])

    def test_jobs_outside_supported_bounds_fail_before_creating_evidence(self):
        for jobs in ('0', '5', '-1'):
            with self.subTest(jobs=jobs), mock.patch.object(sys, 'stderr', io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    self.run_suite(extra=('--jobs', jobs))
                self.assertEqual(caught.exception.code, 2)
                self.assertFalse(self.output.exists())
                self.assertEqual(self.commands, [])
                self.assertEqual(self.measured, [])

    def test_three_runs_ten_pairs_keep_selection_and_source_validation(self):
        report = self.run_suite()
        self.assertEqual(self.exit_code, 0)
        self.assertTrue(report['passed'])
        self.assertTrue(report['cleanup_passed'])
        self.assertFalse(report['all_metrics_won'])
        self.assertEqual(len(self.fixture_calls), 3)
        self.assertEqual(len(self.metadata_calls), 3)
        self.assertEqual(len(self.coverage_calls), 3)
        self.assertEqual(len(report['metadata_preparation']), 3)
        self.assertTrue(all(row['status'] == 'prepared' and row['coverage']['populated'] is True
                            and row['coverage']['seeded_acl_text_bytes'] == 76
                            and row['coverage']['regular_files'] == 1
                            and row['coverage']['logical_bytes'] == len(b'tiny fixture payload')
                            for row in report['metadata_preparation']))
        self.assertEqual(len(report['rows']), 120)
        self.assertEqual(len(self.measured), 120)
        self.assertEqual(self.cache_calls, [])
        expected_snapshots = []
        for run in range(3):
            rows = [row for row in report['rows'] if row['run'] == run]
            self.assertEqual(len(rows), 40)
            self.assertEqual({row['operation'] for row in rows}, {'clone'})
            expected_snapshots.append(Path(rows[0]['argv'][-2]))  # Initial fixture snapshot.
            for row in rows:
                source, destination = map(Path, row['argv'][-2:])
                expected_snapshots.extend([source, destination, source])
            for phase in ('timing', 'resources'):
                for pair in range(10):
                    pair_rows = [row for row in rows if row['pair_id'] == pair and row['phase'] == phase]
                    self.assertEqual(len(pair_rows), 2)
                    self.assertEqual({row['method'] for row in pair_rows}, {'cp-clone', 'stallionfs'})
                    self.assertTrue(all(row['validated'] and row['source_unchanged'] for row in pair_rows))
        self.assertEqual(self.snapshot_calls, expected_snapshots)
        self.assertEqual(len(report['comparisons']), 6)
        self.assertEqual(report['comparisons'], suite.summarize_report(report['rows'], 10))
        for comparison in report['comparisons']:
            self.assertEqual('rss_bytes' in comparison['metrics'], comparison['phase'] == 'resources')
        self.assertTrue(all(row['metrics']['wall_s']['complete_pairs'] == 10 for row in report['comparisons']))
        self.assertFalse(list(self.root.glob('native-suite-*')))

    def test_copy_uses_ordinary_cp_and_existing_pairs_without_clone_sharing(self):
        def no_sharing(*args):
            self.fail('Ordinary copy must not require COW sharing')
        report = self.run_suite(operations=('copy',), sharing=no_sharing)
        self.assertEqual(self.exit_code, 0)
        self.assertTrue(report['passed'])
        self.assertTrue(report['cleanup_passed'])
        self.assertEqual(report['selection']['operations'], ['copy'])
        self.assertEqual(len(self.fixture_calls), 3)
        self.assertEqual(len(self.metadata_calls), 3)
        self.assertEqual(len(self.coverage_calls), 3)
        self.assertEqual(report['preparation'], [])
        self.assertEqual(len(report['rows']), 120)
        self.assertEqual({row['reference'] for row in report['rows']}, {'cp'})
        self.assertEqual({row['operation'] for row in report['rows']}, {'copy'})
        self.assertTrue(all(not options.get('observe_sharing', False) for options in self.snapshot_options))
        self.assertFalse(any(argv[0] == '/usr/bin/ditto' for argv in self.commands))
        for run in range(3):
            for phase in ('timing', 'resources'):
                for pair in range(10):
                    rows = [row for row in report['rows'] if (row['run'], row['phase'], row['pair_id']) == (run, phase, pair)]
                    self.assertEqual({row['method'] for row in rows}, {'cp', 'stallionfs'})
                    self.assertEqual(len(rows), 2)
                    for row in rows:
                        prefix = [str(self.binary), 'copy'] if row['method'] == 'stallionfs' else ['/bin/cp', '-Rp']
                        self.assertEqual(row['argv'][:2], prefix)
                        self.assertEqual(Path(row['argv'][-2]).name, 'tiny')
                        self.assertTrue(row['validated'] and row['source_unchanged'])
                        self.assertTrue(row['correctness']['independent_clone'])
                        self.assertNotIn('data_stream_sharing', row)
        self.assertEqual(report['comparisons'], suite.summarize_report(report['rows'], 10))
        self.assertEqual(len(report['comparisons']), 6)
        self.assertTrue(all(item['metrics']['wall_s']['complete_pairs'] == 10 for item in report['comparisons']))

    def test_copy_requires_existing_metadata_hardlink_and_sparse_oracle(self):
        verify = self.verify_clone
        for failure in ('metadata', 'hardlink_groups', 'sparse_lost', 'sparse_unknown'):
            with self.subTest(failure=failure):
                self.output = self.root / f'copy-{failure}.json'
                self.measured.clear()
                def reject(before, after):
                    result = verify(before, after)
                    if failure.startswith('sparse'):
                        result['sparse_preserved'] = False if failure == 'sparse_lost' else None
                    else:
                        result.update(strict_equal=False, candidate_losses=[{'field': failure}])
                    return result
                with mock.patch.object(self, 'verify_clone', side_effect=reject), \
                        mock.patch.object(suite.random.Random, 'shuffle', side_effect=lambda methods: None):
                    report = self.run_suite(operations=('copy',))
                self.assertFalse(report['passed'])
                self.assertEqual(self.exit_code, 1)
                self.assertEqual(len(self.measured), 1)
                self.assertEqual(report['rows'][0]['method'], 'cp')
                self.assertFalse(report['rows'][0]['validated'])
                if not failure.startswith('sparse'):
                    self.assertEqual(report['rows'][0]['correctness']['candidate_losses'], [{'field': failure}])
                self.assertTrue(report['rows'][0]['source_unchanged'])
                self.assertTrue(report['unavailable'])
                self.assertFalse(any(item['complete'] for item in report['comparisons']))

    def test_copy_source_alias_is_rejected(self):
        def alias(argv, **kwargs):
            receipt = self.collect(argv, **kwargs)
            Path(argv[-1]).unlink()
            os.link(argv[-2], argv[-1])
            return receipt
        with self.assertRaisesRegex(RuntimeError, 'Unaccounted destination entry'):
            self.run_suite(operations=('copy',), collector=alias)
        report = json.loads(self.output.read_text())
        self.assertEqual(report['status'], 'failed')
        self.assertFalse(report['passed'])
        self.assertEqual(len(self.measured), 1)
        self.assertEqual(len(report['rows']), 1)
        self.assertFalse(report['rows'][0]['correctness']['independent_clone'])
        self.assertFalse(report['rows'][0]['validated'])
        base = Path(report['retained_fixture'])
        source, destination = base / 'fixtures' / 'tiny', base / 'destination'
        self.assertTrue(source.samefile(destination))
        self.assertEqual(source.read_bytes(), b'tiny fixture payload')

    def test_enrichment_failure_retains_partial_fixture_before_measurement(self):
        def enrich(root, **options):
            self.enrich_metadata(root, **options)
            root.write_bytes(b'partially enriched')
            raise OSError('metadata unavailable')
        with self.assertRaisesRegex(OSError, 'metadata unavailable'):
            self.run_suite(enrich=enrich)
        report = json.loads(self.output.read_text())
        self.assertEqual(report['metadata_preparation'][0]['status'], 'preparing')
        self.assertEqual(report['metadata_preparation'][0]['seed']['test_receipt'], 1)
        retained = Path(report['retained_fixture'])
        self.assertEqual((retained/'fixtures/tiny').read_bytes(), b'partially enriched')
        self.assertEqual(self.snapshot_calls, [])
        self.assertEqual(self.measured, [])

    def test_unpopulated_coverage_is_rejected_before_measurement(self):
        with self.assertRaisesRegex(RuntimeError, 'Metadata coverage incomplete'):
            self.run_suite(coverage=lambda *args, **kwargs: {'populated': False})
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertFalse(report['metadata_preparation'][0]['coverage']['populated'])
        self.assertEqual(self.measured, [])

    def test_coverage_exception_preserves_seed_receipt_and_fixture(self):
        def coverage(*args, **kwargs): raise RuntimeError('Seeded ACL entry missing')
        with self.assertRaisesRegex(RuntimeError, 'Seeded ACL entry missing'):
            self.run_suite(coverage=coverage)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertEqual(report['metadata_preparation'][0]['seed']['test_receipt'], 1)
        self.assertEqual(len(self.snapshot_calls), 1)
        self.assertEqual(self.measured, [])

    def test_scan_reuses_pairs_and_full_before_after_source_snapshots(self):
        report = self.run_suite(operations=('scan',), fixture_names=('scan_flat_20k',))
        self.assertEqual(self.exit_code, 0)
        self.assertTrue(report['passed'])
        self.assertTrue(report['cleanup_passed'])
        self.assertEqual(len(report['rows']), 120)
        self.assertEqual(len(report['comparisons']), 6)
        self.assertEqual([(files, layout) for _, files, layout in self.scan_fixture_calls], [(20000, 'flat')] * 3)
        expected_snapshots = []
        for root, _, _ in self.scan_fixture_calls:
            expected_snapshots.extend([root] * (1 + 2 * 40))
        self.assertEqual(self.snapshot_calls, expected_snapshots)
        self.assertTrue(all(options in ({'allow_special': True}, {'allow_special': True, 'observe_sharing': False})
                            for options in self.snapshot_options))
        self.assertEqual(self.cache_calls, [])
        self.assertFalse(any(argv[0] == '/usr/bin/ditto' for argv in self.commands))
        self.assertTrue(all(row['validated'] and row['source_verification']['unchanged'] for row in report['rows']))
        self.assertEqual(set(report['executables']) & {'/usr/bin/find', '/usr/bin/stat'}, {'/usr/bin/find', '/usr/bin/stat'})

    def test_scan_source_mutation_stops_and_preserves_fixture(self):
        def collector(argv, **kwargs):
            result = self.collect(argv, **kwargs)
            source = Path(argv[3] if argv[0] == '/usr/bin/find' else argv[-1])
            (source / 'file-0').write_bytes(b'changed by command')
            return result
        with self.assertRaisesRegex(RuntimeError, 'changed.*source'):
            self.run_suite(operations=('scan',), fixture_names=('scan_flat_20k',), collector=collector)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertFalse(report['rows'][0]['source_unchanged'])
        self.assertEqual(len(self.measured), 1)

    def test_scan_stdout_compression_is_lossless_small_and_precedes_checkpoint(self):
        raw = b'100644\t64\t16777234\n' * 20000 + b'10600\t0\t16777234\n'
        row = {'stdout': raw.decode('ascii'), 'stdout_b64': base64.b64encode(raw).decode('ascii')}
        self.assertEqual(suite.compress_scan_stdout(row), raw)
        encoded = row['stdout_gzip_b64']
        compressed = base64.b64decode(encoded, validate=True)
        self.assertEqual(gzip.decompress(compressed), raw)
        self.assertEqual(compressed[4:8], b'\0' * 4)  # Fixed gzip modification time.
        self.assertEqual(row['stdout_bytes'], len(raw))
        self.assertEqual(row['stdout_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertLess(len(encoded), len(raw) // 20)
        self.assertNotIn('stdout', row)
        self.assertNotIn('stdout_b64', row)
        append = JOURNAL.append
        def checkpoint(journal, kind, index, saved):
            if kind == 'rows':
                self.assertNotIn('stdout', saved)
                self.assertNotIn('stdout_b64', saved)
                output = gzip.decompress(base64.b64decode(saved['stdout_gzip_b64'], validate=True))
                self.assertEqual(saved['stdout_bytes'], len(output))
                self.assertEqual(saved['stdout_sha256'], hashlib.sha256(output).hexdigest())
            return append(journal, kind, index, saved)
        with mock.patch.object(JOURNAL, 'append', checkpoint):
            report = self.run_suite(operations=('scan',), fixture_names=('scan_flat_20k',))
        self.assertTrue(report['passed'])

    def test_scan_bad_output_still_verifies_source_after_each_row(self):
        def collector(argv, **kwargs):
            result = self.collect(argv, **kwargs)
            result['stdout_b64'] = base64.b64encode(b'bad output\n').decode('ascii')
            return result
        report = self.run_suite(operations=('scan',), fixture_names=('scan_flat_20k',), collector=collector)
        self.assertEqual(self.exit_code, 1)
        self.assertTrue(report['rows'])
        self.assertTrue(all(not row['validated'] and row['source_unchanged'] for row in report['rows']))
        self.assertEqual(len(self.snapshot_calls), 3 + 2 * len(report['rows']))

    def test_scan_selection_rejects_copy_operations_and_non_scan_fixtures(self):
        for operations, fixtures in [(('clone',), ('scan_flat_20k',)), (('scan',), ('tiny_4kib',)),
                                     (('scan', 'clone'), ('scan_flat_20k',))]:
            with self.subTest(operations=operations, fixtures=fixtures):
                with self.assertRaisesRegex(RuntimeError, 'Select --operations scan'):
                    self.run_suite(operations=operations, fixture_names=fixtures)
        self.assertEqual(self.measured, [])

    def test_scan_resource_footer_diagnostics_fail_and_preserve_source_check(self):
        self.assertEqual(suite.native_metrics.time_diagnostics(TIME_FOOTER), [])
        for warning in (b'find: unreadable entry', b'1 unsupported time counter',
                        b'NaN peak memory footprint', b'warning: invalid byte \xff'):
            with self.subTest(warning=warning):
                combined = TIME_FOOTER + warning + b'\n'
                self.assertTrue(suite.native_metrics.time_diagnostics(combined))
                # Existing resource parsing still accepts its numeric metrics.
                self.assertEqual(suite.native_metrics.parse_time(combined)['parse_errors'], [])
        def collector(argv, **kwargs):
            result = self.collect(argv, **kwargs)
            stderr = TIME_FOOTER + b'find: unreadable entry\n' if kwargs['phase'] == 'resources' else b''
            result['stderr_b64'] = base64.b64encode(stderr).decode('ascii')
            return result
        report = self.run_suite(operations=('scan',), fixture_names=('scan_flat_20k',), collector=collector)
        self.assertFalse(report['passed'])
        self.assertTrue(report['rows'])
        self.assertTrue(all(row['source_unchanged'] for row in report['rows']))
        self.assertTrue(any(row['correctness'].get('reason') == 'Scan command emitted diagnostics'
                            for row in report['rows']))

    def test_scan_numeric_protocol_counts_links_mounts_and_specials_without_names(self):
        raw = b'100640\t9\t7\n100640\t9\t7\n40750\t0\t7\n40750\t0\t8\n120777\t99\t7\n10600\t0\t7\n'
        expected = dict(files=2, directories=2, symlinks=1, other=1, logical_bytes=18, skipped_mounts=1)
        self.assertEqual(suite.parse_scan_output('find-stat', raw, 7), expected)
        self.assertEqual(suite.parse_scan_output('stallionfs', json.dumps(expected).encode(), 7), expected)
        path_bytes = os.fsencode(self.root) + b'/newline\ninvalid-\xff'
        root = Path(os.fsdecode(path_bytes))
        argv = suite.arguments('find-stat', 'scan', self.binary, root, self.root / 'unused')
        self.assertEqual(os.fsencode(argv[3]), path_bytes)
        self.assertEqual(argv[:3], ['/usr/bin/find', '-P', '-x'])
        self.assertEqual(argv[4:], ['-mindepth', '1', '-exec', '/usr/bin/stat', '-f', '%Op%t%Dz%t%Dd', '--', '{}', '+'])
        self.assertEqual(suite.arguments('stallionfs', 'scan', self.binary, root, None),
                         [str(self.binary), '--json', 'scan', str(root)])

    def test_scan_parser_rejects_malformed_numbers_types_and_missing_counters(self):
        for raw in (b'100644\t1\t7', b'100644\tx\t7\n', b'100644\t-1\t7\n', b'180644\t1\t7\n',
                    b'0\t1\t7\n', b'100644\t1\t2147483648\n', b'100644\t9223372036854775808\t7\n',
                    b'100644\t9223372036854775807\t7\n' * 3):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                suite.parse_scan_output('find-stat', raw, 7)
        good = dict.fromkeys(suite.SCAN_FIELDS, 0)
        bad = [[], {'files': 0}, good | {'extra': 0}, good | {'files': True}, good | {'files': -1},
               good | {'logical_bytes': 1 << 64}, good | {'other': 1.5}]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                suite.parse_scan_output('stallionfs', json.dumps(value).encode(), 7)
        duplicate = b'{"files": 0,' + json.dumps(good).encode()[1:]
        with self.assertRaisesRegex(ValueError, 'Duplicate scan counter'):
            suite.parse_scan_output('stallionfs', duplicate, 7)

    def test_exact_command_mappings_and_rsync_directory_slash(self):
        directory = self.root / 'source'; directory.mkdir()
        file = self.root / 'file'; file.write_bytes(b'x')
        destination = self.root / 'destination'
        prefixes = {'cp-clone': ['/bin/cp', '-cRp'], 'cp': ['/bin/cp', '-Rp'],
                    'ditto': ['/usr/bin/ditto', '--rsrc', '--extattr', '--acl'],
                    'rsync': ['/usr/bin/rsync', '-a', '--extended-attributes']}
        for method, prefix in prefixes.items():
            for source in (directory, file):
                expected_source = str(source) + ('/' if method == 'rsync' and source == directory else '')
                self.assertEqual(suite.arguments(method, 'clone', self.binary, source, destination),
                                 prefix + [expected_source, str(destination)])
        link = self.root / 'link'; link.symlink_to('missing')
        for source in (directory, file, link):
            self.assertEqual(suite.arguments('cp', 'copy', self.binary, source, destination),
                             ['/bin/cp', '-Rp', str(source), str(destination)])
            self.assertEqual(suite.arguments('stallionfs', 'copy', self.binary, source, destination),
                             [str(self.binary), 'copy', str(source), str(destination)])
        for operation, method in (('copy', 'cp-clone'), ('copy', 'rsync'), ('move', 'cp'), ('delete', 'cp')):
            with self.subTest(operation=operation, method=method), self.assertRaisesRegex(ValueError, 'Unknown operation reference'):
                suite.arguments(method, operation, self.binary, file, destination)
        self.assertEqual(suite.arguments('move', 'move', self.binary, file, destination), ['/bin/mv', '-n', str(file), str(destination)])
        self.assertEqual(suite.arguments('delete', 'delete', self.binary, file, destination), ['/bin/rm', '-rf', str(file)])
        self.assertEqual(suite.arguments('stallionfs', 'delete', self.binary, file, destination), [str(self.binary), 'delete', '--recursive', str(file)])

    def test_jobs_argument_placement_and_unchanged_native_and_move_commands(self):
        source, destination = self.root / 'source', self.root / 'destination'
        unchanged = [(method, 'clone') for method in suite.COPY_TOOLS] + [
            ('cp', 'copy'), ('move', 'move'), ('delete', 'delete'),
            ('find-stat', 'scan'), ('stallionfs', 'move')]
        for jobs in (None, 1, 2, 3, 4):
            options = [] if jobs is None else ['--jobs', str(jobs)]
            commands = {'clone': [str(self.binary), 'clone', *options, str(source), str(destination)],
                        'copy': [str(self.binary), 'copy', *options, str(source), str(destination)],
                        'delete': [str(self.binary), 'delete', '--recursive', *options, str(source)],
                        'scan': [str(self.binary), '--json', 'scan', *options, str(source)]}
            for operation, expected in commands.items():
                with self.subTest(jobs=jobs, operation=operation):
                    self.assertEqual(suite.arguments('stallionfs', operation, self.binary, source, destination, jobs=jobs),
                                     expected)
            for method, operation in unchanged:
                with self.subTest(jobs=jobs, method=method, operation=operation):
                    self.assertEqual(suite.arguments(method, operation, self.binary, source, destination, jobs=jobs),
                                     suite.arguments(method, operation, self.binary, source, destination))

    def test_cold_purge_failure_is_attempted_once_and_never_relabelled_warm(self):
        report = self.run_suite(cache=('cold', 'warm'))
        self.assertEqual(report['cold_cache_unavailable'], 'cache purge unavailable; no further purge retries')
        self.assertEqual(self.journal.state['cold_cache_unavailable'], report['cold_cache_unavailable'])
        purges = [args for args in self.commands if args[0] == '/usr/bin/sudo']
        self.assertEqual(len(purges), 1)
        self.assertEqual(len(self.measured), 120)
        self.assertTrue(all(row['cache'] == 'warm' for row in report['rows']))
        self.assertFalse(report['passed'])
        self.assertEqual(self.exit_code, 1)
        self.assertTrue(report['unavailable'])
        self.assertTrue(report['cleanup_passed'])

    def test_uncertain_timed_command_retains_owned_fixture(self):
        def uncertain(argv, **kwargs):
            return {'argv': list(argv), 'exit_code': None, 'ok': False, 'completion_uncertain': True}
        with self.assertRaises(suite.fileops.ChildCompletionUnknown): self.run_suite(collector=uncertain)
        report = json.loads(self.output.read_text())
        self.assertEqual(report['status'], 'failed')
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertFalse(report.get('cleanup_passed', False))
        self.assertTrue(report['rows'][0]['completion_uncertain'])

    def test_interrupted_collector_receipt_and_fixture_are_retained(self):
        receipt = {'argv': ['interrupted'], 'exit_code': None, 'completion_uncertain': True, 'ok': False}
        def interrupted(*args, **kwargs): raise suite.native_metrics.ChildCompletionUnknown(receipt)
        with self.assertRaises(suite.native_metrics.ChildCompletionUnknown): self.run_suite(collector=interrupted)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertEqual(report['rows'][0]['argv'], receipt['argv'])
        self.assertFalse(report['rows'][0]['validated'])

    def test_final_report_failure_does_not_mask_interrupted_command(self):
        receipt = {'argv': ['interrupted'], 'exit_code': None, 'completion_uncertain': True, 'ok': False}
        original = suite.native_metrics.ChildCompletionUnknown(receipt)
        def interrupted(*args, **kwargs): raise original
        with mock.patch.object(JOURNAL, 'finish', side_effect=OSError('final report disk full')):
            with self.assertRaises(suite.native_metrics.ChildCompletionUnknown) as caught:
                self.run_suite(collector=interrupted)
        self.assertIs(caught.exception, original)
        self.assertFalse(self.output.exists())
        self.assertTrue(self.journal._stream.closed)
        recovered = JOURNAL.open_existing(self.output)
        try:
            self.assertTrue(Path(recovered.state['retained_fixture']).is_dir())
            self.assertEqual(list(recovered.iter_latest('rows'))[0]['argv'], receipt['argv'])
        finally:
            recovered.close()

    def test_final_report_failure_cannot_return_success(self):
        with mock.patch.object(JOURNAL, 'finish', side_effect=OSError('final report disk full')):
            with self.assertRaisesRegex(OSError, 'final report disk full'):
                self.run_suite()
        self.assertFalse(self.output.exists())
        self.assertTrue(self.journal._stream.closed)

    def test_uncertain_setup_command_retains_owned_fixture(self):
        def setup(argv, **kwargs):
            if os.fspath(argv[0]) == '/usr/bin/ditto':
                raise suite.fileops.ChildCompletionUnknown('setup completion unknown')
            return self.command(argv, **kwargs)
        with self.assertRaises(suite.fileops.ChildCompletionUnknown):
            self.run_suite(operations=('delete',), command=setup)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertFalse(report.get('cleanup_passed', False))
        self.assertEqual(self.measured, [])

    def test_setup_timeout_preserves_fixture_without_running_a_measurement(self):
        def setup(argv, **kwargs):
            if os.fspath(argv[0]) == '/usr/bin/ditto':
                raise subprocess.TimeoutExpired(argv, 1)
            return self.command(argv, **kwargs)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_suite(operations=('move',), command=setup)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertFalse(report.get('cleanup_passed', False))
        self.assertEqual(self.measured, [])

    def test_setup_timestamp_restoration_does_not_touch_symlink_referent(self):
        target = self.root/'target'; target.mkdir()
        outside = self.root/'outside'; outside.write_bytes(b'unchanged')
        link = target/'link'; link.symlink_to(outside)
        original = outside.stat()
        timestamp = 1700000000123456789
        expected = {'entries': {'link': {'kind': 'symlink', 'symlink_bytes': os.fsencode(outside).hex(),
                                        'mtime_ns': timestamp, 'device_inode': [original.st_dev, original.st_ino]}}}
        entries = dict(suite.walk_entries(None, target, ''))
        repairs = suite.restore_setup_symlink_times(target, expected, entries)
        self.assertEqual(len(repairs), 1)
        self.assertEqual(link.lstat().st_mtime_ns, timestamp)
        self.assertEqual(outside.stat().st_mtime_ns, original.st_mtime_ns)
        self.assertEqual(outside.read_bytes(), b'unchanged')
        self.assertEqual(suite.restore_setup_symlink_times(target, expected, entries), [])
        info = link.lstat()
        expected['entries']['link']['device_inode'] = [info.st_dev, info.st_ino]
        expected['entries']['link']['mtime_ns'] += 1
        with self.assertRaisesRegex(RuntimeError, 'aliases a source inode'):
            suite.restore_setup_symlink_times(target, expected, entries)
        self.assertEqual(link.lstat().st_mtime_ns, timestamp)
        link.unlink(); link.write_bytes(b'replaced')
        with self.assertRaisesRegex(RuntimeError, 'symlink changed'):
            suite.restore_setup_symlink_times(target, expected, entries)
        self.assertEqual(link.read_bytes(), b'replaced')

    def test_setup_copy_is_verified_before_move_and_delete(self):
        report = self.run_suite(operations=('move', 'delete'))
        self.assertTrue(report['passed'])
        self.assertEqual(len(report['preparation']), len(report['rows']))
        self.assertTrue(all(row['argv'][:4] == ['/usr/bin/ditto', '--rsrc', '--extattr', '--acl'] and row['validated']
                            and row['correctness']['independent_clone'] for row in report['preparation']))
        self.assertFalse(any(argv[:2] == [str(self.binary), 'clone'] for argv in self.commands))

    def test_setup_mismatch_retains_validation_and_fixture(self):
        def setup(argv, **kwargs):
            result = self.command(argv, **kwargs)
            if os.fspath(argv[0]) == '/usr/bin/ditto':
                Path(argv[-1]).write_bytes(b'changed during setup')
            return result
        with self.assertRaisesRegex(RuntimeError, 'Setup did not preserve'):
            self.run_suite(operations=('move',), command=setup)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertEqual(len(report['preparation']), 1)
        self.assertFalse(report['preparation'][0]['validated'])
        self.assertEqual(report['preparation'][0]['correctness']['differences'], ['payload or mode'])
        self.assertEqual(self.measured, [])

    def test_setup_alias_is_rejected_before_measurement(self):
        def setup(argv, **kwargs):
            if os.fspath(argv[0]) == '/usr/bin/ditto':
                os.link(argv[-2], argv[-1])
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            return self.command(argv, **kwargs)
        with self.assertRaisesRegex(RuntimeError, 'Setup did not preserve'):
            self.run_suite(operations=('delete',), command=setup)
        report = json.loads(self.output.read_text())
        self.assertFalse(report['preparation'][0]['correctness']['independent_clone'])
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertEqual(self.measured, [])

    def test_setup_source_mutation_is_rejected_before_measurement(self):
        def setup(argv, **kwargs):
            result = self.command(argv, **kwargs)
            if os.fspath(argv[0]) == '/usr/bin/ditto':
                Path(argv[-2]).write_bytes(b'changed original during setup')
            return result
        with self.assertRaisesRegex(RuntimeError, 'Setup changed the source'):
            self.run_suite(operations=('delete',), command=setup)
        report = json.loads(self.output.read_text())
        self.assertFalse(report['preparation'][0]['source_verification']['unchanged'])
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertEqual(self.measured, [])

    def test_setup_snapshot_exception_retains_fixture(self):
        snapshot = self.snapshot
        def fail_target(path, **kwargs):
            if Path(path).name == 'target': raise OSError('snapshot unavailable')
            return snapshot(path, **kwargs)
        with mock.patch.object(self, 'snapshot', side_effect=fail_target):
            with self.assertRaisesRegex(OSError, 'snapshot unavailable'):
                self.run_suite(operations=('move',))
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertEqual(report['preparation'][0]['exit_code'], 0)
        self.assertFalse(report['preparation'][0]['validated'])
        self.assertEqual(self.measured, [])

    def test_setup_failure_retains_stderr_and_fixture(self):
        def setup(argv, **kwargs):
            if os.fspath(argv[0]) == '/usr/bin/ditto':
                return subprocess.CompletedProcess(argv, 1, b'', b'setup error')
            return self.command(argv, **kwargs)
        with self.assertRaisesRegex(RuntimeError, 'Operand preparation failed'):
            self.run_suite(operations=('delete',), command=setup)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertEqual(base64.b64decode(report['preparation'][0]['stderr_b64']), b'setup error')
        self.assertEqual(self.measured, [])

    def test_failed_method_is_not_retried_for_other_references_or_runs(self):
        failed = []
        def collector(argv, **kwargs):
            if os.fspath(argv[0]) == str(self.binary):
                failed.append(list(argv))
                return {'argv': list(argv), 'exit_code': 7, 'ok': False, 'completion_uncertain': False}
            return self.collect(argv, **kwargs)
        with mock.patch.object(suite.random.Random, 'shuffle', side_effect=lambda methods: methods.reverse()):
            report = self.run_suite(copy_tools=('cp-clone', 'cp'), collector=collector)
        self.assertEqual(len(failed), 1)
        self.assertFalse(report['passed'])
        self.assertEqual(self.exit_code, 1)
        self.assertTrue(report['cleanup_passed'])
        self.assertTrue(report['unavailable'])
        self.assertEqual(self.measured, [])
        self.assertEqual(len(report['rows']), 1)
        self.assertFalse(any(item['complete'] for item in report['comparisons']))

    def test_failed_reference_stops_both_sides_but_keeps_other_references(self):
        for candidate_first in (False, True):
            with self.subTest(candidate_first=candidate_first):
                self.output = self.root / f'failed-reference-{candidate_first}.json'
                self.measured.clear()
                failures = []
                def collector(argv, **kwargs):
                    if list(argv[:2]) == ['/bin/cp', '-cRp']:
                        failures.append(list(argv))
                        return {'argv': list(argv), 'phase': kwargs['phase'], 'exit_code': 7,
                                'ok': False, 'completion_uncertain': False}
                    return self.collect(argv, **kwargs)
                def order(methods):
                    if candidate_first: methods.reverse()
                with mock.patch.object(suite.random.Random, 'shuffle', side_effect=order):
                    report = self.run_suite(copy_tools=('cp-clone', 'cp'), collector=collector)
                failed_rows = [row for row in report['rows'] if row['reference'] == 'cp-clone']
                good_rows = [row for row in report['rows'] if row['reference'] == 'cp']
                self.assertEqual(len(failures), 1)
                self.assertEqual(len(failed_rows), 2 if candidate_first else 1)
                self.assertEqual(len(good_rows), 120)
                self.assertTrue(all(row['validated'] for row in good_rows))
                self.assertFalse(report['passed'])
                self.assertEqual(self.exit_code, 1)
                self.assertTrue(report['cleanup_passed'])
                self.assertTrue(any(item.get('failed_methods') == ['cp-clone'] for item in report['unavailable']))
                for item in report['comparisons']:
                    if item['reference'] == 'cp-clone':
                        metric = item['metrics']['wall_s']
                        self.assertEqual(metric['decision'], 'insufficient_samples')
                        self.assertEqual(metric['complete_pairs'], 0)
                        self.assertTrue(metric['excluded_pairs'])

    def test_source_mutation_stops_and_retains_evidence(self):
        def collector(argv, **kwargs):
            result = self.collect(argv, **kwargs)
            Path(argv[-2]).write_bytes(b'changed source')
            return result
        with self.assertRaisesRegex(RuntimeError, 'changed.*source'):
            self.run_suite(collector=collector)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        self.assertFalse(report['rows'][0]['source_unchanged'])
        self.assertEqual(len(self.measured), 1)

    def test_post_command_snapshot_exception_retains_evidence(self):
        snapshot = self.snapshot
        cases = [('clone', 'tiny'), ('copy', 'tiny'), ('move', 'tiny'), ('delete', 'tiny'),
                 ('clone', 'destination'), ('copy', 'destination'), ('move', 'destination')]
        for operation, failed_path in cases:
            for phase, metrics in suite.native_metrics.PHASE_METRICS.items():
                for error_type in (FileNotFoundError, OSError, RuntimeError):
                    with self.subTest(operation=operation, path=failed_path, phase=phase, error=error_type):
                        self.output = self.root / f'{operation}-{failed_path}-{phase}-{error_type.__name__}.json'
                        self.measured.clear()
                        original = error_type('post-command snapshot unavailable')
                        def fail_after_command(path, **options):
                            if self.measured and Path(path).name == failed_path:
                                raise original
                            return snapshot(path, **options)
                        with mock.patch.object(self, 'snapshot', side_effect=fail_after_command), \
                                mock.patch.object(suite.native_metrics, 'PHASE_METRICS', {phase: metrics}):
                            with self.assertRaises(error_type) as caught:
                                self.run_suite(operations=(operation,))
                        self.assertIs(caught.exception, original)
                        report = json.loads(self.output.read_text())
                        self.assertEqual(report['status'], 'failed')
                        self.assertEqual(report['error'], f'{error_type.__name__}: {original}')
                        self.assertFalse(report.get('cleanup_passed', False))
                        retained = Path(report['retained_fixture'])
                        self.assertEqual((retained / 'fixtures/tiny').read_bytes(), b'tiny fixture payload')
                        self.assertEqual((retained / 'outside-sentinel').read_bytes(), b'keep outside linked trees\n')
                        if operation != 'delete':
                            self.assertEqual((retained / 'destination').read_bytes(), b'tiny fixture payload')
                        self.assertFalse((retained / 'target').exists())
                        self.assertEqual(len(self.measured), 1)
                        self.assertEqual(len(report['rows']), 1)
                        row = report['rows'][0]
                        self.assertEqual(row['argv'], self.measured[0])
                        self.assertEqual(row['phase'], phase)
                        self.assertEqual(row['exit_code'], 0)
                        self.assertEqual(row['stdout_b64'], '')
                        self.assertEqual(row['stderr_b64'], '')
                        self.assertFalse(row['validated'])
                        self.assertNotIn('source_verification', row)

    def after_fixture_comparisons(self, action):
        append = JOURNAL.append

        def inject(journal, kind, index, payload):
            result = append(journal, kind, index, payload)
            if kind == 'comparisons' and payload['phase'] == next(reversed(suite.native_metrics.PHASE_METRICS)):
                source = self.metadata_calls[-1][0]
                base = Path(journal.state['fixture_root'])
                self.assertFalse((base/'target').exists() or (base/'destination').exists())
                action(base, source)
            return result

        return mock.patch.object(JOURNAL, 'append', inject)

    def test_failed_purge_only_removes_the_validated_setup(self):
        for operation, replace in (('move', False), ('move', True), ('copy', False)):
            with self.subTest(operation=operation, replace=replace):
                self.output = self.root/f'purge-{operation}-{replace}.json'
                def purge(argv, **options):
                    if argv[0] == '/usr/bin/sudo':
                        base = self.metadata_calls[-1][0].parent.parent
                        target = base/'target'
                        if replace:
                            target.rename(base/'original-setup')
                        if replace or operation == 'copy':
                            target.mkdir()
                            (target/'marker').write_bytes(b'keep')
                    return self.command(argv, **options)

                options = dict(cache=('cold',), operations=(operation,), command=purge, extra=('--runs', '1'))
                if operation == 'move' and not replace:
                    report = self.run_suite(**options)
                    self.assertTrue(report['cleanup_passed'])
                else:
                    with self.assertRaisesRegex(RuntimeError, 'identity changed|Unexpected operation path'):
                        self.run_suite(**options)
                    report = json.loads(self.output.read_text())
                    base = Path(report['retained_fixture'])
                    self.assertEqual((base/'target/marker').read_bytes(), b'keep')
                    self.assertFalse(report.get('cleanup_passed'))
                self.assertEqual(report['unavailable'][0]['cache_receipt']['exit_code'], 1)
                self.assertFalse(report['rows'])

    def test_failed_purge_preserves_both_operands_when_sentinel_bytes_change(self):
        original = {}

        def purge(argv, **options):
            if argv[0] == '/usr/bin/sudo':
                base = self.metadata_calls[-1][0].parent.parent
                for name in ('target', 'fixtures/tiny', 'outside-sentinel'):
                    original[name] = (base/name).lstat()
                sentinel = base/'outside-sentinel'
                sentinel.write_bytes(b'X' + sentinel.read_bytes()[1:])
            return self.command(argv, **options)

        with self.assertRaisesRegex(RuntimeError, 'Fixture sentinel contents changed'):
            self.run_suite(operations=('move',), cache=('cold',), command=purge, extra=('--runs', '1'))
        report = json.loads(self.output.read_text())
        base = Path(report['retained_fixture'])
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['unavailable'][0]['cache_receipt']['exit_code'], 1)
        self.assertFalse(report['rows'])
        self.assertFalse(report.get('cleanup_passed'))
        for name in ('target', 'fixtures/tiny', 'outside-sentinel'):
            self.assertTrue(os.path.samestat(original[name], (base/name).lstat()))
        self.assertEqual((base/'target').read_bytes(), b'tiny fixture payload')
        self.assertEqual((base/'fixtures/tiny').read_bytes(), b'tiny fixture payload')
        self.assertEqual((base/'outside-sentinel').read_bytes(), b'Xeep outside linked trees\n')

    def test_failed_purge_rechecks_mounts_before_removing_setup(self):
        mounted = None
        def command(argv, **options):
            nonlocal mounted
            if argv[0] == '/usr/bin/sudo':
                mounted = self.metadata_calls[-1][0].parent.parent/'target'
            if argv[1:] == ['--json', 'volumes']:
                paths = [self.root] if mounted is None else [self.root, mounted]
                return subprocess.CompletedProcess(argv, 0, json.dumps([{'path': str(p)} for p in paths]).encode(), b'')
            return self.command(argv, **options)

        with self.assertRaisesRegex(RuntimeError, 'mounted filesystem'):
            self.run_suite(operations=('delete',), cache=('cold',), command=command, check_mounts=True)
        report = json.loads(self.output.read_text())
        self.assertEqual(mounted.read_bytes(), b'tiny fixture payload')
        self.assertFalse(report['rows'])
        self.assertFalse(report.get('cleanup_passed'))

    def test_reference_loss_preserves_row_and_continues_other_comparisons(self):
        def collect(argv, **options):
            result = self.collect(argv, **options)
            if list(argv[:2]) == ['/bin/cp', '-cRp']:
                Path(argv[-1]).write_bytes(b'wrong payload')
            return result

        report = self.run_suite(copy_tools=('cp-clone', 'cp'), collector=collect, extra=('--runs', '1'))
        losses = [row for row in report['rows'] if row['method'] == 'cp-clone']
        self.assertEqual(len(losses), 1)
        self.assertFalse(losses[0]['validated'])
        self.assertEqual(losses[0]['correctness']['differences'], ['payload or mode'])
        self.assertEqual(sum(row['reference'] == 'cp' and row['validated'] for row in report['rows']), 40)
        self.assertEqual(report['comparisons'], suite.summarize_report(report['rows'], 10))
        self.assertTrue(report['cleanup_passed'])
        self.assertFalse(report['passed'])

    def test_scan_owns_neither_operation_path(self):
        for name in ('target', 'destination'):
            with self.subTest(path=name):
                self.output = self.root/f'scan-{name}.json'
                def inject(argv, **options):
                    result = self.collect(argv, **options)
                    base = self.metadata_calls[-1][0].parent
                    (base/name).symlink_to('missing')
                    return result

                with self.assertRaisesRegex(RuntimeError, 'Unexpected operation path'):
                    self.run_suite(operations=('scan',), fixture='scan_flat_20k', collector=inject)
                report = json.loads(self.output.read_text())
                self.assertEqual(os.readlink(Path(report['retained_fixture'])/name), 'missing')
                self.assertEqual(len(report['rows']), 1)
                self.assertFalse(report.get('cleanup_passed'))

    def test_copy_cleanup_rechecks_validated_destination_and_disallows_target(self):
        for path in ('destination', 'target'):
            with self.subTest(path=path):
                self.output = self.root/f'copy-{path}.json'
                verify = self.verify_source
                def inject(expected, actual):
                    result = verify(expected, actual)
                    base = self.metadata_calls[-1][0].parent.parent
                    if path == 'destination':
                        (base/path).rename(base/'original-output')
                    (base/path).write_bytes(b'keep')
                    return result

                with mock.patch.object(self, 'verify_source', side_effect=inject), self.assertRaisesRegex(
                        RuntimeError, 'identity changed|Unexpected operation path'):
                    self.run_suite(operations=('copy',))
                report = json.loads(self.output.read_text())
                self.assertEqual(len(report['rows']), 1)
                base = Path(report['retained_fixture'])
                self.assertEqual((base/path).read_bytes(), b'keep')
                if path == 'target':
                    self.assertEqual((base/'destination').read_bytes(), b'tiny fixture payload')

    def test_output_cleanup_checks_source_owner_and_group(self):
        snapshot = self.snapshot
        for operation, field in (('copy', 'uid'), ('clone', 'gid')):
            with self.subTest(operation=operation, field=field):
                self.output = self.root/f'owner-{field}.json'
                def changed_owner(path, **options):
                    observed = snapshot(path, **options)
                    if Path(path).name == 'destination':
                        observed['entries'][''][field] += 1
                    return observed

                with mock.patch.object(self, 'snapshot', side_effect=changed_owner), self.assertRaisesRegex(
                        RuntimeError, 'Unaccounted destination entry'):
                    self.run_suite(operations=(operation,))
                report = json.loads(self.output.read_text())
                base = Path(report['retained_fixture'])
                self.assertEqual((base/'destination').read_bytes(), b'tiny fixture payload')
                self.assertEqual((base/'fixtures/tiny').read_bytes(), b'tiny fixture payload')
                self.assertFalse(report.get('cleanup_passed'))

    def test_cleanup_rejects_extra_root_entry_before_removing_any_operand(self):
        for phase in ('purge', 'sample', 'source'):
            with self.subTest(phase=phase), ExitStack() as stack:
                self.output = self.root/f'root-{phase}.json'
                def add_sibling(base, source):
                    (base/'unexpected').write_bytes(b'keep')

                def purge(argv, **options):
                    if argv[0] == '/usr/bin/sudo':
                        source = self.metadata_calls[-1][0]
                        add_sibling(source.parent.parent, source)
                    return self.command(argv, **options)

                def collect(argv, **options):
                    result = self.collect(argv, **options)
                    if phase == 'sample':
                        source = self.metadata_calls[-1][0]
                        add_sibling(source.parent.parent, source)
                    return result

                if phase == 'source':
                    stack.enter_context(self.after_fixture_comparisons(add_sibling))
                cold = phase == 'purge'
                with self.assertRaisesRegex(RuntimeError, 'Unexpected operation path'):
                    self.run_suite(operations=('move' if cold else 'copy',), cache=('cold' if cold else 'warm',),
                                   command=purge, collector=collect, extra=('--runs', '1'))
                report = json.loads(self.output.read_text())
                base = Path(report['retained_fixture'])
                self.assertEqual((base/'unexpected').read_bytes(), b'keep')
                self.assertEqual((base/'fixtures/tiny').read_bytes(), b'tiny fixture payload')
                if phase != 'source':
                    self.assertEqual((base/('target' if cold else 'destination')).read_bytes(), b'tiny fixture payload')
                self.assertFalse(report.get('cleanup_passed'))

    def test_source_cleanup_rejects_an_extra_descendant_or_wrapper_sibling(self):
        for profile in ('scan_flat_20k', 'tiny_4kib', 'installed_dependencies'):
            with self.subTest(profile=profile):
                self.output = self.root/f'extra-{profile}.json'
                def prepare(root, *, bind, **options):
                    root.mkdir()
                    bind(root)
                    config = root/'empty-user.npmrc'
                    config.touch(exist_ok=False)
                    bind(config)
                    config.rename(self.root/'created-config')
                    config.write_bytes(b'keep')
                    source = root/'node_modules'
                    source.write_bytes(b'test install')
                    bind(source)
                    return source

                def inject(base, source):
                    if profile != 'installed_dependencies':
                        folder = source/'empty' if profile == 'scan_flat_20k' else source.parent
                        (folder/'extra').write_bytes(b'keep')

                install = ('--node', 'node', '--npm', 'npm', '--npm-cache', 'cache') if profile == 'installed_dependencies' else ()
                with mock.patch.object(suite.native_fixtures, 'installed_dependencies', side_effect=prepare), \
                        self.after_fixture_comparisons(inject), self.assertRaisesRegex(RuntimeError, 'identity changed'):
                    self.run_suite(fixture=profile, operations=('scan' if profile == 'scan_flat_20k' else 'copy',),
                                   extra=('--runs', '1', *install))
                report = json.loads(self.output.read_text())
                base = Path(report['retained_fixture'])
                leaf = 'empty-user.npmrc' if profile == 'installed_dependencies' else 'extra'
                self.assertEqual([p.read_bytes() for p in base.rglob(leaf)], [b'keep'])
                if profile == 'installed_dependencies':
                    self.assertTrue((base/profile/'node_modules').exists())
                    self.assertEqual(report['metadata_preparation'][0]['status'], 'failed')
                    self.assertFalse(report['rows'])
                else:
                    self.assertTrue(self.metadata_calls[-1][0].exists())
                self.assertFalse(report.get('cleanup_passed'))

    def test_cleanup_preserves_same_bytes_sentinel_replacement_and_source(self):
        def replace(base, source):
            sentinel = base/'outside-sentinel'
            sentinel.rename(self.root/'saved-sentinel')
            sentinel.write_bytes((self.root/'saved-sentinel').read_bytes())

        with self.after_fixture_comparisons(replace), self.assertRaisesRegex(RuntimeError, 'identity changed'):
            self.run_suite(extra=('--runs', '1'))
        report = json.loads(self.output.read_text())
        self.assertIn('identity changed', report['error'])
        base = Path(report['retained_fixture'])
        self.assertEqual((base/'outside-sentinel').read_bytes(), b'keep outside linked trees\n')
        self.assertEqual((base/'fixtures/tiny').read_bytes(), b'tiny fixture payload')
        self.assertFalse(report.get('cleanup_passed'))

    def test_source_cleanup_rechecks_original_metadata_on_both_passes(self):
        walk_entries = suite.walk_entries
        changed = b'longer replacement written into the original fixture inode'
        cases = (('Darwin', 'copy', 'tiny_4kib', 'cp', 40),
                 ('Darwin', 'scan', 'scan_flat_20k', 'cp', 40),
                 ('Linux', 'clone', 'docs_5k_100mb', 'cp-clone', 20))
        for system, operation, fixture, tool, row_count in cases:
            for change in ('none', 'after comparison', 'before unlink'):
                with self.subTest(system=system, operation=operation, change=change):
                    self.output = self.root/f'{operation}-{change}.json'
                    self.measured.clear()
                    source_path = cleanup_root = snapshot_count = None
                    passes = []

                    def overwrite():
                        before = source_path.lstat()
                        source_path.write_bytes(changed)
                        after = source_path.lstat()
                        self.assertEqual(suite.entry_id(before), suite.entry_id(after))
                        self.assertEqual(before.st_nlink, after.st_nlink)
                        self.assertNotEqual(before.st_size, after.st_size)

                    def after_comparisons(base, source):
                        nonlocal source_path, cleanup_root, snapshot_count
                        self.assertIsNone(cleanup_root)
                        cleanup_root = source if source.parent == base else source.parent
                        snapshot_count = len(self.snapshot_calls)
                        source_path = source/'sparse' if operation == 'scan' else source
                        if operation == 'scan':
                            self.assertTrue(source_path.samefile(source/'hard-link'))
                            self.assertEqual(os.readlink(source/'directory-link'), 'empty')
                        if change == 'after comparison':
                            overwrite()

                    def walk(parent, name, relative, expected=None, remove=False, *args, **kwargs):
                        if cleanup_root is not None and name == cleanup_root.name and not relative:
                            passes.append(remove)
                            if change == 'before unlink' and remove:
                                overwrite()
                        return walk_entries(parent, name, relative, expected, remove, *args, **kwargs)

                    options = dict(system=system, operations=(operation,), fixture=fixture,
                                   copy_tools=(tool,), extra=('--runs', '1'))
                    with self.after_fixture_comparisons(after_comparisons), \
                            mock.patch.object(suite, 'walk_entries', side_effect=walk):
                        if change == 'none':
                            report = self.run_suite(**options)
                        else:
                            with self.assertRaisesRegex(RuntimeError, 'File changed after validation'):
                                self.run_suite(**options)
                            report = json.loads(self.output.read_text())
                    self.assertEqual(len(self.snapshot_calls), snapshot_count)
                    self.assertEqual(passes, [False] if change == 'after comparison' else [False, True])
                    self.assertEqual(len(report['rows']), row_count)
                    self.assertTrue(all(row['validated'] and row['source_unchanged'] for row in report['rows']))
                    self.assertEqual(len(report['comparisons']), 2)
                    self.assertTrue(all(comparison['complete'] for comparison in report['comparisons']))
                    if change == 'none':
                        self.assertTrue(report['passed'] and report['cleanup_passed'])
                        self.assertFalse(Path(report['fixture_root']).exists())
                        continue

                    self.assertIs(report['cleanup_passed'], False)
                    self.assertIs(report['passed'], False)
                    self.assertEqual(report['status'], 'failed')
                    self.assertEqual(report['retained_fixture'], report['fixture_root'])
                    self.assertEqual(source_path.read_bytes(), changed)
                    self.assertEqual((Path(report['retained_fixture'])/'outside-sentinel').read_bytes(),
                                     suite.SENTINEL_DATA)
                    if operation == 'scan' and change == 'after comparison':
                        self.assertEqual((source_path.parent/'hard-link').read_bytes(), changed)
                        self.assertEqual(os.readlink(source_path.parent/'directory-link'), 'empty')
                    if system == 'Linux':
                        self.assertIn('File changed after validation', report['cleanup_error'])
                        self.assertNotIn('case_performance_screens', report)
                    else:
                        self.assertIn('File changed after validation', report['error'])
                        self.assertIs(report['all_metrics_won'], False)
                        screen, = report['case_performance_screens']
                        self.assertEqual(screen['status'], 'incomplete')
                        self.assertIn('cleanup not confirmed', screen['reasons'])
                        self.assertIs(screen['correctness_qualified'], False)
                        self.assertIs(screen['any_two_metrics_won'], False)

    def test_source_cleanup_rechecks_surviving_alias_after_owned_unlink(self):
        root = self.root/'source'
        root.mkdir()
        first = root/'first'
        second = root/'second'
        first.write_bytes(b'old')
        os.utime(first, (1_700_000_000, 1_700_000_000))
        os.link(first, second)
        snapshot = SNAPSHOT(root)
        walk = suite.walk_entries
        removal = walk(None, root, '', suite.snapshot_ids(snapshot), remove=True, verified=snapshot['entries'])
        changed = None
        old_ctime = None
        real_stat = os.stat

        def before_child(parent, name, relative, *args, **kwargs):
            nonlocal changed, old_ctime
            path = root/name
            before = path.lstat()
            if before.st_nlink == 1:
                self.assertIsNone(changed)
                changed = path
                old_ctime = before.st_ctime_ns
                path.write_bytes(b'new')
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            return walk(parent, name, relative, *args, **kwargs)

        def lookup(name, *args, **kwargs):
            info = real_stat(name, *args, **kwargs)
            # Model a distinct change tick even on filesystems with a coarse clock.
            if changed is not None and name == changed.name and info.st_ctime_ns == old_ctime:
                return os.stat_result(info, {'st_mtime_ns': info.st_mtime_ns, 'st_ctime_ns': old_ctime + 1})
            return info

        with mock.patch.object(suite, 'walk_entries', side_effect=before_child), \
                mock.patch.object(os, 'stat', side_effect=lookup), \
                self.assertRaisesRegex(RuntimeError, 'File changed after validation'):
            list(removal)
        self.assertIsNotNone(changed)
        self.assertEqual(list(root.iterdir()), [changed])
        self.assertEqual(changed.read_bytes(), b'new')
        self.assertEqual(changed.stat().st_mtime_ns, snapshot['entries'][changed.name]['mtime_ns'])

    def test_source_cleanup_removes_unchanged_aliases_across_directories(self):
        root = self.root/'source'
        left, right = root/'left', root/'right'
        left.mkdir(parents=True)
        right.mkdir()
        (right/'empty').mkdir()
        outside = self.root/'outside'
        outside.write_bytes(b'keep')
        (left/'file').write_bytes(b'ordinary file')
        (left/'symlink').symlink_to(outside)
        os.mkfifo(left/'fifo')
        for entry in left.iterdir():
            alias = right/entry.name
            os.link(entry, alias, follow_symlinks=False)
            self.assertEqual(suite.entry_id(entry.lstat()), suite.entry_id(alias.lstat()))
            self.assertEqual(alias.lstat().st_nlink, 2)
        snapshot = SNAPSHOT(root, allow_special=True)
        entries = suite.snapshot_ids(snapshot)
        with mock.patch.object(os, 'open', wraps=os.open) as opened:
            removed = dict(suite.walk_entries(None, root, '', entries, remove=True,
                                              verified=snapshot['entries']))
        self.assertEqual(removed, entries)
        if not hasattr(os, 'O_PATH'):
            held = [call.args[1] for call in opened.call_args_list if call.args[0] == 'symlink']
            self.assertEqual(held, [os.O_EVTONLY | os.O_SYMLINK | os.O_NONBLOCK])
        self.assertFalse(root.exists())
        self.assertEqual(outside.read_bytes(), b'keep')

    def test_source_cleanup_rechecks_directory_times_after_listing(self):
        for has_child in (False, True):
            with self.subTest(has_child=has_child):
                root = self.root/str(has_child)
                root.mkdir()
                child = root/'evidence'
                if has_child:
                    child.write_bytes(b'keep')
                os.utime(root, (1_700_000_000, 1_700_000_000))
                snapshot = SNAPSHOT(root)
                removal = suite.walk_entries(None, root, '', suite.snapshot_ids(snapshot), remove=True,
                                             verified=snapshot['entries'])
                listdir = os.listdir
                before = root.stat()
                changed_mtime = before.st_mtime_ns - 2_000_000_000

                def change_during_listing(fd):
                    names = listdir(fd)
                    self.assertEqual(suite.entry_id(os.fstat(fd)), suite.entry_id(before))
                    os.utime(root, ns=(before.st_atime_ns, changed_mtime))
                    return names

                with mock.patch.object(os, 'listdir', side_effect=change_during_listing), \
                        self.assertRaisesRegex(RuntimeError, 'Directory changed after validation'):
                    list(removal)
                self.assertTrue(root.is_dir())
                self.assertEqual(root.stat().st_mtime_ns, changed_mtime)
                if has_child:
                    self.assertEqual(child.read_bytes(), b'keep')

    def test_source_cleanup_checks_metadata_of_wrapper_siblings(self):
        def prepare(root, *, bind, **options):
            root.mkdir()
            bind(root)
            source = root/'node_modules'
            source.write_bytes(b'test install')
            bind(source)
            config = root/'empty-user.npmrc'
            config.touch()
            bind(config)
            return source

        def change_config(base, source):
            (source.parent/'empty-user.npmrc').write_bytes(b'changed npm config')

        with mock.patch.object(suite.native_fixtures, 'installed_dependencies', side_effect=prepare), \
                self.after_fixture_comparisons(change_config), self.assertRaisesRegex(
                    RuntimeError, 'File changed after validation: empty-user.npmrc'):
            self.run_suite(fixture='installed_dependencies', operations=('copy',), extra=(
                '--runs', '1', '--node', 'node', '--npm', 'npm', '--npm-cache', 'cache'))
        report = json.loads(self.output.read_text())
        base = Path(report['retained_fixture'])
        self.assertEqual((base/'installed_dependencies'/'empty-user.npmrc').read_bytes(), b'changed npm config')
        self.assertEqual((base/'installed_dependencies'/'node_modules').read_bytes(), b'test install')
        self.assertEqual((base/'outside-sentinel').read_bytes(), suite.SENTINEL_DATA)
        self.assertIs(report['cleanup_passed'], False)

    def test_source_cleanup_reads_late_mount_inventory(self):
        for scenario in ('mounted', 'unknown', 'clear'):
            with self.subTest(scenario=scenario):
                self.output = self.root/f'cleanup-{scenario}.json'
                mountpoint = None
                observed = False

                def mark(base, source):
                    nonlocal mountpoint
                    mountpoint = source/'empty'
                    if scenario != 'clear':
                        (mountpoint/'marker').write_bytes(b'keep')

                def command(argv, **kwargs):
                    nonlocal observed
                    if argv[1:] != ['--json', 'volumes']:
                        return self.command(argv, **kwargs)
                    inventory = [{'path': str(self.root)}]
                    if mountpoint is not None and not observed:
                        observed = True  # A fallback cleanup would see a clear inventory.
                        if scenario == 'mounted':
                            inventory.append({'path': str(mountpoint)})
                        elif scenario == 'unknown':
                            inventory = []
                    return subprocess.CompletedProcess(argv, 0, json.dumps(inventory).encode(), b'')

                with self.after_fixture_comparisons(mark):
                    options = dict(operations=('scan',), fixture='scan_flat_20k', extra=('--runs', '1'),
                                   command=command, check_mounts=True)
                    if scenario == 'clear':
                        report = self.run_suite(**options)
                        self.assertTrue(report['cleanup_passed'])
                        self.assertFalse(Path(report['fixture_root']).exists())
                    else:
                        message = 'mounted filesystem' if scenario == 'mounted' else 'inventory is unavailable'
                        with self.assertRaisesRegex(RuntimeError, message):
                            self.run_suite(**options)
                        report = json.loads(self.output.read_text())
                        self.assertEqual(report['status'], 'failed')
                        self.assertEqual(report['retained_fixture'], report['fixture_root'])
                        self.assertFalse(report.get('cleanup_passed'))
                        self.assertEqual((mountpoint/'marker').read_bytes(), b'keep')
                self.assertTrue(observed)

    def test_source_cleanup_refuses_swapped_file_container_or_base(self):
        for swapped in ('source', 'container', 'base'):
            with self.subTest(swapped=swapped):
                self.output = self.root/f'replaced-{swapped}.json'
                saved = self.root/f'original-{swapped}'
                def replace(base, source):
                    original = {'source': source, 'container': source.parent, 'base': base}[swapped]
                    original.rename(saved)
                    if swapped != 'source':
                        source.parent.mkdir(mode=0o700, parents=True)
                        if swapped == 'base':
                            base.chmod(0o700)
                    if swapped == 'container':
                        # Even the expected source inode can be linked into a different container.
                        os.link(saved/source.name, source)
                    else:
                        source.write_bytes(b'replacement')
                    (source.parent/'marker').write_bytes(b'keep')

                with self.after_fixture_comparisons(replace), self.assertRaisesRegex(
                        RuntimeError, 'Fixture .*identity changed'):
                    self.run_suite(extra=('--runs', '1'))
                report = json.loads(self.output.read_text())
                base = Path(report['retained_fixture'])
                self.assertTrue(saved.exists())
                self.assertEqual((base/'fixtures'/'marker').read_bytes(), b'keep')
                self.assertTrue((base/'fixtures'/'tiny').is_file())
                self.assertFalse(report.get('cleanup_passed'))

    def test_failed_source_removal_retains_base_without_retry(self):
        unlink = os.unlink
        attempts = []
        def fail(name, **kwargs):
            if name == 'tiny':
                attempts.append(name)
                raise OSError('injected source removal failure')
            return unlink(name, **kwargs)

        with mock.patch.object(os, 'unlink', side_effect=fail), self.assertRaisesRegex(
                OSError, 'injected source removal failure'):
            self.run_suite(extra=('--runs', '1'))
        report = json.loads(self.output.read_text())
        base = Path(report['retained_fixture'])
        self.assertEqual(attempts, ['tiny'])
        self.assertEqual((base/'fixtures'/'tiny').read_bytes(), b'tiny fixture payload')
        self.assertFalse(report.get('cleanup_passed'))

    def test_deferred_linux_clone_cleanup_refuses_swapped_source(self):
        def replace(base, source):
            source.rename(self.root/'original')
            source.write_bytes(b'replacement')

        with self.after_fixture_comparisons(replace), self.assertRaisesRegex(RuntimeError, 'Fixture entry identity'):
            self.run_suite(system='Linux', operations=('clone',), copy_tools=('cp-clone',), fixture='docs_5k_100mb')
        report = json.loads(self.output.read_text())
        base = Path(report['retained_fixture'])
        self.assertEqual((self.root/'original').read_bytes(), b'tiny Linux coordinator fixture')
        self.assertEqual((base/'docs_5k_100mb').read_bytes(), b'replacement')
        self.assertFalse(report.get('cleanup_passed'))

    def test_source_replacement_at_preparation_checkpoint_precedes_metadata_writes(self):
        original_checkpoint = JOURNAL.checkpoint
        for change in ('replace', 'extra link', 'mount'):
            with self.subTest(change=change):
                self.output = self.root / f'metadata-{change}.json'
                outside = self.root / f'outside-{change}'
                changed = False

                def checkpoint(journal, state):
                    nonlocal changed
                    result = original_checkpoint(journal, state)
                    if not changed and list(journal.iter_latest('metadata_preparation')):
                        source = Path(state['fixture_root']) / 'fixtures' / 'tiny'
                        if change == 'replace':
                            outside.write_bytes(b'independent')
                            source.rename(self.root / 'original-fixture-file')
                            os.link(outside, source)
                        elif change == 'extra link':
                            os.link(source, outside)
                        changed = True
                    return result

                def command(argv, **options):
                    if argv[1:] == ['--json', 'volumes']:
                        inventory = [{'path': str(self.root)}]
                        if changed and change == 'mount':
                            inventory.append({'path': self.journal.state['fixture_root'] + '/fixtures'})
                        return subprocess.CompletedProcess(argv, 0, json.dumps(inventory).encode(), b'')
                    return self.command(argv, **options)

                enrich = mock.Mock(side_effect=AssertionError('unverified source sent for enrichment'))
                with mock.patch.object(JOURNAL, 'checkpoint', checkpoint), self.assertRaisesRegex(
                        RuntimeError, 'identity changed|Unaccounted hard link|mounted filesystem'):
                    self.run_suite(operations=('copy',), enrich=enrich, command=command, check_mounts=True)
                self.assertTrue(changed)
                enrich.assert_not_called()
                report = json.loads(self.output.read_text())
                self.assertEqual(report['metadata_preparation'][0]['status'], 'failed')
                self.assertFalse(report['rows'])
                self.assertFalse(report['passed'])
                source = Path(report['retained_fixture']) / 'fixtures' / 'tiny'
                self.assertTrue(source.exists())
                if change != 'mount':
                    self.assertTrue(outside.samefile(source))

    def test_destructive_launch_rechecks_target_after_successful_cache_preparation(self):
        for operation in ('move', 'delete'):
            for change in ('replace', 'alias', 'truncate', 'rewrite', 'clear'):
                with self.subTest(operation=operation, change=change):
                    self.output = self.root / f'{operation}-{change}.json'
                    outside = self.root / f'{operation}-{change}-outside'
                    count_at_purge = None

                    def purge(argv, **options):
                        nonlocal count_at_purge
                        if argv[0] == '/usr/bin/sudo':
                            count_at_purge = len(self.snapshot_calls)
                            target = self.metadata_calls[-1][0].parent.parent / 'target'
                            if change == 'replace':
                                target.rename(outside)
                                target.write_bytes(b'keep replacement')
                            elif change == 'alias':
                                os.link(target, outside)
                            elif change == 'truncate':
                                target.write_bytes(b'')
                            elif change == 'rewrite':
                                info = target.stat()
                                target.write_bytes(b'x' * info.st_size)
                                os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns - 2_000_000_000))
                            return subprocess.CompletedProcess(argv, 0, b'', b'')
                        return self.command(argv, **options)

                    def collect(argv, **options):
                        self.assertEqual(change, 'clear')
                        self.assertEqual(len(self.snapshot_calls), count_at_purge)
                        return self.collect(argv, **options)

                    options = dict(operations=(operation,), cache=('cold',), command=purge,
                                   collector=collect, extra=('--runs', '1'))
                    if change == 'clear':
                        report = self.run_suite(**options)
                        self.assertTrue(report['passed'] and report['cleanup_passed'])
                        self.assertEqual(len(report['rows']), 40)
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'identity changed|Unaccounted hard link|File changed'):
                            self.run_suite(**options)
                        report = json.loads(self.output.read_text())
                        target = Path(report['retained_fixture']) / 'target'
                        if change == 'replace':
                            self.assertEqual(target.read_bytes(), b'keep replacement')
                        elif change == 'truncate':
                            self.assertEqual(target.read_bytes(), b'')
                        elif change == 'rewrite':
                            self.assertEqual(target.read_bytes(), b'x' * len(b'tiny fixture payload'))
                        else:
                            self.assertTrue(target.samefile(outside))
                        self.assertFalse(report['rows'])
                        self.assertFalse(report['preparation'][-1]['validated'])
                        self.assertEqual(report['active_operation']['cache_receipt']['exit_code'], 0)

    def test_delete_refuses_nested_mount_after_successful_cache_preparation(self):
        mounted = None

        def fixtures(base, names, *, bind):
            source = base / 'tiny'
            source.mkdir()
            bind(source)
            (source / 'subdirectory').mkdir()
            bind(source / 'subdirectory')
            return {'tiny_4kib': source}

        def command(argv, **options):
            nonlocal mounted
            if argv[0] == '/usr/bin/ditto':
                shutil.copytree(argv[-2], argv[-1])
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            if argv[0] == '/usr/bin/sudo':
                mounted = self.metadata_calls[-1][0].parent / 'target' / 'subdirectory'
                self.assertTrue(mounted.is_dir())
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            if argv[1:] == ['--json', 'volumes']:
                paths = [self.root] if mounted is None else [self.root, mounted]
                return subprocess.CompletedProcess(argv, 0, json.dumps([{'path': str(p)} for p in paths]).encode(), b'')
            return self.command(argv, **options)

        collector = mock.Mock(side_effect=AssertionError('mounted target sent for deletion'))
        with mock.patch.object(self, 'fixtures', side_effect=fixtures), self.assertRaisesRegex(
                RuntimeError, 'mounted filesystem'):
            self.run_suite(operations=('delete',), cache=('cold',), command=command, collector=collector,
                           check_mounts=True, extra=('--runs', '1'))
        collector.assert_not_called()
        report = json.loads(self.output.read_text())
        self.assertFalse(report['rows'])
        self.assertFalse(report['preparation'][0]['validated'])
        self.assertTrue((Path(report['retained_fixture']) / 'target' / 'subdirectory').is_dir())

    def test_delete_rechecks_directory_and_symlink_times_before_launch(self):
        for kind in ('directory', 'symlink'):
            with self.subTest(kind=kind):
                self.output = self.root / f'delete-{kind}.json'

                def fixtures(base, names, *, bind):
                    source = base / 'tiny'
                    source.mkdir()
                    bind(source)
                    entry = source / 'child'
                    if kind == 'directory':
                        entry.mkdir()
                    else:
                        entry.symlink_to('.')
                    os.utime(entry, times=(1_700_000_000, 1_700_000_000), follow_symlinks=False)
                    bind(entry)
                    return {'tiny_4kib': source}

                def command(argv, **options):
                    if argv[0] == '/usr/bin/ditto':
                        shutil.copytree(argv[-2], argv[-1], symlinks=True)
                        return subprocess.CompletedProcess(argv, 0, b'', b'')
                    if argv[0] == '/usr/bin/sudo':
                        child = self.metadata_calls[-1][0].parent / 'target' / 'child'
                        os.utime(child, times=(1_700_000_000, 1_700_000_002), follow_symlinks=False)
                        return subprocess.CompletedProcess(argv, 0, b'', b'')
                    return self.command(argv, **options)

                collector = mock.Mock(side_effect=AssertionError('changed operand reached collection'))
                with mock.patch.object(self, 'fixtures', side_effect=fixtures), self.assertRaisesRegex(
                        RuntimeError, f'{kind.capitalize()} changed after validation: child'):
                    self.run_suite(operations=('delete',), cache=('cold',), command=command, collector=collector,
                                   extra=('--runs', '1'))
                collector.assert_not_called()
                report = json.loads(self.output.read_text())
                self.assertFalse(report['rows'])
                self.assertFalse(report['preparation'][0]['validated'])
                child = Path(report['retained_fixture']) / 'target' / 'child'
                self.assertEqual(child.lstat().st_mtime_ns, 1_700_000_002_000_000_000)

    def test_copy_cleanup_timeout_invalidates_the_persisted_row(self):
        failure = subprocess.TimeoutExpired([str(self.binary), '--json', 'volumes'], 1)

        def command(argv, **options):
            if argv[1:] == ['--json', 'volumes']:
                if self.measured:
                    raise failure
                return subprocess.CompletedProcess(argv, 0, json.dumps([{'path': str(self.root)}]).encode(), b'')
            return self.command(argv, **options)

        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            self.run_suite(operations=('copy',), command=command, check_mounts=True, extra=('--runs', '1'))
        self.assertIs(caught.exception, failure)
        report = json.loads(self.output.read_text())
        self.assertEqual(report['status'], 'failed')
        self.assertEqual((Path(report['retained_fixture']) / 'destination').read_bytes(), b'tiny fixture payload')
        row, = report['rows']
        self.assertFalse(row['validated'])
        self.assertFalse(row['correctness']['passed'])
        self.assertIn('timed out', row['correctness']['ownership_error'])
        journal = JOURNAL.open_existing(self.output)
        try:
            self.assertEqual(list(journal.iter_latest('rows')), [row])
        finally:
            journal.close()

    def test_destination_changed_after_snapshot_never_qualifies(self):
        for system, stage in (('Darwin', 'snapshot'), ('Darwin', 'last inventory'),
                              ('Linux', 'snapshot'), ('Linux', 'pool'), ('Linux', 'changed pool')):
            with self.subTest(system=system, stage=stage):
                self.measured.clear()
                self.counter_boundaries.clear()
                self.output = self.root / f'{system}-{stage}.json'
                verify = self.verify_source

                def verify_source(before, after):
                    result = verify(before, after)
                    if stage == 'snapshot':
                        Path(self.measured[-1][-1]).write_bytes(b'')
                    return result

                inventories = 0
                def command(argv, **options):
                    nonlocal inventories
                    if stage == 'last inventory' and argv[1:] == ['--json', 'volumes']:
                        if self.measured:
                            inventories += 1
                            if inventories == 2:
                                Path(self.measured[-1][-1]).write_bytes(b'')
                        return subprocess.CompletedProcess(argv, 0, json.dumps([{'path': str(self.root)}]).encode(), b'')
                    result = self.command(argv, **options)
                    if stage in ('pool', 'changed pool') and argv[0] == suite.ZPOOL and self.measured:
                        Path(self.measured[-1][-1]).write_bytes(b'')
                        if stage == 'changed pool':
                            result.stdout = result.stdout.replace(b'guid\t17\n', b'guid\t18\n')
                    return result

                with mock.patch.object(self, 'verify_source', side_effect=verify_source), self.assertRaisesRegex(
                        RuntimeError, 'File changed after validation'):
                    if system == 'Linux':
                        self.run_suite(system=system, fixture='docs_5k_100mb', operations=('clone',), command=command)
                    else:
                        self.run_suite(operations=('copy',), command=command, check_mounts=stage == 'last inventory',
                                       extra=('--runs', '1'))
                if stage == 'last inventory':
                    self.assertEqual(inventories, 2)
                if system == 'Linux':
                    expected = [(0, False), (1, True)] if stage in ('pool', 'changed pool') else [(0, False)]
                    self.assertEqual(self.counter_boundaries, expected)
                report = json.loads(self.output.read_text())
                self.assertFalse(report['passed'])
                self.assertEqual((Path(report['retained_fixture']) / 'destination').read_bytes(), b'')
                if stage == 'changed pool':
                    self.assertFalse(report['clone_pool_evidence']['corroboration']['same_pool_guid'])
                row, = report['rows']
                self.assertFalse(row['validated'])
                self.assertFalse(row['correctness']['passed'])
                self.assertIn('File changed after validation', row['correctness']['ownership_error'])
                journal = JOURNAL.open_existing(self.output)
                try:
                    self.assertEqual(list(journal.iter_latest('rows')), [row])
                finally:
                    journal.close()

    def test_copy_output_with_external_hardlink_cannot_qualify(self):
        for system, when in (('Darwin', 'during command'), ('Darwin', 'after snapshot'), ('Linux', 'after snapshot')):
            with self.subTest(system=system, when=when):
                self.measured.clear()
                self.counter_boundaries.clear()
                self.output = self.root / f'{system}-{when}.json'
                outside = self.root / f'{system}-{when}-independent'
                verify = self.verify_source

                def collect(argv, **options):
                    result = self.collect(argv, **options)
                    if when == 'during command':
                        destination = Path(argv[-1])
                        shutil.copy2(argv[-2], outside)
                        destination.unlink()
                        os.link(outside, destination)
                    return result

                def verify_source(before, after):
                    result = verify(before, after)
                    if when == 'after snapshot':
                        destination = Path(self.measured[-1][-1])
                        os.link(destination, outside)
                    return result

                with mock.patch.object(self, 'verify_source', side_effect=verify_source), self.assertRaisesRegex(
                        RuntimeError, 'Unaccounted hard link'):
                    if system == 'Linux':
                        self.run_suite(system=system, fixture='docs_5k_100mb', operations=('clone',), collector=collect)
                    else:
                        self.run_suite(operations=('copy',), collector=collect, extra=('--runs', '1'))
                if system == 'Linux':
                    self.assertEqual(self.counter_boundaries, [(0, False)])
                report = json.loads(self.output.read_text())
                self.assertFalse(report['passed'])
                row, = report['rows']
                self.assertFalse(row['validated'])
                self.assertFalse(row['correctness']['passed'])
                self.assertIn('Unaccounted hard link', row['correctness']['ownership_error'])
                self.assertTrue(row['correctness']['strict_equal'] and row['correctness']['independent_clone'])
                self.assertTrue((Path(report['retained_fixture']) / 'destination').samefile(outside))
                journal = JOURNAL.open_existing(self.output)
                try:
                    self.assertEqual(list(journal.iter_latest('rows')), [row])
                finally:
                    journal.close()

    def test_internal_hardlink_pair_is_accounted_and_cleaned(self):
        base = self.root / 'private'
        base.mkdir(mode=0o700)
        root = base / 'destination'
        root.mkdir()
        first = root / 'first'
        first.touch()
        os.link(first, root / 'second')
        snapshot = SNAPSHOT(root)
        layout = suite.snapshot_ids(snapshot)
        entries = suite.destination_manifest(snapshot, layout, set(), moved=False)
        self.assertEqual(entries['first'], entries['second'])
        self.assertEqual(dict(suite.walk_entries(None, root, '', entries)), entries)
        sentinel = base / 'outside-sentinel'
        with sentinel.open('x+b', buffering=0) as stream, mock.patch.object(suite.fileops, 'no_mounts_below'):
            stream.write(suite.SENTINEL_DATA)
            suite.check_owned(None, base, base.lstat(), {root.name: entries},
                              keep={sentinel.name: suite.entry_id(sentinel.lstat())},
                              sentinel_stream=stream, remove=True, snapshots={root.name: snapshot['entries']})
        self.assertFalse(root.exists())

    def test_invalid_destination_with_unchanged_source_is_cleaned(self):
        def collector(argv, **kwargs):
            result = self.collect(argv, **kwargs)
            Path(argv[-1]).write_bytes(b'invalid destination')
            return result
        for operation in ('clone', 'copy', 'move'):
            with self.subTest(operation=operation):
                self.output = self.root / f'invalid-destination-{operation}.json'
                self.measured.clear()
                report = self.run_suite(operations=(operation,), collector=collector)
                self.assertFalse(report['passed'])
                self.assertTrue(report['cleanup_passed'])
                self.assertNotIn('retained_fixture', report)
                self.assertEqual(len(self.measured), 1)
                self.assertEqual(len(report['rows']), 1)
                self.assertFalse(report['rows'][0]['validated'])
                self.assertTrue(report['rows'][0]['source_unchanged'])

    def test_clone_sharing_uses_post_copy_source_and_gates_only_clone_methods(self):
        for reference, outcome in ((reference, outcome) for reference in ('cp', 'cp-clone') for outcome in (False, None)):
            with self.subTest(reference=reference, outcome=outcome):
                self.output = self.root / f'sharing-{reference}-{outcome}.json'
                self.snapshot_calls.clear(); self.snapshot_options.clear()
                calls = []
                def sharing(source_after, destination):
                    calls.append((source_after, destination))
                    self.assertEqual(source_after['payload'], destination['payload'])
                    self.assertNotEqual(source_after['identity'], destination['identity'])
                    self.assertEqual(self.snapshot_options[-1], {'observe_sharing': True})
                    self.assertIs(source_after, self.snapshot_results[-1])
                    self.assertIs(destination, self.snapshot_results[-2])
                    return {'full_data_stream_sharing': outcome}
                # Reference first allows byte-copy rows to be observed before candidate failure.
                with mock.patch.object(suite.random.Random, 'shuffle', side_effect=lambda methods: None):
                    report = self.run_suite(copy_tools=(reference,), sharing=sharing)
                self.assertTrue(calls)
                self.assertFalse(report['passed'])
                byte_rows = [row for row in report['rows'] if row['method'] == 'cp']
                clone_rows = [row for row in report['rows'] if row['method'] in ('stallionfs', 'cp-clone')]
                self.assertEqual(bool(byte_rows), reference == 'cp')
                self.assertTrue(clone_rows)
                self.assertTrue(all(row['validated'] and not row['data_stream_sharing']['required'] for row in byte_rows))
                self.assertTrue(all(not row['validated'] and row['data_stream_sharing']['required'] for row in clone_rows))
                self.assertTrue(all(row['source_unchanged'] for row in report['rows']))

    def test_same_payload_source_replacement_stops_and_retains_evidence(self):
        def collector(argv, **kwargs):
            result = self.collect(argv, **kwargs)
            source = Path(argv[-2])
            before = self.snapshot(source)
            replacement = source.with_name(source.name + '-replacement')
            shutil.copy2(source, replacement)
            self.assertNotEqual(before['identity'], self.snapshot(replacement)['identity'])
            replacement.replace(source)
            self.assertTrue(self.compare(before, self.snapshot(source))['strict_equal'])
            return result
        with self.assertRaisesRegex(RuntimeError, 'changed.*source'):
            self.run_suite(collector=collector)
        report = json.loads(self.output.read_text())
        self.assertTrue(Path(report['retained_fixture']).is_dir())
        row = report['rows'][0]
        self.assertFalse(row['source_unchanged'])
        self.assertFalse(row['validated'])
        self.assertEqual(row['source_verification']['differences'], ['identity'])
        self.assertEqual(len(self.measured), 1)

    def test_uncertain_dependency_setup_preserves_partial_tree(self):
        def prepare(root, **kwargs):
            root.mkdir()
            (root/'partial-node-modules').write_bytes(b'partial installation')
            raise suite.fileops.ChildCompletionUnknown('npm completion unknown')
        with mock.patch.object(suite.native_fixtures, 'installed_dependencies', side_effect=prepare):
            with self.assertRaises(suite.fileops.ChildCompletionUnknown):
                self.run_suite(fixture='installed_dependencies', extra=(
                    '--node', str(self.root/'node'), '--npm', str(self.root/'npm-cli.js'), '--npm-cache', str(self.root)))
        report = json.loads(self.output.read_text())
        retained = Path(report['retained_fixture'])
        self.assertEqual((retained/'installed_dependencies/partial-node-modules').read_bytes(), b'partial installation')
        self.assertFalse(report.get('cleanup_passed', False))
        self.assertEqual(self.measured, [])
        self.assertEqual(report['preparation'][0]['fixture'], 'installed_dependencies')

    def test_failed_pair_cannot_become_a_statistical_win(self):
        rows = []
        for sample in range(11):
            for method in ('cp-clone', 'stallionfs'):
                row = {'run': 0, 'fixture': 'tiny_4kib', 'operation': 'clone', 'reference': 'cp-clone',
                       'cache': 'warm', 'phase': 'resources', 'method': method, 'pair_id': sample, 'ok': True, 'validated': True,
                       'completion_uncertain': False, 'wall_s': 10 if method == 'cp-clone' else 1,
                       'user_s': 1, 'system_s': 1, 'cpu_s': 2, 'rss_bytes': 16384,
                       'io_input_blocks': 0, 'io_output_blocks': 1}
                if sample == 10 and method == 'stallionfs': row['validated'] = False
                rows.append(row)
        result = suite.summarize_report(rows, 11)
        self.assertEqual(result[0]['metrics']['wall_s']['decision'], 'incomplete_pairs')
        self.assertEqual(result[0]['metrics']['wall_s']['complete_pairs'], 10)


if __name__ == '__main__': unittest.main()
