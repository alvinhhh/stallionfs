"""Check the paired report contract without running native workloads."""
import copy
import lzma
from pathlib import Path
import runpy
import tempfile
import unittest


bench = runpy.run_path(str(Path(__file__).with_name('perf') / 'image_workloads.py'))
HEAD = 'b' * 40


def sparse_samples():
    baseline = dict(wall_ns=10000000, cpu_us=9000, units=3, peak_rss=3000000,
                    allocated_delta=122880, growth=122880, reads=100000, writes=40,
                    read_bytes=5 << 30, write_bytes=128000, logical_bytes=(5 << 29) + 23,
                    source_data_bytes=8215, inventory_ns=20000, inventory_cpu_us=15,
                    inventory_read_bytes=8000, inventory_dirents=4, directory_entries=12,
                    scratch_bytes=1500, import_heap_peak=512,
                    xattr_value_peak=0, xattr_reads=0, xattr_bytes=0)
    candidate = dict(baseline, wall_ns=100000, cpu_us=90, read_bytes=200000,
                     reads=90, writes=25, import_heap_peak=256)
    return [dict(first='candidate' if i % 2 else 'reference',
                 reference=baseline.copy(), candidate=candidate.copy()) for i in range(10)]


class PairedImageResults(unittest.TestCase):
    def setUp(self):
        samples = sparse_samples()
        self.case = dict(samples=samples, summary=bench['summarize'](samples))
        self.result = dict(schema=3, suite='sparse', flags=list(bench['FLAGS']),
                           commits=dict(reference=bench['BASE'], candidate=HEAD),
                           harness_sha256=bench['harness_hashes'](), compiler='clang',
                           arch='arm64', os='15', sqlite='3', repeats=10, warmup_pairs=1,
                           corpus=dict(entries=3, files=2, database_bytes=16384, changed_pages=1,
                                       database='1'*64, revised='2'*64, tree='3'*64),
                           cases={'sparse_import': self.case})
        self.check()

    def check(self):
        bench['verify_report'](self.result, HEAD, 'sparse', 10)

    def test_pins_suite_order_and_summary(self):
        for field, replacement in (('commits', dict(self.result['commits'], candidate='3'*40)),
                                   ('harness_sha256', {}), ('repeats', 8), ('suite', 'all'), ('cases', {})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                bench['verify_report'](dict(self.result, **{field: replacement}), HEAD, 'sparse', 10)
        original = copy.deepcopy(self.case)
        self.case['samples'][7]['first'] = 'reference'
        with self.assertRaisesRegex(ValueError, 'wrong pair order'):
            self.check()
        self.case.update(original)
        self.case['summary']['wall_ns']['median_ratio'] += 1
        with self.assertRaisesRegex(ValueError, 'invalid summary'):
            self.check()

    def test_recomputing_summaries_does_not_hide_incomplete_or_excess_work(self):
        for metric, value in (('units', 2), ('writes', 0), ('read_bytes', 8 << 20),
                              ('source_data_bytes', 16384), ('inventory_dirents', 3),
                              ('scratch_bytes', 1501), ('wall_ns', True)):
            samples = sparse_samples()
            samples[2]['candidate'][metric] = value
            self.case.update(samples=samples, summary=bench['summarize'](samples))
            with self.subTest(metric=metric), self.assertRaises(ValueError):
                self.check()

    def test_verify_accounts_for_all_seed_data_even_with_matching_totals(self):
        corpus = self.result['corpus']
        db = corpus['database_bytes']
        payload = db + 2 * 4096
        good = dict(wall_ns=10000, cpu_us=9, units=payload, peak_rss=3000000,
                    allocated_delta=0, growth=0, reads=payload // 4096, writes=0,
                    read_bytes=payload, write_bytes=0)
        bench['check_row']('verify', good, corpus)
        bench['work_bounds']('verify', good, good, corpus)
        with self.assertRaisesRegex(ValueError, 'invalid sample'):
            bench['check_row']('verify', dict(good, units=db), corpus)
        short = dict(good, read_bytes=payload - 1)
        for a, b in ((short, short), (good, short), (short, good)):
            with self.assertRaisesRegex(ValueError, 'omitted seeded data'):
                bench['work_bounds']('verify', a, b, corpus)

    def test_recomputed_results_still_require_exact_attribute_passes(self):
        report = dict(self.result, suite='resource', cases={})
        fork = (64 << 20) + 23
        for name, entries in (('resource_fork', 2), ('tags', 9)):
            samples = sparse_samples()
            for pair in samples:
                for role in ('reference', 'candidate'):
                    row = pair[role]
                    del row['logical_bytes'], row['source_data_bytes']
                    row.update(units=entries, inventory_dirents=entries + 1,
                               directory_entries=3 * (entries + 1))
                    if name == 'tags':
                        row.update(xattr_reads=1536, xattr_bytes=49152, xattr_value_peak=32)
                        if role == 'candidate':
                            row.update(growth=40960, write_bytes=45056)
                    elif role == 'candidate':
                        row.update(fork_bytes=fork, xattr_reads=4104, xattr_bytes=4 * (fork + 1),
                                   xattr_value_peak=65536)
                    else:
                        row.update(fork_bytes=fork, xattr_reads=4, xattr_bytes=4 * fork,
                                   xattr_value_peak=fork)
            report['cases'][name] = dict(samples=samples, summary=bench['summarize'](samples))
        bench['verify_report'](report, HEAD, 'resource', 10)
        for name in report['cases']:
            for role in ('candidate', 'reference'):
                for metric in ('xattr_reads', 'xattr_bytes', 'xattr_value_peak'):
                    altered = copy.deepcopy(report)
                    case = altered['cases'][name]
                    case['samples'][2][role][metric] = 0
                    case['summary'] = bench['summarize'](case['samples'])
                    with self.subTest(case=name, role=role, metric=metric), \
                            self.assertRaisesRegex(ValueError, 'inconsistent attribute work'):
                        bench['verify_report'](altered, HEAD, 'resource', 10)

    def test_focused_checks_require_all_named_tests_and_clean_completion(self):
        checks = runpy.run_path(str(Path(__file__).with_name('perf') / 'image_checks.py'))
        module, methods = checks['FOCUSED']['sanitized']

        def case(name):
            test = unittest.FunctionTestCase(lambda: None)
            test.id = lambda: module + '.' + name
            return test

        selected = [case(name) for name in methods]
        for rows in (selected[:-1], selected + selected[:1], selected[1:] + [case('ImageCore.test_other')]):
            with self.assertRaises(ValueError):
                checks['select']('sanitized', unittest.TestSuite(rows))
        suite = checks['select']('sanitized', unittest.TestSuite(selected))
        result = unittest.TestResult()
        suite.run(result)
        expected = len(methods)
        self.assertTrue(checks['complete'](result, expected))
        for count in (expected - 1, expected + 1):
            self.assertFalse(checks['complete'](result, count))
        result.addSkip(selected[0], 'missing fixture')
        self.assertFalse(checks['complete'](result, expected))
        self.assertFalse(checks['complete'](unittest.TestResult(), 0))
        with self.assertRaises(ValueError):
            checks['select']('image', unittest.TestSuite(selected))

    def test_import_oracle_rejects_byte_and_identity_substitutions(self):
        fields = {'kind': 2, 'size': 3, 'mapped': [0], 'sha256': 'a'*64,
                  'xattrs': {'61': {'size': 1, 'sha256': 'b'*64}}}
        expected = {'repo/a': ((5, 1), fields), 'repo/b': ((5, 1), fields), 'repo/c': ((5, 2), fields)}
        rows = [dict(fields, inode=i) for i in (3, 3, 4)]
        compare = bench['compare_import']
        compare(expected, rows)
        for key, value in (('mapped', []), ('sha256', 'c'*64), ('xattrs', {}), ('inode', 7)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(expected, [rows[0], {**rows[1], key: value}, rows[2]])
        with self.assertRaises(ValueError):
            compare(expected, rows[:2] + [rows[0]])
        with self.assertRaises(ValueError):
            compare(expected, rows[:2])

    def test_sustained_regressions_and_isolated_outliers(self):
        for metric, value in (('wall_ns', 30000000), ('cpu_us', 5000), ('peak_rss', 9000000)):
            samples = sparse_samples()
            for i in range(9):
                samples[i]['candidate'][metric] = value
                self.case.update(samples=samples, summary=bench['summarize'](samples))
                if not i:
                    self.check()
            with self.subTest(metric=metric), self.assertRaises(ValueError):
                self.check()

    def test_canonical_report_and_single_compressed_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'result.json.xz'
            raw = bench['canonical'](self.result).encode()
            archive = lzma.compress(raw, preset=0)
            path.write_bytes(archive)
            self.assertEqual(bench['read_report'](path), self.result)
            for bad in (archive + archive, archive[:-4], lzma.compress(raw + b' ', preset=0)):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    bench['read_report'](path)
