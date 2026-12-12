"""Run the exact focused suites for a paired image workload dispatch."""
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
# Full suites use class counts so a missing method or a discovery error
# cannot turn a green run into evidence for a smaller selection.
FULL = {
    'reports': ('test_perf_image_workloads', {'PairedImageResults': 8}),
    'image': ('test_image', {'ImageCore': 53, 'ImageDiagnostics': 3}),
}
FOCUSED = {
    'routing': ('test_native_directory_clone_probe', (
        'DirectoryProbe.test_workflow_routes_each_mode_and_artifact_explicitly',
    )),
    'diagnostics': ('test_image_failure_diagnostics', (
        'WorkflowTests.test_phase_coverage_and_legacy_context_convergence',
        'WorkflowTests.test_sanitizer_process_requires_own_admission_both_modes_and_full_results',
    )),
    'workflow': ('test_ci_build', (
        'Routing.test_workflow_manual_modes_remain_disjoint_and_matrix_gate_stays_required',
        'FetchPhases.test_workflow_fetch_budget_artifacts_and_sanitizer_coverage',
        'WorkflowContractRegression.test_sanitizer_assertion_messages_are_rejected_before_execution',
        'WorkflowContractRegression.test_every_consumer_invocation_requires_the_owned_interpreter',
        'WorkflowContractRegression.test_named_extraction_refuses_ambiguity_and_stops_at_anonymous_steps',
        'WorkflowContractRegression.test_contract_mutations_fail_the_specific_obligation',
        'WorkflowContractRegression.test_actual_sanitizer_count_and_exit_guard_truth_table',
    )),
    'import': ('test_cli', (
        'NativeImageCLI.test_native_import_large_resource_fork',
        'NativeImageCLI.test_native_import_diagnostic_failure_receipts',
    )),
    'fskit': ('test_fskit', (
        'FSKitInterfaces.test_contextual_and_legacy_callbacks_and_production_builds',
    )),
    'sanitized': ('test_image', (
        'ImageCore.test_commit_cache_storage_reuse_invalidation_growth_and_integrity',
        'ImageCore.test_inventory_sorted_runs_order_errors_and_import_work_bounds',
        'ImageCore.test_range_reads_span_sparse_leaves_and_stop_before_corrupt_bytes',
        'ImageCore.test_authenticated_rewrite_preserves_times_snapshots_holes_and_pins',
        'ImageCore.test_live_inode_pins_detached_batches_replacement_and_faults',
        'ImageCore.test_xattr_exact_binary_values_names_ranges_and_enumeration',
        'ImageCore.test_xattr_full_semantics_dense_contexts_budgets_and_target_memo',
    )),
}


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


def select(group, discovered):
    module, expected = (FULL | FOCUSED)[group]
    tests = {}
    counts = {}
    for item in cases(discovered):
        name = item.id()
        if not name.startswith(module + '.') or name in tests:
            raise ValueError(f'unexpected or duplicate test {name}')
        tests[name] = item
        cls = name.split('.')[1]
        counts[cls] = counts.get(cls, 0) + 1
    if group in FULL:
        if counts != expected:
            raise ValueError(f'{group} expected {expected}, found {counts}')
        return unittest.TestSuite(tests.values())
    names = [module + '.' + name for name in expected]
    missing = set(names) - tests.keys()
    if missing or len(set(names)) != len(names):
        raise ValueError(f'{group} missing or repeated selectors, absent {sorted(missing)}')
    return unittest.TestSuite(tests[name] for name in names)


def complete(result, count):
    return (count > 0 and result.testsRun == count and result.wasSuccessful()
            and not result.skipped and not result.expectedFailures)


if __name__ == '__main__':
    group, = sys.argv[1:]
    module = (FULL | FOCUSED)[group][0]
    loader = unittest.TestLoader()
    suite = select(group, loader.discover(str(TESTS), pattern=module + '.py'))
    if loader.errors:
        raise SystemExit('\n'.join(loader.errors))
    expected_count = suite.countTestCases()
    if not complete(unittest.TextTestRunner(verbosity=2).run(suite), expected_count):
        raise SystemExit(f'{group} required {expected_count} completed passing tests')
