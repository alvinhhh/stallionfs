"""Owned catalog operations and recoverable, protected native directory moves."""
from __future__ import annotations

import contextlib
import copy
import errno
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import time

from . import _native, core
from .lifecycle import entry_exists, identity, finite_time, STALE_SECONDS

CATALOG = ('native-snapshot', 'native-restore', 'native-catalog-observe')
MOVES = ('native-retire', 'native-return')
ACTIONS = CATALOG + MOVES


# One owner spans normal withdrawal, one catalog transaction, and remount.
COMPOUND = ('native-mounted-snapshot', 'native-mounted-restore')
PHASES = ('prepared', 'unmount-attempted', 'offline', 'bridge-attempted',
          'committed', 'remount-attempted', 'final-verified')
MOUNT_KEYS = ('path', 'filesystem', 'owner', 'flags', 'fsid')


def _operation_command(record, action, *arguments):
    # Installed targets are canonical <root>/workspaces/<workspace> paths.
    directory = Path(record['target']['directory'])
    if not directory.is_absolute() or directory.name != record['workspace'] or directory.parent.name != 'workspaces':
        raise core.StallionError('Operation workspace binding is malformed')
    return shlex.join(['sfs', '--root', str(directory.parent.parent), action, record['workspace'], *arguments])


def pending_message(record):
    try:
        command = _operation_command(record, 'snapshots', '--operation', record['id'])
    except (KeyError, TypeError, ValueError, core.StallionError):
        return 'Native operation is retained; its workspace binding is malformed.'
    return f"Operation {record['id']} is retained. Inspect it with {command}; use its matching --continue command."


def validate_compound(workspace, record, transaction=None):
    """Validate intent/phase structure separately from terminal child evidence."""
    def bad():
        raise core.StallionError('Malformed mounted recovery intent; retained unchanged')
    if (not isinstance(record, dict) or record.get('workspace') != workspace
            or record.get('operation') not in COMPOUND
            or not isinstance(record.get('id'), str) or not re.fullmatch('[0-9a-f]{32}', record['id'])
            or record.get('phase') not in PHASES
            or record.get('outcome') not in ('prepared', 'incomplete', 'complete')
            or type(record.get('originally_mounted')) is not bool
            or type(record.get('bridge_attempted')) is not bool
            or type(record.get('bridge_returned')) is not bool
            or type(record.get('child_pending')) is not bool
            or not isinstance(record.get('helpers'), list)
            or not isinstance(record.get('profile'), str)
            or record.get('profile') not in _native.PROFILES
            or not isinstance(record.get('host'), str)):
        bad()
    core.native_target({'ownership': 'external-reference', 'native_image': record.get('target')})
    core.Store._native_name(record.get('name'))
    if record['operation'] == 'native-mounted-restore':
        core.Store._native_name(record.get('recovery_name'))
    if record['originally_mounted'] and not isinstance(record.get('accepted_mount'), dict):
        bad()
    if (record['phase'] in ('prepared', 'unmount-attempted', 'offline')) == record['bridge_attempted']:
        bad()
    if record['bridge_returned'] and not record['bridge_attempted']:
        bad()
    if record['phase'] in ('committed', 'remount-attempted', 'final-verified'):
        if not _confirmed_bridge(record) or record.get('committed_anchor') != anchor(record['native_image_result']['receipt']):
            bad()
    # Helpers are flat, owned by this operation, and belong to one ordered
    # qualification + lifecycle attempt. No nested owners can finish the journal.
    groups = {}
    for kind in ('unmount', 'remount'):
        attempts = record.get(kind + '_attempts')
        if not isinstance(attempts, list): bad()
        for index, attempt in enumerate(attempts):
            if not isinstance(attempt, dict) or type(attempt.get('launched')) is not bool: bad()
            groups[(kind, index)] = len(groups)
    previous = -1
    labels = {}
    for helper in record['helpers']:
        if not isinstance(helper, dict): bad()
        group = (helper.get('stage'), helper.get('attempt'))
        if group[0] not in ('unmount', 'remount') or type(group[1]) is not int or group not in groups: bad()
        position = groups[group]
        if position < previous: bad()
        previous = position
        sequence = labels.setdefault(group, [])
        sequence.append(helper.get('label'))
        expected = ['verify-package', 'discover', 'unmount' if group[0] == 'unmount' else 'mount']
        if sequence != expected[:len(sequence)]: bad()
        if sequence[-1] == expected[-1] and not record[group[0] + '_attempts'][group[1]]['launched']: bad()
    if record['unmount_attempts'] and not record['originally_mounted']: bad()
    if record['remount_attempts'] and (not record['originally_mounted'] or not _confirmed_bridge(record)): bad()
    if record['phase'] == 'unmount-attempted' and not any(item['launched'] for item in record['unmount_attempts']): bad()
    if record['phase'] == 'remount-attempted' and (not record['remount_attempts'] or not record['remount_attempts'][-1]['launched']): bad()
    if record['phase'] == 'offline' and not _native._consumed(record.get('offline_admission'), record['target']): bad()
    if record['phase'] == 'final-verified' and (not isinstance(record.get('final_evidence'), dict)
            or 'observation' not in record['final_evidence']): bad()
    host = Path(record['host'])
    command_paths = {
        'verify-package': ['/usr/bin/codesign', '--verify', '--deep', '--strict', str(host.parent.parent.parent)],
        'discover': [str(host), '--discover-json'],
        'unmount': ['/sbin/umount', str(Path(record['target']['directory']) / 'volume')],
        'mount': ['/sbin/mount', '-F', '-t', _native.PROFILES[record['profile']]['type'],
                  record['target']['directory'], str(Path(record['target']['directory']) / 'volume')]}
    # Older journals retain the command actually issued, without explicit FSKit
    # routing. Admit only that exact spelling; new dispatch always uses -F.
    legacy_mount = command_paths['mount'][:1] + command_paths['mount'][2:]
    for helper in record['helpers']:
        if helper.get('label') == 'mount' and 'argv' in helper:
            from ._native_activation import validate_helper
            try:
                validate_helper(record, helper, _native.PROFILES[record['profile']]['type'], Path(record['target']['directory']),
                                transaction, record['remount_attempts'][helper['attempt']].get('guard'),
                                attempt=record['remount_attempts'][helper['attempt']])
            except core.StallionError:
                bad()
            continue
        if 'argv' in helper and helper['argv'] != command_paths[helper['label']]:
            if helper['label'] == 'mount' and helper['argv'] == legacy_mount: continue
            if helper['label'] != 'verify-package' or helper['argv'] != _native.package_argv(host): bad()
    if record['outcome'] == 'complete' and record['phase'] != 'final-verified': bad()
    if record['originally_mounted']:
        _mount_publication_lineage(record)


def _confirmed_bridge(record):
    result = record.get('native_image_result')
    target = record['target']
    if (record.get('bridge_returned') is not True or not isinstance(result, dict)
            or result.get('ok') is not True or result.get('committed') is not True
            or result.get('commit_attempted') is not True or result.get('outcome') != 'committed'
            or result.get('close_attempted') is not True or result.get('guard_close_errno') != 0
            or result.get('path_errno') != 0 or result.get('interrupted') is not False
            or result.get('deadline_expired') is not False
            or result.get('operation') != ('snapshot' if record['operation'] == COMPOUND[0] else 'restore')
            or result.get('snapshot') != record['name']):
        return False
    if record['operation'] == COMPOUND[1] and result.get('recovery') != record['recovery_name']: return False
    receipt, closed = result.get('receipt'), result.get('close_receipt')
    if not isinstance(receipt, dict) or not isinstance(closed, dict): return False
    if not _valid_anchor({key: receipt.get(key) for key in ('generation', 'root_digest', 'committed_end')}): return False
    # The bridge consumes its handle whenever close_attempted is true. Normal
    # bridge receipts have no guard-only core_consumed/parent_close_errno fields.
    return all(value.get('status') == 0 and value.get('poisoned') is False
               and value.get('transaction_active') is False
               and [value.get('device'), value.get('inode')] == target['file']
               and value.get('uuid') == target['uuid']
               and all(value.get(key) == receipt[key] for key in ('generation', 'root_digest', 'committed_end'))
               for value in (receipt, closed))


def _mounts_only_at(store, path):
    from . import _scan
    allowed = str(path / 'volume')
    if any(Path(row['path']).is_relative_to(path) and row['path'] != allowed for row in _scan.mounts()):
        raise core.StallionError('Workspace has another mounted path; no lifecycle command was started')


def _matching_mount(store, path, metadata, target, *, expected=None):
    _mounts_only_at(store, path)
    profile = metadata['controller_profile']
    row = _native.observe(path / 'volume', profile)
    state_path = path / 'native-mount.json'
    state = core.read_json(state_path) if state_path.exists() else {}
    accepted = state if expected is None else expected
    if (row is None or state != accepted or accepted.get('state') != 'mounted'
            or accepted.get('target') != target
            or accepted.get('profile', profile) != profile
            or not isinstance(accepted.get('observation'), dict)
            or accepted['observation'].get('filesystem') != _native.PROFILES[profile]['type']
            or any(accepted['observation'].get(key) != row[key] for key in MOUNT_KEYS)):
        raise core.StallionError('Accepted native mount does not match the current target, profile or observation; no unmount was started')
    return state, row


def _read_compound(store, path, operation_id):
    core.identifier(operation_id, 32)
    journal = store.root / 'journals' / (path.name + '.json')
    if journal.exists():
        record = core.read_json(journal)
        if record.get('id') != operation_id:
            raise core.StallionError('A different operation owns this workspace; retained unchanged')
    else:
        record = core.read_json(path / 'native-operations' / operation_id / 'record.json')
        if record.get('outcome') != 'complete':
            raise core.StallionError('Incomplete operation has no matching journal; retained unchanged')
    core.native_target({'ownership': 'external-reference', 'native_image': record.get('target')})
    if (record.get('id') != operation_id or record.get('workspace') != path.name
            or record.get('operation') not in COMPOUND or record.get('phase') not in PHASES
            or record['target']['directory'] != str(path) or record['target']['component'] != 'image.sfs'):
        raise core.StallionError('Operation identity or workspace path changed; retained unchanged')
    return record, journal.exists()


def _load_compound(store, path, operation_id):
    record, pending = _read_compound(store, path, operation_id)
    validate_compound(path.name, record, core.read_json(path / 'meta.json').get('transaction'))
    return record, pending


def _terminal(record):
    _native.check_helpers(record, {'verify-package', 'discover', 'mount', 'unmount'})


def compound_summary(record):
    """Summarize historical dispositions without promoting attached receipts."""
    try:
        committed = _confirmed_bridge(record)
    except (KeyError, TypeError, ValueError):
        committed = False
    mutation = 'committed' if committed else 'incomplete' if record.get('bridge_attempted') else 'not-started'
    if committed:
        message = 'Snapshot committed.' if record['operation'] == COMPOUND[0] else (
            'Rollback committed. Recovery snapshot: ' + record['recovery_name'] + '.')
    elif mutation == 'incomplete':
        message = 'Snapshot/rollback outcome is incomplete. Do not repeat it.'
    else:
        message = 'Snapshot/rollback has not started.'
    mount = 'not-requested'
    if record.get('originally_mounted'):
        mount = 'not-attempted'
        attempts = record.get('remount_attempts', [])
        if attempts and attempts[-1].get('launched'):
            attempt = attempts[-1]
            helpers = [item for item in record.get('helpers', [])
                       if item.get('stage') == 'remount' and item.get('attempt') == len(attempts) - 1
                       and item.get('label') == 'mount']
            terminal = _terminal_attempt(record, 'remount')
            response = attempt.get('response')
            if terminal and helpers[0]['outcome'] == 'not-launched':
                mount = 'not-launched'
            elif (terminal and isinstance(response, dict) and type(response.get('returncode')) is int
                    and response['returncode'] != 0):
                mount = 'failed'
            elif (record.get('phase') == 'final-verified' and isinstance(record.get('final_evidence'), dict)
                  and _mount_completion_evidence(record, record['final_evidence'].get('observation'))):
                mount = 'verified'
            else:
                mount = 'unknown'
        if committed:
            messages = {'not-attempted': 'Remount was not attempted.',
                        'not-launched': 'Remount was not launched.',
                        'failed': 'Remount command failed; current mount state is separate.',
                        'unknown': 'Mount completion is unknown. Do not repeat snapshot/rollback.',
                        'verified': 'Remount was verified.'}
            message += ' ' + messages[mount]
            if mount == 'verified' and attempts[-1].get('response') is None:
                message += ' Its command response remains unknown.'
    elif committed:
        message += ' No remount was requested.'
    return {'mutation': mutation, 'mount': mount, 'message': message}


def format_compound_status(status):
    lines = [status['message']]
    if status.get('current_mount_matches_completion') is False:
        lines.append('Historical completion is unchanged; the current mount differs from the recorded final state.')
    if status.get('current_observation_error'):
        lines.append('Current mount observation failed: ' + status['current_observation_error'])
    if status.get('next_action'):
        lines.append(status['next_action'])
    if status.get('recovery'):
        lines.append(status['recovery'] + ' Path: ' + status['path'])
    return '\n'.join(lines)


def compound_status(store, path, metadata, operation_id):
    record, pending = _read_compound(store, path, operation_id)
    status = {'workspace': path.name, 'operation': operation_id, 'phase': record['phase'],
              'pending': pending, 'path': str(path / 'volume'), 'native_operation': record, 'next_action': None}
    try:
        _terminal(record)
    except core.StallionError:
        status['message'] = (f'Operation {operation_id} still has unresolved process ownership. '
                             'Keep its controller running; no continuation was started.')
        return status
    try:
        validate_compound(path.name, record, metadata.get('transaction'))
    except core.StallionError:
        # Report the retained owner without interpreting contradictory history
        # as completion, continuation authority, or a reason to inspect backing.
        status['message'] = 'Operation evidence is inconsistent; retained unchanged. No continuation is available.'
        status['validation_failed'] = True
        return status
    phase = record['phase']
    messages = {
        'prepared': 'Snapshot/rollback has not started.',
        'unmount-attempted': 'Unmount result is unknown; no snapshot/rollback was started.',
        'offline': 'Current backing admission succeeded; snapshot/rollback has not started.',
        'bridge-attempted': 'Snapshot/rollback outcome is incomplete. Do not repeat it.',
        'committed': 'Snapshot/rollback committed. Remount is separate.',
        'remount-attempted': 'Mount completion is unknown. Do not repeat snapshot/rollback.',
        'final-verified': 'Snapshot/rollback final state was verified.'}
    status['disposition'] = compound_summary(record)
    status['message'] = (status['disposition']['message']
                         if phase in ('committed', 'remount-attempted', 'final-verified')
                         or (phase == 'bridge-attempted' and _confirmed_bridge(record)) else messages[phase])
    if (phase != 'bridge-attempted' or _confirmed_bridge(record)) and pending:
        action = 'snapshot' if record['operation'] == COMPOUND[0] else 'rollback'
        arguments = (['--name=' + record['name'], '--quiescent', '--continue', operation_id] if action == 'snapshot'
                     else ['--quiescent', '--continue', operation_id, '--', record['name']])
        status['next_action'] = _operation_command(record, action, *arguments)
    try:
        target = ready(store, path, metadata)
        if target != record['target'] or metadata['controller_profile'] != record['profile'] or metadata['native_host'] != record['host']:
            raise core.StallionError('Current backing or controller identity has changed')
        _mounts_only_at(store, path)
        row = _native.observe(path / 'volume', record['profile'])
        status['current_observation'] = row
        if pending and phase == 'prepared':
            if row is None:
                _prepared_absent(record)
                with _native.resource_binding(path, target, record):
                    absent(store, path)
                status['message'] += ' Currently absent; continuation requires fresh exclusive backing admission.'
            elif record['originally_mounted']:
                _matching_mount(store, path, metadata, target, expected=record['accepted_mount'])
            else:
                status['next_action'] = None
        if pending and phase == 'unmount-attempted' and row is not None:
            try:
                _matching_mount(store, path, metadata, target, expected=record['accepted_mount'])
                status['next_action'] = _operation_command(record, 'unmount', '--continue', operation_id)
            except (core.StallionError, OSError):
                status['next_action'] = None
        if pending and phase == 'remount-attempted' and row is not None and not _mount_completion_evidence(record, row):
            status['next_action'] = None
            status['recovery'] = 'Check the displayed path and arrange normal withdrawal separately before continuing.'
        if phase == 'final-verified':
            expected = record['final_evidence']['observation']
            status['current_mount_matches_completion'] = row == expected
            if pending and record['originally_mounted'] and row is None:
                _historical_final_attempt(record)
                with _native.resource_binding(path, target, record):
                    absent(store, path)
                status['message'] += ' Previously verified; currently absent. Continuation requires a fresh qualified remount and exclusive check of the committed anchor.'
            elif row != expected:
                status['next_action'] = None
    except (core.StallionError, OSError, KeyError) as error:
        status['current_observation_error'] = str(error)
        status['next_action'] = None
    return status


def _attempt(operation, kind):
    attempts = operation.record[kind + '_attempts']
    attempt = {'launched': False, 'response': None}
    if kind == 'remount': attempt['activation_protocol'] = 1
    attempts.append(attempt)
    operation.command_context = {'stage': kind, 'attempt': len(attempts) - 1}
    operation.persist()
    return attempt


def _qualified(operation, metadata, attempt):
    filesystem = _native.qualify(operation, metadata)
    if filesystem != _native.PROFILES[operation.record['profile']]['type']:
        raise core.StallionError('Qualified filesystem profile changed')
    attempt['qualified'] = {'profile': operation.record['profile'], 'filesystem': filesystem,
                            'host': operation.record['host'], 'discovery': operation.record.get('discovery')}
    operation.persist()
    return filesystem


def _unmount_compound(store, path, metadata, operation):
    record, target = operation.record, operation.record['target']
    attempt = _attempt(operation, 'unmount')
    _qualified(operation, metadata, attempt)
    with _native.resource_binding(path, target, record) as check:
        _, row = _matching_mount(store, path, metadata, target, expected=record['accepted_mount'])
        attempt['before'] = row
        if 'ordinary_interval' in record['accepted_mount']:
            from ._native_interval import check_input
            value = record['accepted_mount']['ordinary_interval']
            check_input(store, path, metadata, target, row, value, owner=record['id'])
            attempt['ordinary_interval'] = value
        record['phase'] = 'unmount-attempted'
        attempt['launched'] = True
        operation.persist()
        result = operation.command('unmount', ['/sbin/umount', str(path / 'volume')])
        attempt['response'] = {'returncode': result['returncode'], 'outcome': result['outcome']}
        operation.persist()
        if result['returncode'] != 0:
            raise core.StallionError('Normal unmount failed; no snapshot/rollback was started')
        _native._observe_until(path / 'volume', record['profile'], False)
        check()
        _offline_admission(store, path, operation)


def _offline_admission(store, path, operation):
    record, target = operation.record, operation.record['target']
    with _native.resource_binding(path, target, record) as check:
        absent(store, path)
        receipt = _native.guarded(target)
        if not _native._consumed(receipt, target):
            raise core.StallionError('Native backing admission or consumed close is incomplete')
        absent(store, path)
        check()
        if record['unmount_attempts'] and 'ordinary_interval' in record['unmount_attempts'][-1]:
            attempt = record['unmount_attempts'][-1]
            if not _terminal_attempt(record, 'unmount'):
                raise core.StallionError('Input interval unmount is not terminal')
            close = {'version': 1, 'ordinary_interval': attempt['ordinary_interval'],
                     'attempt': len(record['unmount_attempts']) - 1, 'before': attempt['before'],
                     'observed_mount': None, 'guard': receipt}
            from ._native_binding import _same_evidence
            if 'input_interval_close' in attempt and not _same_evidence(attempt['input_interval_close'], close):
                raise core.StallionError('Input interval close changed')
            attempt['input_interval_close'] = close
        record['offline_admission'] = receipt
        record['phase'] = 'offline'
        operation.persist()
        _native._persist(path / 'native-mount.json', {'state': 'absent', 'target': target,
            'operation': record['id'], 'current_guard': receipt})


def _prepared_absent(record):
    if (record['phase'] != 'prepared' or record['bridge_attempted'] or record['bridge_returned']
            or 'native_image_result' in record
            or any(attempt['launched'] for kind in ('unmount', 'remount')
                   for attempt in record[kind + '_attempts'])):
        raise core.StallionError('Prepared absence requires an operation with no launched lifecycle or catalog attempt')


def _terminal_attempt(record, kind, index=None):
    attempts = record[kind + '_attempts']
    if index is None: index = len(attempts) - 1
    if not 0 <= index < len(attempts) or not attempts[index]['launched']: return False
    label = 'unmount' if kind == 'unmount' else 'mount'
    helpers = [item for item in record['helpers'] if item.get('stage') == kind
               and item.get('attempt') == index and item.get('label') == label]
    if len(helpers) != 1: return False
    # check_helpers validates both reaped execution and the executor's
    # affirmative no-child disposition. Neither permits stored-PID cleanup.
    try:
        _native.check_helpers({'child_pending': False, 'helpers': helpers}, {label})
    except core.StallionError:
        return False
    return helpers[0]['reaped'] is True or helpers[0]['outcome'] == 'not-launched'


def _anchor_guard(operation):
    record = operation.record
    try:
        receipt = _native.guarded(record['target'], expected_anchor=record['committed_anchor'])
    except BaseException as error:
        # No fresh observation can replace the original committed anchor.
        if isinstance(error, OSError) and error.errno == errno.ESTALE:
            raise _native.failure('Snapshot/rollback committed, but the current image has changed. Remount was not attempted.', record) from error
        raise
    if not _native._consumed(receipt, record['target'], record['committed_anchor']):
        raise _native.failure('Snapshot/rollback committed, but the current image has changed. Remount was not attempted.', record)
    return receipt


def _remount_compound(store, path, metadata, operation):
    record, target = operation.record, operation.record['target']
    record['phase'] = 'committed'
    attempt = _attempt(operation, 'remount')
    filesystem = _qualified(operation, metadata, attempt)
    with _native.resource_binding(path, target, record) as check:
        absent(store, path)
        attempt['guard'] = _anchor_guard(operation)
        operation.persist()
        absent(store, path)
        check()
        record['phase'] = 'remount-attempted'
        attempt['launched'] = True
        operation.persist()
        from ._native_activation import mount
        result = mount(operation, metadata, filesystem, attempt['guard'])
        attempt['response'] = {'returncode': result['returncode'], 'outcome': result['outcome']}
        operation.persist()
        if result['returncode'] != 0:
            raise core.StallionError('Snapshot/rollback committed; remount failed. Inspect the retained operation')
        row = _native._observe_until(path / 'volume', record['profile'], True)
        _mounts_only_at(store, path)
        check()
        repo = _native._usable(store, path, metadata)
        # Only this same operation can record qualified observation + usability.
        attempt['evidence'] = {'observation': row, 'repo': repo, 'usable': True}
        operation.persist()
        _native._persist(path / 'native-mount.json', {'state': 'mounted', 'target': target,
            'profile': record['profile'], 'observation': row, 'operation': record['id']})
    return row


def _mount_completion_evidence(record, row, index=None, *, helpers=None):
    """A successful publishing attempt, not merely a terminal owned child."""
    from ._native_binding import _same_evidence, _pair_guard, _chain_observation
    if index is None: index = len(record['remount_attempts']) - 1
    if not 0 <= index < len(record['remount_attempts']): return False
    attempt = record['remount_attempts'][index]
    if helpers is None:
        helpers = [h for h in record['helpers'] if h.get('stage') == 'remount'
                   and type(h.get('attempt')) is int and h['attempt'] == index]
    if (attempt.get('launched') is not True
            or [h.get('label') for h in helpers] != ['verify-package', 'discover', 'mount']
            or any(h.get('outcome') != 'success' or type(h.get('returncode')) is not int
                   or h['returncode'] != 0 for h in helpers)
            or 'response' not in attempt
            or attempt['response'] is not None and not _same_evidence(
                attempt['response'], {'outcome': 'success', 'returncode': 0})):
        return False
    # Retained legacy attempts may lose the response summary after durable
    # usability evidence. The owned mount helper above must still record exact
    # success; a present summary cannot contradict it. Never rewrite the loss.
    try:
        _native.check_helpers({'child_pending': record.get('child_pending'),
                               'protocol': record.get('protocol'), 'helpers': helpers},
                              {'verify-package', 'discover', 'mount'})
        _pair_guard(attempt.get('guard'), record['target'])
        if _chain_observation(row, Path(record['target']['directory']),
                              {'controller_profile': record['profile']}) is None:
            return False
    except core.StallionError:
        return False
    evidence, qualified = attempt.get('evidence'), attempt.get('qualified')
    return (isinstance(evidence, dict) and evidence.get('usable') is True
            and evidence.get('repo') == str(Path(record['target']['directory']) / 'volume/repo')
            and _same_evidence(evidence.get('observation'), row)
            and isinstance(qualified, dict) and qualified.get('profile') == record['profile']
            and qualified.get('host') == record['host']
            and qualified.get('filesystem') == _native.PROFILES[record['profile']]['type']
            and _native._consumed(attempt.get('guard'), record['target'], record['committed_anchor']))


def _mount_publication_lineage(record):
    """Validate asserted successes in one pass, preserving failed attempts."""
    from ._native_binding import _same_evidence
    def bad():
        raise core.StallionError('Compound mount publication evidence is inconsistent')
    attempts = record['remount_attempts']
    groups = {}
    for helper in record['helpers']:
        if helper.get('stage') == 'remount' and type(helper.get('attempt')) is int:
            groups.setdefault(helper['attempt'], []).append(helper)
    latest_saved = None
    for index, attempt in enumerate(attempts):
        evidence = attempt.get('evidence')
        if 'evidence' in attempt or 'final_evidence' in attempt:
            if (type(evidence) is not dict or not _mount_completion_evidence(
                    record, evidence.get('observation'), index, helpers=groups.get(index, []))):
                bad()
        if 'final_evidence' in attempt:
            if not _same_evidence(attempt['final_evidence'], {'observation': evidence['observation']}):
                bad()
            latest_saved = index
    if record['phase'] == 'final-verified':
        if (not attempts or not _mount_completion_evidence(record,
                record['final_evidence']['observation'], helpers=groups.get(len(attempts) - 1, []))):
            bad()
    elif 'final_evidence' in record:
        if (latest_saved is None or record['phase'] not in ('committed', 'remount-attempted')
                or not _same_evidence(record['final_evidence'], attempts[latest_saved]['final_evidence'])):
            bad()
    return latest_saved, groups


def _mounted_marker_evidence(record, row):
    """Match a validated publication from this exact owner's attempt history.

    A retained marker describes its producer, not the current namespace. A
    later failed remount can leave that marker intact without becoming success.
    """
    from ._native_binding import _same_evidence
    _, groups = _mount_publication_lineage(record)
    attempts = record['remount_attempts']
    latest = len(attempts) - 1
    if latest < 0: return False
    current = _mount_completion_evidence(record, row, latest, helpers=groups.get(latest, []))
    if record['phase'] == 'final-verified' or record['outcome'] == 'complete':
        return current and _same_evidence(record.get('final_evidence'), {'observation': row})
    if current:
        return True
    # _remount_compound durably records usability before publishing its marker,
    # before final verification or a saved-final reset can exist. Later failed
    # attempts (or a crash before replacing the marker) retain that publication.
    # The lineage check above validates every asserted success first, so a
    # contradictory newer attempt cannot fall back to older valid evidence.
    return (record['phase'] in ('committed', 'remount-attempted')
            and any('evidence' in attempt
                    and _same_evidence(attempt['evidence']['observation'], row)
                    for attempt in attempts))


def _historical_final_attempt(record):
    # Top-level evidence is authoritative only in final-verified. Bind every
    # part of its proof to the same attempt, including terminal child ownership.
    index = len(record['remount_attempts']) - 1
    if (record['phase'] != 'final-verified' or not record['originally_mounted']
            or not _confirmed_bridge(record)
            or record.get('committed_anchor') != anchor(record['native_image_result']['receipt'])
            or not _mount_completion_evidence(record, record['final_evidence']['observation'], index)):
        raise core.StallionError('Historical final mount completion is incomplete; no remount was started')
    return index


def _reset_final_absence(store, path, operation):
    record = operation.record
    index = _historical_final_attempt(record)
    with _native.resource_binding(path, record['target'], record) as check:
        absent(store, path)
        attempt = record['remount_attempts'][index]
        saved = copy.deepcopy(record['final_evidence'])
        if 'final_evidence' in attempt and attempt['final_evidence'] != saved:
            raise core.StallionError('Historical final mount evidence changed; no remount was started')
        attempt['final_evidence'] = saved
        record.update(phase='committed', outcome='incomplete')
        # The authoritative journal atomically records history and the reset
        # before any new attempt or qualification, even if its archive fails.
        check()
        operation.persist()


def _verify_final(store, path, metadata, operation):
    with _native.resource_binding(path, operation.record['target'], operation.record) as check:
        record = operation.record
        if record['originally_mounted']:
            _mounts_only_at(store, path)
            row = _native.observe(path / 'volume', record['profile'])
            if not _mount_completion_evidence(record, row):
                raise core.StallionError('Mount completion is unknown or its verified observation changed. Do not repeat snapshot/rollback.')
            _native._usable(store, path, metadata)
            # May recover a missing native-mount record only from this operation's
            # durable qualified evidence, never from a merely similar catalog.
            _native._persist(path / 'native-mount.json', {'state': 'mounted', 'target': record['target'],
                'profile': record['profile'], 'observation': row, 'operation': record['id']})
        else:
            absent(store, path)
            _anchor_guard(operation)
            row = None
        record['final_evidence'] = {'observation': row}
        record['phase'] = 'final-verified'
        operation.persist()
        check()


def compound_locked(store, path, metadata, action, name, *, operation_id=None, withdrawal=False):
    if (not isinstance(metadata.get('controller_profile'), str)
            or metadata['controller_profile'] not in _native.PROFILES):
        raise core.StallionError('Unknown native controller profile')
    if operation_id is not None:
        record, pending = _load_compound(store, path, operation_id)
    target = ready(store, path, metadata)
    if operation_id is not None:
        expected = 'native-mounted-' + action
        if (record['operation'] != expected or record['name'] != name or record['target'] != target
                or metadata['controller_profile'] != record['profile'] or metadata['native_host'] != record['host']):
            raise core.StallionError('Continuation does not match the retained workspace, action, name or controller')
        _terminal(record)
        if not pending:
            return _compound_response(record, status=compound_status(store, path, metadata, operation_id))
        operation = _native.Operation.resume(store, path, record)
    else:
        core.Store._native_name(name)
        _mounts_only_at(store, path)
        row = _native.observe(path / 'volume', metadata['controller_profile'])
        accepted = _matching_mount(store, path, metadata, target)[0] if row is not None else None
        if accepted is not None and 'ordinary_interval' in accepted:
            from ._native_interval import capture
            capture(store, path, metadata, target, row)
        details = {'phase': 'prepared', 'name': name, 'originally_mounted': row is not None,
            'accepted_mount': accepted, 'profile': metadata['controller_profile'], 'host': metadata['native_host'],
            'bridge_attempted': False, 'bridge_returned': False, 'unmount_attempts': [], 'remount_attempts': []}
        if action == 'restore':
            import uuid
            details['recovery_name'] = 'recovery-' + uuid.uuid4().hex
        operation = _native.Operation(store, path, 'native-mounted-' + action, target, details=details)
        record = operation.record
    try:
        already_absent = False
        if withdrawal and (record['bridge_attempted'] or not record['originally_mounted']):
            raise core.StallionError('Explicit withdrawal is permitted only before catalog mutation of an originally mounted workspace')
        if withdrawal and record['phase'] == 'offline':
            _offline_admission(store, path, operation)
            already_absent = True
        if record['phase'] == 'bridge-attempted' and _confirmed_bridge(record):
            # The original call returned affirmatively and its receipt was
            # durable; only the following phase-marker write was interrupted.
            record.update(phase='committed', committed_anchor=anchor(record['native_image_result']['receipt']))
            operation.persist()
        if record['phase'] == 'final-verified':
            _mounts_only_at(store, path)
            if record['originally_mounted'] and _native.observe(path / 'volume', record['profile']) is None:
                _reset_final_absence(store, path, operation)
                _remount_compound(store, path, metadata, operation)
            _verify_final(store, path, metadata, operation)
        else:
            if record['phase'] in ('prepared', 'unmount-attempted'):
                if record['phase'] == 'unmount-attempted' and not withdrawal:
                    if not _terminal_attempt(record, 'unmount'):
                        raise core.StallionError('Unmount terminal evidence is missing; no continuation was started')
                    # Fresh absence/admission authorizes the first bridge call;
                    # it does not claim the lost unmount response was successful.
                    _offline_admission(store, path, operation)
                elif record['originally_mounted']:
                    _mounts_only_at(store, path)
                    if (operation_id is not None and record['phase'] == 'prepared'
                            and _native.observe(path / 'volume', record['profile']) is None):
                        _prepared_absent(record)
                        _offline_admission(store, path, operation)
                        already_absent = True
                    else:
                        _unmount_compound(store, path, metadata, operation)
                else:
                    _offline_admission(store, path, operation)
            if withdrawal:
                return {'unmounted': path.name, 'native_operation': record, 'mutation_started': False,
                        'already_absent': already_absent}
            if record['phase'] == 'offline':
                absent(store, path)
                store._open(path.name, path, metadata)
                record.update(phase='bridge-attempted', bridge_attempted=True)
                operation.persist()
                names = (record['name'],) + ((record['recovery_name'],) if action == 'restore' else ())
                result = core.native_operation(target, action, *names)
                record.update(native_image_result=result, bridge_returned=True)
                operation.persist()
                if not _confirmed_bridge(record):
                    raise core.StallionError('Snapshot/rollback outcome is incomplete. Do not repeat it.')
                record.update(phase='committed', committed_anchor=anchor(result['receipt']))
                operation.persist()
            if record['phase'] == 'bridge-attempted':
                raise core.StallionError('Snapshot/rollback outcome is incomplete. Do not repeat it.')
            if record['originally_mounted']:
                if record['phase'] == 'remount-attempted':
                    if not _terminal_attempt(record, 'remount'):
                        raise core.StallionError('Mount completion is unknown. Do not repeat snapshot/rollback.')
                    _mounts_only_at(store, path)
                    if _native.observe(path / 'volume', record['profile']) is None:
                        _remount_compound(store, path, metadata, operation)
                    # A present mount requires durable same-operation evidence.
                else:
                    _remount_compound(store, path, metadata, operation)
            _verify_final(store, path, metadata, operation)
        operation.finish()
        return _compound_response(record)
    except BaseException as error:
        _retain_compound_failure(error, operation)
        raise


def _retain_compound_failure(error, operation):
    # Receipt failures must never hide or replace the first operation failure.
    try:
        record = operation.record
        if (record['phase'] == 'bridge-attempted' and not record['bridge_returned']
                and 'native_image_result' not in record):
            details = core.native_failure_details(error)
            if details is not None and details is not record:
                record['native_image_result'] = copy.deepcopy(details)
        detail = {'type': type(error).__name__, 'message': str(error),
                  'errno': getattr(error, 'errno', None), 'phase': record['phase']}
        os_result = getattr(error, 'native_os_result', None)
        if isinstance(os_result, dict):
            detail['native_os_result'] = copy.deepcopy(os_result)
            detail['helper_index'] = next((index for index, helper in enumerate(record['helpers'])
                                           if helper is os_result), None)
        if 'helper_index' not in detail and record['helpers']:
            helper = record['helpers'][-1]
            stage = 'remount' if record['phase'] in ('committed', 'remount-attempted') else 'unmount'
            attempts = record[stage + '_attempts']
            if (record['phase'] != 'bridge-attempted' and attempts and helper.get('stage') == stage
                    and helper.get('attempt') == len(attempts) - 1):
                detail['helper_index'] = len(record['helpers']) - 1
                detail['native_os_result'] = copy.deepcopy(helper)
        receipt = getattr(error, 'native_current_guard', None)
        candidate = getattr(error, 'native_candidate_result', None)
        if receipt is None and isinstance(candidate, dict) and candidate is not record:
            receipt = candidate.get('current_guard')
        cause = error.__cause__
        if cause is not None:
            detail['cause'] = {'type': type(cause).__name__, 'message': str(cause), 'errno': getattr(cause, 'errno', None)}
            if receipt is None:
                receipt = getattr(cause, 'native_current_guard', None)
        if receipt is not None:
            detail['native_current_guard'] = copy.deepcopy(receipt)
            if 'failed_current_guard' not in record:
                record['failed_current_guard'] = copy.deepcopy(receipt)
        if 'error' not in record:
            if 'native_image_result' in record:
                detail['native_image_result'] = copy.deepcopy(record['native_image_result'])
            record['error'] = detail
        else:
            later = record.setdefault('later_errors', {'count': 0})
            later['count'] = min(later['count'] + 1, (1 << 63) - 1)
            later['latest'] = detail
        record['outcome'] = 'incomplete'
        try:
            operation.persist()
        except BaseException as saving:
            record['receipt_error'] = type(saving).__name__
        error.native_candidate_result = record
        error.add_note(pending_message(record))
    except BaseException:
        pass


def _compound_response(record, *, status=None):
    response = {'workspace': record['workspace'], 'backend': 'native-image',
                'native_image_result': record['native_image_result'], 'native_operation': record,
                'mutation': 'committed', 'mount': 'verified' if record['originally_mounted'] else 'kept-unmounted',
                'cooperative_outage': True}
    if record['operation'] == COMPOUND[0]: response.update(id=record['name'], name=record['name'])
    else: response.update(snapshot=record['name'], recovery=record['recovery_name'])
    if status is not None: response['current_status'] = status
    return response


def anchor(receipt):
    return {key: receipt[key] for key in ('generation', 'root_digest', 'committed_end')}


def _valid_anchor(value):
    return (isinstance(value, dict) and set(value) == {'generation', 'root_digest', 'committed_end'}
            and all(type(value[key]) is int and 0 <= value[key] < (1 << 64)
                    for key in ('generation', 'committed_end'))
            and isinstance(value['root_digest'], str)
            and re.fullmatch('[0-9a-f]{64}', value['root_digest']) is not None)


def validate_intent(workspace, record, *, moving=False):
    if (record.get('workspace') != workspace or record.get('operation') not in ACTIONS
            or not isinstance(record.get('id'), str) or not re.fullmatch('[0-9a-f]{32}', record['id'])
            or record.get('outcome') not in ('prepared', 'incomplete', 'complete')
            or record.get('child_pending') is not False or record.get('helpers') != []):
        raise core.StallionError('Malformed native recovery intent; retained unchanged')
    core.native_target({'ownership': 'external-reference', 'native_image': record.get('target')})
    if record['operation'] in MOVES:
        if not moving:
            raise core.StallionError('Native move needs explicit restore to resolve its retained location')
        source = 'workspaces' if record['operation'] == 'native-retire' else 'trash'
        destination = 'trash' if source == 'workspaces' else 'workspaces'
        if (type(record.get('rename_attempted')) is not bool
                or not isinstance(record.get('source_location'), dict)
                or not isinstance(record.get('destination_location'), dict)
                or record['source_location'].get('collection') != source
                or record['destination_location'].get('collection') != destination
                or record['destination_location'].get('operation') != record['id']):
            raise core.StallionError('Malformed native move intent; retained unchanged')
    if record['operation'] in CATALOG and type(record.get('bridge_attempted')) is not bool:
        raise core.StallionError('Malformed native catalog disposition; retained unchanged')
    if record['operation'] == 'native-snapshot':
        core.Store._native_name(record.get('name'))
    if record['operation'] == 'native-restore':
        core.Store._native_name(record.get('name'))
        core.Store._native_name(record.get('recovery_name'))


def _initial_location(path, metadata, proof):
    original = metadata['native_image']
    return {'schema': 1, 'workspace': path.name, 'transaction': metadata['transaction'],
            'origin_target': original, 'collection': 'workspaces', 'parent': original['parent'],
            'object': original['object'], 'file': original['file'], 'uuid': original['uuid'],
            'operation': metadata['transaction'], 'complete': True, 'guard': proof.get('guard')}


_UNRESOLVED = object()


def location(store, path, metadata, *, override=None, current=_UNRESOLVED):
    """Validate current location separately from immutable installation evidence."""
    original = metadata['native_image']
    # None is an already resolved legacy target, including during explicit restore.
    if current is _UNRESOLVED:
        from ._native_binding import resolve
        current = resolve(store, path, metadata)
    live_object = current['parent'] if current else original['object']
    live_file = current['file'] if current else original['file']
    record_path = path / 'native-location.json'
    record = override if override is not None else core.read_json(record_path) if record_path.exists() else None
    if record is None:
        if path.parent != store.root / 'workspaces' or (current is None and original['parent'] != identity(path.parent)):
            raise core.StallionError('Native object has no confirmed current location')
        proof = core.read_json(path / 'native-install.json') if (path / 'native-install.json').exists() else {}
        return _initial_location(path, metadata, proof)
    if (not isinstance(record, dict) or type(record.get('schema')) is not int or record['schema'] != 1 or record.get('workspace') != path.name
            or record.get('transaction') != metadata['transaction'] or record.get('origin_target') != original
            or record.get('collection') not in ('workspaces', 'trash')
            or path != store.root / record['collection'] / metadata['id']
            or record.get('parent') != identity(path.parent)
            or record.get('object') != live_object or record.get('file') != live_file or record.get('uuid') != original['uuid']
            or not isinstance(record.get('operation'), str) or not re.fullmatch('[0-9a-f]{32}', record['operation'])):
        raise core.StallionError('Native current-location provenance changed')
    resolved = {'directory': str(path), 'component': 'image.sfs', 'parent': live_object,
                'file': live_file, 'uuid': original['uuid']}
    if override is None and (record.get('complete') is not True or not _native._consumed(record.get('guard'), resolved)):
        raise core.StallionError('Native current location needs explicit restore recovery')
    return record


def ready(store, path, metadata, *, _location=None, _initial_move=None, _admission=None):
    from ._native_create_authority import installed
    installed(path, metadata)
    target = _native.installed_target(store, path, metadata, _location=_location, _initial_move=_initial_move)
    read = _admission.read if _admission is not None else core.read_json
    _first_use(store, path, read(path / 'native-install.json'))
    return target


def _first_use(store, path, proof):
    first = proof.get('first_use')
    if (not isinstance(first, dict) or first.get('accepted') is not True
            or not isinstance(first.get('operation'), str) or not re.fullmatch('[0-9a-f]{32}', first['operation'])
            or proof.get('first_mount_attempted') is not True
            or not isinstance(first.get('write_probe'), dict) or first['write_probe'].get('complete') is not True
            or not isinstance(first['write_probe'].get('path'), str)
            or Path(first['write_probe']['path']).parent != store.root / 'workspaces' / path.name / 'volume/repo'
            or not re.fullmatch(r'\.stallionfs-write-[0-9a-f]{32}', Path(first['write_probe']['path']).name)):
        raise core.StallionError('Native recovery requires successful first managed use')


def absent(store, path):
    try:
        store._no_mounts(path)
    except core.StallionError as error:
        raise core.StallionError('Unmount the native workspace explicitly before catalog or retirement operations') from error


def _failure(error, operation):
    # Receipt work is best effort; never replace the operation's primary error.
    try:
        details = core.native_failure_details(error)
        if details is not None and details is not operation.record:
            operation.record['native_image_result'] = details
        receipt = getattr(error, 'native_current_guard', None)
        if receipt is not None:
            operation.record['failed_current_guard'] = receipt
        operation.record.update(outcome='incomplete', error={'type': type(error).__name__, 'message': str(error)})
        try:
            operation.persist()
        except BaseException as saving:
            operation.record['receipt_error'] = type(saving).__name__
        error.native_candidate_result = operation.record
    except BaseException:
        pass


def catalog_locked(store, path, metadata, action, name=None):
    target = ready(store, path, metadata)
    absent(store, path)
    journal = store.root / 'journals' / (path.name + '.json')
    if journal.exists():
        prior = core.read_json(journal)
        _native.check_pending(path.name, prior)
        if prior['operation'] in CATALOG and action != 'snapshots':
            # Observe the current catalog under its own fresh admission. Never
            # replay the prior mutation or relabel its lost result as successful.
            catalog_locked(store, path, metadata, 'snapshots')
    details = {'bridge_attempted': False}
    if action != 'snapshots':
        details['name'] = store._native_name(name)
        if action == 'restore':
            import uuid
            details['recovery_name'] = 'recovery-' + uuid.uuid4().hex
    operation = _native.Operation(store, path, {'snapshot': 'native-snapshot',
        'restore': 'native-restore', 'snapshots': 'native-catalog-observe'}[action], target, details=details)
    try:
        if action != 'snapshots':
            store._open(path.name, path, metadata)
        operation.record['bridge_attempted'] = True
        operation.persist()
        names = () if action == 'snapshots' else (operation.record['name'],)
        if action == 'restore': names += (operation.record['recovery_name'],)
        result = core.native_operation(target, action, *names)
        operation.record['native_image_result'] = result
        operation.persist()
        operation.finish()
        if action == 'snapshots': return result['snapshots']
        response = {'workspace': path.name, 'backend': 'native-image', 'native_image_result': result,
                    'native_operation': operation.record}
        if action == 'snapshot': response.update(id=name, name=name)
        else: response.update(snapshot=name, recovery=operation.record['recovery_name'])
        return response
    except BaseException as error:
        _failure(error, operation)
        raise


def closed_baseline(store, path, metadata):
    from ._native_binding import _move_guard
    _native.unmount_locked(store, path, metadata)
    metadata = core.read_json(path / 'meta.json')
    target = ready(store, path, metadata)
    absent(store, path)
    receipt = _native.guarded(target)
    _move_guard(receipt, target)
    state = store._open(path.name, path, metadata)
    state.update(status='closed', closed_at=time.time(), native_idle={
        'generation': state['generation'], 'target': target, 'anchor': anchor(receipt),
        'observed_at': time.time(), 'guard': receipt})
    _native._persist(store._state(path.name), state)
    return state


def _installation_pin(a, path):
    file = path / 'native-install.json'
    return a.files[file], a.raw_hashes[file]


def eligible(store, path, metadata, state, now, *, observe=False):
    from ._native_binding import _move_guard
    from ._native_create_recovery import Admission, require
    if not store._valid_state(path.name, path, metadata, state, now): return None
    with contextlib.closing(Admission(store.root)) as a:
        target = ready(store, path, metadata, _admission=a)
        # First use is mutable and deliberately outside the binding fingerprint.
        installation = _installation_pin(a, path)
        absent(store, path)
        _exact_move_pairs(store, path, metadata, target)
        baseline = _move_lifecycle(state, path.name, target)
        if baseline is not None and baseline['observed_at'] > now: return None
        if baseline is None and not observe: return None
        receipt = _native.guarded(target)
        _move_guard(receipt, target)
        a.read(path / 'native-install.json')
        require(_installation_pin(a, path) == installation, 'binding-installation-changed')
        a.check()
    if baseline is None or baseline['anchor'] != anchor(receipt):
        if observe:
            state = store._open(path.name, path, metadata)
            state['native_idle'] = {'generation': state['generation'], 'target': target,
                'anchor': anchor(receipt), 'observed_at': now, 'guard': receipt}
            _native._persist(store._state(path.name), state)
        return None
    since = state.get('closed_at') if state['status'] == 'closed' else baseline['observed_at']
    if not finite_time(since) or since > now or now - since < STALE_SECONDS: return None
    if not observe and not entry_exists(path / 'native-binding.json'):
        raise core.StallionError('Native retirement requires a current binding. Mount or reconcile the offline image first.')
    return path, metadata, state, installation


def _no_external_references(store, target):
    for entry in (store.root / 'workspaces').iterdir():
        metadata = core.read_json(entry / 'meta.json')
        if metadata.get('backend') == 'native-image' and metadata.get('ownership') != 'store-created':
            other = core.native_target(metadata)
            if other['file'] == target['file']:
                raise core.StallionError('External registration conflicts with owned native movement')


def _protection(store, workspace, metadata, *, admission=None, generation=None):
    from ._native_binding import _same_evidence
    from ._native_create_recovery import semantic
    path = store.root / 'protected' / (workspace + '.json')
    record = admission.read(path) if admission else semantic(core.read_json(path))
    if (set(record) != {'id', 'kind', 'transaction', 'target', 'generation', 'retired_at'}
            or record['id'] != workspace or record['kind'] != 'native-owned'
            or type(record['generation']) is not str or not re.fullmatch('[0-9a-f]{32}', record['generation'])
            or generation is not None and record['generation'] != generation
            or not finite_time(record['retired_at']) or record['transaction'] != metadata['transaction']
            or not _same_evidence(record['target'], metadata['native_image'])):
        raise core.StallionError('Native protection does not match immutable ownership')
    return path


def move_history(store, a, path, metadata, records, proof, *, pending=None):
    """Each new source is the preceding published location, starting at installation."""
    from ._native_binding import _same_evidence, move_record
    from ._native_create_recovery import require, semantic
    initial = _initial_location(path, metadata, proof)
    locations = {metadata['transaction']: initial}
    sources = {}
    for name, row in records.items():
        if row.get('operation') not in MOVES:
            continue
        current = move_record(row, path, metadata, name)
        if current is not None:
            require(name not in locations, 'binding-move-owner')
            locations[name] = current
        sources[name] = semantic(row['source_location'])
    if pending is not None:
        move_record(pending, path, metadata, pending['id'], pending=True)
        require(pending['id'] not in locations, 'binding-move-owner')
        tip = semantic(pending['source_location'])
    else:
        trash = path.parent == a.root / 'trash'
        opposite = 'workspaces' if trash else 'trash'
        require(not a.exists(a.root / opposite / path.name)
                and not a.exists(a.root / 'protected' / (path.name + '.restored')), 'binding-move-location')
        if trash:
            require(a.exists(a.root / 'protected' / (path.name + '.json')), 'binding-retirement')
            _protection(store, path.name, metadata, admission=a)
        else:
            require(not a.exists(a.root / 'protected' / (path.name + '.json')), 'binding-retirement')
        location_path = path / 'native-location.json'
        tip = a.read(location_path) if a.exists(location_path) else initial
        require(type(tip.get('operation')) is str and tip.get('collection') == path.parent.name
                and (tip is initial or tip['operation'] != metadata['transaction']), 'binding-move-location')
        if tip is not initial:
            require(_same_evidence(tip.get('parent'), identity(path.parent))
                    and _same_evidence(tip.get('object'), identity(path))
                    and _same_evidence(tip.get('file'), identity(path / 'image.sfs')), 'binding-move-location')
    # A stale reset publishes no location. Check its source too, but never
    # count it as a successor or use timestamps to choose between branches.
    for source in sources.values():
        require(_same_evidence(source, locations.get(source['operation'])), 'binding-move-owner')
    require(_same_evidence(tip, locations.get(tip['operation'])), 'binding-move-owner')
    seen = set()
    while tip['operation'] != metadata['transaction']:
        name = tip['operation']
        require(name not in seen, 'binding-move-owner')
        seen.add(name)
        tip = sources[name]
    require(len(seen) == len(locations) - 1, 'binding-move-owner')


def _exact_move_pairs(store, path, metadata, target):
    from ._native_binding import historical_target, _pair_guard, _same_evidence
    from ._native_create_recovery import require
    history = store.root / 'workspaces' / path.name
    binding = path / 'native-binding.json'
    if entry_exists(binding):
        epoch = core.read_json(binding)
        require(_same_evidence(epoch.get('origin_target'), metadata['native_image'])
                and _same_evidence(epoch.get('admitted_target'), historical_target(history, metadata)),
                'binding-move-identity')
        _pair_guard(epoch.get('guard'), epoch['admitted_target'])
    require(_same_evidence(target, historical_target(path, metadata))
            and _same_evidence(identity(store.root / 'workspaces'), metadata['native_image']['parent'])
            and _same_evidence(identity(path), target['parent'])
            and _same_evidence(identity(path / 'image.sfs'), target['file']), 'binding-move-identity')


def _move_lifecycle(state, workspace, target):
    """Return the exact idle baseline, or None for a freshly opened workspace."""
    from ._native_binding import _move_guard, _same_evidence
    from ._native_create_recovery import require, semantic
    state = semantic(state)
    reason = 'binding-move-lifecycle'
    fields = {'id', 'generation', 'status', 'enrolled', 'object', 'payload'}
    require(state.get('id') == workspace and type(state.get('enrolled')) is bool
            and type(state.get('generation')) is str and re.fullmatch('[0-9a-f]{32}', state['generation'])
            and state.get('status') in ('open', 'closed')
            and _same_evidence(state.get('object'), target['parent'])
            and _same_evidence(state.get('payload'), target['file']), reason)
    if state['status'] == 'open' and set(state) == fields:
        return None
    if state['status'] == 'closed':
        fields.add('closed_at')
        require(finite_time(state.get('closed_at')), reason)
    baseline = state.get('native_idle')
    require(state['enrolled'] and set(state) == fields | {'native_idle'}
            and type(baseline) is dict
            and set(baseline) == {'generation', 'target', 'anchor', 'observed_at', 'guard'}
            and baseline['generation'] == state['generation']
            and _same_evidence(baseline['target'], target)
            and finite_time(baseline['observed_at']) and _valid_anchor(baseline['anchor']), reason)
    _move_guard(baseline['guard'], target)
    require(_same_evidence(anchor(baseline['guard']), baseline['anchor']), reason)
    return baseline


def _move_inputs(store, a, path, metadata, target, *, pending=None, initializing=None):
    from ._native_binding import NAME, _same_evidence
    from ._native_create_recovery import require, semantic
    from ._native_interval import Index, correlate_marker, load
    _exact_move_pairs(store, path, metadata, target)
    store._no_pending_restore(path.name)
    journals = a.root / 'journals'
    for entry in a.names(journals):
        if entry == path.name + '.json' or not re.fullmatch(r'[0-9a-f]{32}\.json', entry):
            continue
        other = a.read(journals / entry)
        other_target = other.get('target') or other.get('native_image')
        require(other.get('workspace') != path.name and other.get('transaction') != metadata['transaction']
                and not (type(other_target) is dict and other_target.get('file') == target['file']),
                'binding-move-owner')
    require(_same_evidence(a.read(path / 'meta.json'), semantic(metadata)), 'binding-move-owner')
    bound = a.exists(path / NAME)
    if a.exists(path / 'native-reconciliations'):
        require(bound and a.read(path / NAME).get('schema') == 2, 'reconciliation-basis')
    history = a.root / 'workspaces' / path.name
    records = load(a, path, initializing=initializing)
    proof = sealed = None
    if bound or 'origin' in metadata or a.exists(path / 'native-install.json'):
        from ._native_binding import evidence, validate
        fingerprint, proof = evidence(a, path, metadata)
        _first_use(store, path, proof)
    if bound:
        binding = a.read(path / NAME)
        validate(binding, metadata, fingerprint)
        require(binding['publication_file_id'] == a.files[path / NAME][0][1], 'binding-publication-substitution')
        if binding.get('schema') == 2:
            # Pin the basis and every sealed raw file in this admission, even
            # when the pending row matches the sealed bytes exactly.
            from ._native_reconcile import read_basis
            sealed = read_basis(a, path, metadata, binding.get('basis'), records=records)
            require(pending is None or all(row['id'] != pending['id'] for row in sealed['scope']['inventory']),
                    'binding-move-owner')
    marker = path / 'native-mount.json'
    mounted = a.read(marker) if a.exists(marker) else None
    if mounted is not None:
        require(mounted.get('state') == 'absent', 'binding-mount-uncertain')
        correlate_marker(records, mounted, history, metadata, pending)
    if sealed is not None:
        owner = mounted.get('operation') if mounted is not None else None
        if owner not in records or any(row['id'] == owner for row in sealed['scope']['inventory']):
            require(mounted is not None and _same_evidence(mounted, sealed['marker'])
                    and a.raw_hashes[marker] == sealed['marker_hash'], 'binding-resolution-marker')
    if pending is not None:
        name = pending['id']
        require((name in records or name == initializing)
                and (mounted is None or mounted.get('operation') != name), 'binding-move-owner')
        records.pop(name, None)
        reference = str(history / 'native-operations' / name / 'record.json')
        for row in records.values():
            edge = row.get('previous_unresolved')
            require(type(edge) is not dict or edge.get('id') != name and edge.get('record') != reference,
                    'binding-move-owner')
    require(not Index(records, history, metadata).open, 'binding-open-interval')
    if proof is not None:
        move_history(store, a, path, metadata, records, proof, pending=pending)
        if not bound:
            # Old unbound moves can be resolved and returned under their exact
            # original pairs. Legacy closes still require explicit reconciliation.
            from ._native_reconcile import missing_closes
            missing_closes(a, path, metadata, records, proof)
    _no_external_references(store, target)
    return not bound and proof is not None


@contextlib.contextmanager
def _move_inventory(root, path, pinned=None):
    from ._native_create_recovery import Admission, require
    if pinned is None:
        with contextlib.closing(Admission(root)) as a:
            yield a
        return

    # Keep the first inventory pinned across the guard. Reopen and validate
    # each archive independently, retaining only one descriptor per directory.
    operations = path / 'native-operations'

    class Recheck(Admission):
        def read(self, file):
            value = super().read(file)
            directory = file.parent
            if directory.parent == operations:
                require(self.bindings[directory] == pinned.bindings.get(directory), 'binding-move-owner')
                del self.bindings[directory]
                os.close(self.fds.pop(directory))
            return value

    with contextlib.closing(Recheck(root)) as a:
        yield a
    pinned.check()


class _MoveCustody:
    """Keep the admitted bytes and file identities across the directory rename."""
    def __init__(self, a, path, metadata, record):
        self.root, self.path, self.metadata = a.root, path, metadata
        self.journal = a.root / 'journals' / (path.name + '.json')
        self.archive = Path('native-operations') / record['id'] / 'record.json'
        # The empty side of the move must still be the admitted collection.
        self.collections = {a.root / side['collection']: side['parent'][:]
                            for side in (record['source_location'], record['destination_location'])}
        self.check_collections(a)
        self.protection = a.root / 'protected' / self.journal.name
        self.files = {}
        for file in a.files:
            if file in (self.journal, self.protection) or file.is_relative_to(path):
                key = file.relative_to(path) if file.is_relative_to(path) else file
                self.files[key] = a.files[file], a.raw_hashes[file]

    def check_collections(self, admission=None):
        from ._native_create_recovery import require
        for parent, expected in self.collections.items():
            require((admission is None or admission.bindings.get(parent) == expected)
                    and identity(parent) == expected, 'binding-move-location')

    def check(self, *, pinned=None):
        from ._native_binding import historical_target
        from ._native_create_recovery import require, safe
        path = self.path
        reason = 'binding-move-owner'
        opposite = 'trash' if path.parent.name == 'workspaces' else 'workspaces'
        with _move_inventory(self.root, path, pinned) as a:
            require(not a.exists(self.root / opposite / path.name) and safe((path / 'image.sfs').lstat()), reason)
            for key, expected in self.files.items():
                file = path / key
                a.read(file)
                require((a.files[file], a.raw_hashes[file]) == expected, reason)
            _exact_move_pairs(a, path, self.metadata, historical_target(path, self.metadata))
            for key in (self.journal, Path('native-location.json'), Path('native-binding.json'), Path('native-mount.json')):
                require(a.exists(path / key) == (key in self.files), reason)
            for directory in ('native-operations', 'native-reconciliations'):
                parent = path / directory
                names = set(a.names(parent)) if a.exists(parent) else set()
                if directory == 'native-operations' and self.archive not in self.files:
                    if self.archive.parent.name in names:
                        require(not a.exists(path / self.archive), reason)
                        names.remove(self.archive.parent.name)
                if directory == 'native-reconciliations':
                    names = {name for name in names if not name.startswith('.')}
                require(names == {key.parts[1] for key in self.files if key.parts[0] == directory}, reason)
            a.check()
        self.check_collections(a)

    def accept(self, file, value):
        from ._native_binding import _same_evidence
        from ._native_create_recovery import Admission, require, semantic
        self.check_collections()
        with contextlib.closing(Admission(self.root)) as a:
            raw = core.json.dumps(dict(format=1, **semantic(value)), sort_keys=True, indent=2, allow_nan=False) + '\n'
            require(_same_evidence(a.read(file), semantic(value))
                    and a.raw_hashes[file] == hashlib.sha256(raw.encode()).hexdigest(), 'binding-move-owner')
            key = file.relative_to(self.path) if file.is_relative_to(self.path) else file
            self.files[key] = a.files[file], a.raw_hashes[file]

    def write(self, file, value, *, pinned=None):
        self.check(pinned=pinned)
        try:
            _native._persist(file, value)
        except BaseException:
            # A fence may fail after replacement. Admit only the attempted
            # document; otherwise the next check still requires the old one.
            with contextlib.suppress(BaseException):
                self.accept(file, value)
            raise
        self.accept(file, value)

    def release_protection(self):
        self.check()
        self.protection.unlink()
        del self.files[self.protection]

    def publish(self, record):
        self.write(self.path / self.archive, record)
        self.write(self.journal, record)
        self.check()


def _save_move(operation, path):
    operation.path = path
    operation.directory = path / 'native-operations' / operation.record['id']
    operation.persist()


def _move_transition(journal, archive, at_source):
    """Only a single archive-first publication may lead the journal."""
    from ._native_binding import _same_evidence
    from ._native_create_recovery import require
    if _same_evidence(journal, archive):
        return
    reason = 'binding-move-publication'
    recovery = {'resolution', 'recovery_failures', 'last_recovery_error'}
    def without(row, keys):
        return {k: v for k, v in row.items() if k not in keys}
    if _same_evidence(without(journal, recovery), without(archive, recovery)):
        require('resolution' not in journal or 'resolution' in archive, reason)
        if archive.get('recovery_failures') == journal.get('recovery_failures'):
            require('resolution' in archive and _same_evidence(archive.get('last_recovery_error'),
                                                              journal.get('last_recovery_error')), reason)
        else:
            require(archive.get('recovery_failures') == journal.get('recovery_failures', 0) + 1, reason)
        return
    require(not recovery.intersection(journal) and not recovery.intersection(archive), reason)
    changes = {'outcome', 'rename_attempted', 'current_location', 'stale_reset', 'current_guard',
               'reset_error', 'error', 'failed_current_guard', 'native_image_result'}
    require(_same_evidence(without(journal, changes), without(archive, changes)), reason)
    before, after = journal['outcome'], archive['outcome']
    if before == 'prepared' and not journal['rename_attempted']:
        require(at_source and 'current_location' not in archive and
                (after == 'incomplete' or after == 'prepared' and archive['rename_attempted']
                 or after == 'complete' and archive.get('stale_reset')), reason)
    elif before == 'prepared' and 'current_location' not in journal:
        require(archive['rename_attempted'] and (after == 'incomplete'
                or after == 'prepared' and 'current_location' in archive), reason)
    elif before in ('prepared', 'complete') and 'current_location' in journal:
        require((after == 'incomplete' or before == 'prepared' and after == 'complete')
                and _same_evidence(journal['current_location'], archive.get('current_location')), reason)
    else:
        require(before == 'complete' and journal.get('stale_reset') and after == 'incomplete'
                and _same_evidence(journal['current_guard'], archive.get('current_guard')), reason)


def _linked_protection(store, a, path, metadata, generation, *, release=None):
    # write_json links its fully synced mkstemp before removing that name.
    # No other two-link metadata is admitted, even during explicit restore.
    from ._native_create_recovery import MAX_DOCUMENT_BYTES, require
    parent = a.directory(path.parent)
    def stamp(name):
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_uid == os.getuid() and info.st_nlink == 2
                and info.st_dev == a.bindings[path.parent][0] and info.st_size <= MAX_DOCUMENT_BYTES,
                'binding-retirement')
        return info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
    before = stamp(path.name)
    names = [n for n in a.names(path.parent) if n.startswith('.' + path.name + '.')]
    require(len(names) == 1 and re.fullmatch(r'\.' + re.escape(path.name) + r'\.[a-z0-9_]{8}', names[0])
            and stamp(names[0]) == before, 'binding-retirement')
    with core.json_read_limit(MAX_DOCUMENT_BYTES):
        _protection(store, metadata['id'], metadata, generation=generation)
    a.check()
    require(stamp(path.name) == stamp(names[0]) == before, 'binding-retirement')
    if release is not None:
        require(release == (names[0], before), 'binding-retirement')
        os.unlink(names[0], dir_fd=parent)
        os.fsync(parent)
        _protection(store, metadata['id'], metadata, admission=a, generation=generation)
        pair, size, modified, _ = a.files[path]
        require((pair[1], size, modified) == before[:3], 'binding-retirement')
    return names[0], before


def _pending_move(store, a, path, metadata, journal, target, *, restoring, initial=False, initializing=None):
    from ._native_binding import _same_evidence, move_record, move_location
    from ._native_create_recovery import MAX_DOCUMENT_BYTES, require, safe, semantic
    workspace = path.name
    name = journal['id']
    directory = path / 'native-operations' / name
    entries = a.names(directory) if a.exists(directory) else []
    require('record.json' in entries or name == initializing, 'binding-move-owner')
    # replace_json can stop before replacing the canonical archive. Only
    # explicit restore may leave its private mkstemp remnants in place.
    for entry in entries:
        if entry == 'record.json':
            continue
        require(restoring and re.fullmatch(r'\.record\.json\.[a-z0-9_]{8}', entry), 'binding-move-owner')
        info = os.stat(entry, dir_fd=a.directory(directory), follow_symlinks=False)
        require(safe(info) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= MAX_DOCUMENT_BYTES
                and info.st_dev == a.bindings[directory][0], 'binding-move-owner')
    archive = a.read(directory / 'record.json') if 'record.json' in entries else dict(journal)
    if initial:
        require(_same_evidence(archive, journal), 'binding-move-publication')
    previous = move_record(journal, path, metadata, name, pending=True)
    current = move_record(archive, path, metadata, name, pending=True)
    at_source = path.parent.name == archive['source_location']['collection']
    _move_transition(journal, archive, at_source)
    source = semantic(archive['source_location'])
    destination = semantic(archive['destination_location'])
    saved = source if at_source else destination
    require((previous is None or previous['collection'] == saved['collection'])
            and _same_evidence(source['parent'], identity(a.root / source['collection']))
            and _same_evidence(destination['parent'], identity(a.root / destination['collection']))
            and not a.exists(a.root / (destination if at_source else source)['collection'] / workspace)
            and (not at_source or 'native_image_result' not in archive)
            and (at_source or archive['rename_attempted'])
            and (current is None or current['collection'] == saved['collection']), 'binding-move-location')
    location_path = path / 'native-location.json'
    observed = a.read(location_path) if a.exists(location_path) else None
    late = initial and archive['outcome'] == 'incomplete'
    if initial:
        expected = None if source['operation'] == metadata['transaction'] else source
        require(_same_evidence(observed, current if current is not None else expected), 'binding-move-location')
    elif current is not None and not restoring:
        require(_same_evidence(observed, current), 'binding-move-location')
    elif current is not None or (observed is not None and not _same_evidence(observed, source)):
        # Restore may have published a new consumed close just before losing
        # its resolution. Only the guard can differ, never the owner or side.
        move_location(observed, saved, name, target)
    elif observed is None:
        require(source['operation'] == metadata['transaction'], 'binding-move-location')

    # Before retirement reopens the lifecycle, the baseline still names
    # workspaces even if the rename has already reached trash.
    state = a.read(store._state(workspace))
    reopened = _move_lifecycle(state, workspace, archive['target']) is None
    if (archive['operation'] == 'native-return' or archive['outcome'] == 'complete'
            or 'resolution' in archive or 'stale_reset' in archive):
        require(reopened, 'binding-move-lifecycle')
    protection = a.root / 'protected' / (workspace + '.json')
    require(not a.exists(protection.with_suffix('.restored')), 'binding-retirement')
    linked = None
    if initial:
        require((reopened if late else at_source and reopened == (archive['operation'] == 'native-return'))
                and a.exists(protection) == (path.parent.name == 'trash'), 'binding-move-publication')
    if a.exists(protection):
        info = os.stat(protection.name, dir_fd=a.directory(protection.parent), follow_symlinks=False)
        if restoring and info.st_nlink == 2:
            require(not initial and not reopened and at_source and archive['operation'] == 'native-retire'
                    and not archive['rename_attempted'] and 'resolution' not in archive
                    and archive['outcome'] in ('prepared', 'incomplete')
                    and _same_evidence(observed, None if source['operation'] == metadata['transaction'] else source)
                    and not {'failed_current_guard', 'reset_error'}.intersection(archive), 'binding-retirement')
            linked = _linked_protection(store, a, protection, metadata, state['generation'])
        else:
            _protection(store, workspace, metadata, admission=a, generation=None if reopened else state['generation'])
        require(not (archive.get('stale_reset') and archive['outcome'] == 'complete'), 'binding-retirement')
    else:
        # A return persists complete before unlink. A later failure can
        # replace that outcome with incomplete while keeping its location.
        released = reopened and current is not None and ('resolution' in journal or
            'current_location' in journal and journal['outcome'] in ('complete', 'incomplete'))
        require(path.parent.name == 'workspaces' and (not archive['rename_attempted'] or released),
                'binding-retirement')
        protection = None
    return archive, saved, protection, linked


def recover_move(store, workspace, *, restoring=False):
    """Resolve one actual location with a fresh guard; never repeat its rename."""
    from ._native_binding import _same_evidence, _move_guard, move_record
    from ._native_create_recovery import Admission, require
    journal = store.root / 'journals' / (workspace + '.json')
    guard_error = None
    try:
        with contextlib.closing(Admission(store.root)) as a:
            published = a.read(journal) if a.exists(journal) else None
            candidates = [a.root / collection / workspace for collection in ('workspaces', 'trash')
                          if a.exists(a.root / collection / workspace)]
            require(len(candidates) == 1, 'binding-move-location')
            path = candidates[0]
            initializing = None
            if published is None:
                # Older producers could lose their first journal, or downgrade
                # a terminal archive after unlink. Both require independent custody.
                from ._native_interval import load
                require(restoring, 'binding-move-owner')
                with contextlib.closing(Admission(store.root)) as discovery:
                    owners = [(name, row) for name, row in load(discovery, path).items()
                              if row.get('operation') in MOVES and row.get('outcome') in ('prepared', 'incomplete')
                              and 'resolution' not in row]
                if not owners:
                    return None
                require(len(owners) == 1 and owners[0][0] == owners[0][1].get('id'), 'binding-move-owner')
                prior = owners[0][1]
            else:
                prior = dict(published)
                if 'initializing' in prior:
                    require(restoring and prior['initializing'] is True, 'binding-move-publication')
                    del prior['initializing']
                    initializing = prior.get('id')
            initial = published is None or initializing is not None
            validate_intent(workspace, prior, moving=True)
            require(prior['operation'] in MOVES, 'binding-move-owner')
            metadata = core.read_json(path / 'meta.json')
            move_record(prior, path, metadata, prior['id'], pending=True)
            if initial:
                prepared = prior['outcome'] == 'prepared' and not prior['rename_attempted']
                late = (published is None and prior['outcome'] == 'incomplete'
                        and ('current_location' in prior or 'stale_reset' in prior))
                require((prepared or late) and 'resolution' not in prior and 'recovery_failures' not in prior,
                        'binding-move-publication')
            side = 'source_location' if path.parent.name == prior['source_location']['collection'] else 'destination_location'
            target = ready(store, path, metadata, _location=prior[side], _initial_move=prior if initial else None)

            def check(a):
                require(_same_evidence(a.read(journal) if a.exists(journal) else None, published), 'binding-move-owner')
                _move_inputs(store, a, path, metadata, target, pending=prior, initializing=initializing)
                controls = _pending_move(store, a, path, metadata, prior, target, restoring=restoring,
                                         initial=initial, initializing=initializing)
                absent(store, path)
                a.check()
                return controls

            record, saved, protection, linked = check(a)
            custody = _MoveCustody(a, path, metadata, record)
            try:
                receipt = _native.guarded(target)
                _move_guard(receipt, target)
            except BaseException as error:
                guard_error = error
            # Recheck the same controls after the guard, including a failed close.
            # Do not write retry diagnostics into a substituted owner.
            with _move_inventory(store.root, path, a) as again:
                checked, _, held, sibling = check(again)
                require(_same_evidence(checked, record) and held == protection and linked == sibling
                        and a.files == again.files and a.raw_hashes == again.raw_hashes, 'binding-move-owner')
            custody.check(pinned=a)
            if initial:
                if guard_error is not None:
                    raise guard_error
                from .lifecycle import replace_json
                directory = path / 'native-operations' / prior['id']
                archive = directory / 'record.json'
                if initializing is not None and archive not in a.files:
                    if directory not in a.bindings:
                        os.mkdir(directory.name, mode=0o700, dir_fd=a.directory(directory.parent))
                    replace_json(archive, prior, _new_move_parent=a.directory(directory))
                    custody.accept(archive, prior)
                os.fsync(a.directory(directory))
                os.fsync(a.directory(directory.parent))
                if published is None:
                    custody.check(pinned=a)
                    replace_json(journal, prior, _new_move_parent=a.directory(journal.parent))
                    custody.accept(journal, prior)
                else:
                    require(_same_evidence(a.read(journal), published), 'binding-move-owner')
                    custody.write(journal, prior, pinned=a)
            if linked is not None and guard_error is None:
                generation = a.read(store._state(workspace))['generation']
                _linked_protection(store, a, protection, metadata, generation, release=linked)
                custody.files[protection] = a.files[protection], a.raw_hashes[protection]
        if not _same_evidence(record, prior):
            # Catch up before another archive-first write, including a failed retry.
            custody.write(journal, record)
    except BaseException as secondary:
        if guard_error is None or secondary is guard_error:
            raise
        # An uncertain owner cannot receive even a failure receipt.
        raise guard_error from secondary
    try:
        if guard_error is not None:
            raise guard_error
        # Fence both sides of an uncertain rename before releasing its journal.
        for key in ('source_location', 'destination_location'):
            core.sync_directory(store.root / record[key]['collection'])
        current = dict(saved, operation=record['id'], complete=True, guard=receipt)
        custody.write(path / 'native-location.json', current)
        custody.check()
        store._open(workspace, path, metadata)
        record['resolution'] = {'current_location': current, 'prior_outcome': record['outcome']}
        move_record(record, path, metadata, record['id'])
        custody.publish(record)
        if path.parent == store.root / 'workspaces':
            if protection is not None:
                _protection(store, workspace, metadata)
                custody.release_protection()
            # An earlier unlink may have succeeded before its fence failed.
            core.sync_directory(store.root / 'protected')
    except BaseException as error:
        try:
            record['recovery_failures'] = record.get('recovery_failures', 0) + 1
            record['last_recovery_error'] = {'type': type(error).__name__, 'message': str(error),
                'guard': getattr(error, 'native_current_guard', None)}
            custody.publish(record)
        except BaseException as saving:
            raise error from saving
        try:
            error.native_candidate_result = record
        except BaseException:
            pass
        raise
    # Never recreate a released journal or downgrade its terminal archive.
    try:
        custody.check()
        journal.unlink()
        core.sync_directory(journal.parent)
    except BaseException as error:
        with contextlib.suppress(BaseException):
            error.native_candidate_result = record
        raise
    return path, metadata, record


def move_locked(store, workspace, *, restore=False, selected=None):
    from ._native_binding import _move_guard, _same_evidence, move_record
    from ._native_create_recovery import Admission, require, semantic
    journal = store.root / 'journals' / (workspace + '.json')
    if entry_exists(journal):
        record = core.read_json(journal)
        if record.get('operation') not in MOVES:
            _native.check_pending(workspace, record)
            raise core.StallionError('Resolve the pending native operation before moving the workspace')
        if not restore:
            raise core.StallionError('Resolve the retained native move with explicit restore')
    if restore:
        # Existing protection recovery has no new-slot admission check.
        resolved = None
        try:
            with core.lock(store.root / 'locks/retention', blocking=False):
                recovery = recover_move(store, workspace, restoring=True)
                if recovery is not None:
                    path, metadata, resolved = recovery
        except BaseException as error:
            if resolved is not None:
                try:
                    error.native_candidate_result = resolved
                except BaseException:
                    pass
            raise
        if resolved is not None and path.parent == store.root / 'workspaces':
            return {'restored': workspace, 'mounted': False, 'next': 'sfs mount ' + workspace,
                    'native_operation': resolved}
    source = 'trash' if restore else 'workspaces'
    destination = 'workspaces' if restore else 'trash'
    path, metadata = store.object(source, workspace)
    target = ready(store, path, metadata)
    absent(store, path)
    if restore:
        admission = core.lock(store.root / 'locks/retention', blocking=False)
    else:
        state = core.read_json(store._state(workspace)) if selected is None else selected[2]
        if selected is None:
            selected = eligible(store, path, metadata, state, time.time())
        if selected is None: raise core.StallionError('Native retirement requires an enrolled workspace stale for seven days')
        admission = store._retention()
    final = store.root / destination / workspace
    if os.path.lexists(final): raise core.StallionError('Native move destination already exists')
    completed = None
    try:
        with admission:
            protection = store.root / 'protected' / (workspace + '.json')
            with contextlib.closing(Admission(store.root)) as a:
                unbound = _move_inputs(store, a, path, metadata, target)
                if not restore and path / 'native-install.json' in a.files:
                    require(len(selected) == 4 and selected[3] == _installation_pin(a, path),
                            'binding-installation-changed')
                location_path = path / 'native-location.json'
                if location_path not in a.files and a.exists(location_path):
                    a.read(location_path)
                admitted = a.read(store._state(workspace))
                idle = _move_lifecycle(admitted, workspace, target)
                require(not a.exists(journal) and not a.exists(final), 'binding-move-owner')
                if restore:
                    require(idle is None, 'binding-move-lifecycle')
                    _protection(store, workspace, metadata, admission=a)
                else:
                    require(idle is not None and _same_evidence(admitted, semantic(state)), 'binding-move-lifecycle')
                    require(not a.exists(protection), 'binding-retirement')
                a.check()
            stale = None
            if unbound and not restore:
                # A changed anchor can invalidate an old idle baseline without
                # granting an unbound image permission to move.
                try:
                    _move_guard(_native.guarded(target, expected_anchor=idle['anchor']), target)
                except BaseException as error:
                    if not getattr(error, 'native_anchor_mismatch', False):
                        raise
                    _move_guard(getattr(error, 'native_current_guard', None), target)
                    stale = error
                else:
                    raise core.StallionError('Native retirement requires a current binding. Mount or reconcile the offline image first.')
            import uuid
            operation_id = uuid.uuid4().hex
            old_location = location(store, path, metadata)
            new_location = dict(old_location, collection=destination, parent=identity(final.parent),
                                object=target['parent'], file=target['file'], uuid=target['uuid'],
                                operation=operation_id, complete=False, guard=None)
            action = 'native-return' if restore else 'native-retire'
            details = dict(metadata=metadata, source_location=old_location,
                           destination_location=new_location, rename_attempted=False)
            intent = dict(details, operation=action, id=operation_id, target=target, workspace=workspace,
                          outcome='prepared', helpers=[], child_pending=False, previous_unresolved=None)
            move_record(intent, path, metadata, operation_id, pending=True)
            custody = _MoveCustody(a, path, metadata, intent)
            operation = _native.Operation(store, path, action, target, operation_id=operation_id,
                                          details=details, move_custody=custody)
            try:
                operation.persist()
                if not restore:
                    if os.path.lexists(protection): raise core.StallionError('Existing protection requires explicit restore')
                    marker = {'id': workspace, 'kind': 'native-owned', 'transaction': metadata['transaction'],
                              'target': metadata['native_image'], 'generation': admitted['generation'], 'retired_at': time.time()}
                    core.write_json(protection, marker)
                    custody.accept(protection, marker)
                    core.sync_directory(protection.parent)
                expected = None if restore else idle['anchor']
                def held(token):
                    if not _same_evidence(semantic(core.read_json(store._state(workspace))), admitted):
                        error = core.StallionError('Native lifecycle changed before movement')
                        error.native_lifecycle_mismatch = True
                        raise error
                    absent(store, path)
                    _no_external_references(store, target)
                    _exact_move_pairs(store, path, metadata, target)
                    _protection(store, workspace, metadata, generation=None if restore else admitted['generation'])
                    location_path = path / 'native-location.json'
                    require(not entry_exists(final) and _same_evidence(identity(final.parent), new_location['parent'])
                            and (_same_evidence(core.read_json(location_path), old_location) if entry_exists(location_path)
                                 else old_location['operation'] == metadata['transaction']), 'binding-move-location')
                    token.verify(target)
                    operation.record['rename_attempted'] = True
                    operation.persist()
                    from ._scan import move
                    custody.check_collections()
                    move(path, final)
                    token.verify(dict(target, directory=str(final)))
                    core.sync_directory(path.parent); core.sync_directory(final.parent)
                if stale is not None:
                    raise stale
                receipt = _native.guarded(target, held, expected_anchor=expected)
                _move_guard(receipt, target)
                current = dict(new_location, complete=True, guard=receipt)
                custody.path = final
                custody.write(final / 'native-location.json', current)
                operation.record['current_location'] = current
                _save_move(operation, final)
                store._open(workspace, final, metadata)
                if restore:
                    operation.record['outcome'] = 'complete'
                    operation.persist()
                    _protection(store, workspace, metadata)
                    custody.release_protection(); core.sync_directory(protection.parent)
                operation.finish()
                completed = {'restored' if restore else 'retired': workspace, 'mounted': False,
                        'next': 'sfs mount ' + workspace if restore else 'sfs restore ' + workspace,
                        'native_operation': operation.record}
                return completed
            except BaseException as error:
                # Rename may complete before its caller sees an error. Locate the
                # archive by the immutable object; the top-level journal stays fixed.
                actual = final if os.path.lexists(final) and not os.path.lexists(path) else path
                if getattr(operation, 'releasing_journal', False):
                    with contextlib.suppress(BaseException):
                        error.native_candidate_result = operation.record
                    raise
                custody.path = operation.path = actual
                operation.directory = actual / 'native-operations' / operation.record['id']
                try:
                    custody.check()
                except BaseException as secondary:
                    raise error from secondary
                receipt = getattr(error, 'native_current_guard', None)
                if (not restore and (getattr(error, 'native_anchor_mismatch', False)
                                         or getattr(error, 'native_lifecycle_mismatch', False))
                        and actual == path and _native._consumed(receipt, target)):
                    try:
                        _move_guard(receipt, target)
                        store._open(workspace, path, metadata)
                        operation.record.update(stale_reset=True, current_guard=receipt)
                        custody.check()
                        _protection(store, workspace, metadata)
                        custody.release_protection(); core.sync_directory(protection.parent)
                        operation.finish()
                        return None
                    except BaseException as reset_error:
                        if getattr(operation, 'releasing_journal', False):
                            with contextlib.suppress(BaseException):
                                reset_error.native_candidate_result = operation.record
                            raise
                        operation.record['reset_error'] = type(reset_error).__name__
                _failure(error, operation)
                raise
    except BaseException as error:
        if completed is not None:
            try:
                error.native_image_result = completed
            except BaseException:
                pass
        raise
