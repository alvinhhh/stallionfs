"""Persistent hosting identity; historical receipts keep their original targets."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

from . import core, _native, _scan, _bundle, _native_interval, _native_reconcile, _native_recovery
from ._native_create_recovery import Admission, require, pair, safe, semantic

NAME = 'native-binding.json'
KEYS = {'schema', 'epoch', 'authority', 'workspace', 'transaction', 'historical',
        'origin_target', 'stable', 'admitted_target', 'anchor', 'guard', 'complete', 'publication_file_id'}


def historical_target(path, metadata):
    old = metadata['native_image']
    return {'directory': str(path), 'component': 'image.sfs', 'parent': old['object'],
            'file': old['file'], 'uuid': old['uuid']}


def evidence(a, path, metadata):
    """Only immutable installation fields enter this digest; first use is mutable."""
    from ._native_create_recovery import origin_metadata, installed_metadata, install_proof
    created = a.read(path / 'native-create.json')
    origin = metadata.get('origin')
    require(type(origin) is dict, 'missing-origin')
    origin_metadata(origin, created)
    expected = dict(installed_metadata(origin, metadata['native_image']['parent'],
                                      metadata.get('controller_profile'), metadata.get('native_host')), state='installed')
    require(semantic(metadata) == expected, 'installed-metadata-mismatch')
    proof = a.read(path / 'native-install.json')
    install_proof(proof, expected, historical_target(path, metadata))
    return fingerprint(origin, created, proof), proof


def fingerprint(origin, created, proof):
    value = {'origin': origin, 'creation': created,
             'installation': {k: proof[k] for k in ('operation', 'id', 'transaction', 'target',
                                                  'complete', 'guard', 'previous_installation')}}
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


@contextlib.contextmanager
def descriptors(a, path, metadata):
    require(path.resolve() == path and path.name == metadata['id']
            and path.parent in (a.root / 'workspaces', a.root / 'trash'), 'binding-location')
    collection = a.directory(a.root / 'workspaces')
    a.directory(path.parent)
    directory = a.directory(path)
    fd = os.open('image.sfs', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    try:
        initial = os.fstat(fd)
        def stamp(info):
            return (pair(info), info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        def observe():
            a.check()
            infos = [os.fstat(n) for n in (collection, directory, fd)]
            named = os.stat('image.sfs', dir_fd=directory, follow_symlinks=False)
            require(safe(infos[2]) and stat.S_ISREG(infos[2].st_mode)
                    and stamp(infos[2]) == stamp(initial) and stamp(infos[2]) == stamp(named) and infos[2].st_dev == infos[0].st_dev == infos[1].st_dev,
                    'backing-substitution')
            identities = [_scan.hosting_identity(n) for n in (collection, directory, fd)]
            for identity, info in zip(identities, infos):
                require(type(identity) is dict and set(identity) == {'volume_uuid', 'file_id'}
                        and type(identity['volume_uuid']) is str
                        and re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', identity['volume_uuid'])
                        and uuid.UUID(identity['volume_uuid']).int != 0
                        and type(identity['file_id']) is int and 0 < identity['file_id'] < 1 << 64
                        and identity['file_id'] == info.st_ino, 'invalid-hosting-identity')
            require(len({i['volume_uuid'] for i in identities}) == 1, 'hosting-volume-mismatch')
            old = metadata['native_image']
            require([i['file_id'] for i in identities] == [old[k][1] for k in ('parent', 'object', 'file')],
                    'hosting-file-id-mismatch')
            stable = {'volume_uuid': identities[0]['volume_uuid'],
                      'collection': identities[0]['file_id'], 'object': identities[1]['file_id'],
                      'file': identities[2]['file_id']}
            target = {'directory': str(path), 'component': 'image.sfs', 'parent': pair(infos[1]),
                      'file': pair(infos[2]), 'uuid': old['uuid']}
            return stable, target
        stable, target = observe()
        yield stable, target, observe
        require(observe() == (stable, target), 'hosting-binding-changed')
    finally:
        os.close(fd)


_C_RECEIPT_FIELDS = {'status', 'phase', 'system_errno', 'generation', 'committed_end',
    'physical_end', 'device', 'inode', 'uuid', 'root_digest', 'coverage', 'incomplete_reason',
    'limit_reason', 'fence_attempted', 'fence_succeeded', 'transaction_active', 'poisoned'}


def _terminal_target(record, path, metadata, name, *, source=None):
    require(type(record) is dict and record.get('workspace') == path.name
            and type(name) is str and re.fullmatch('[0-9a-f]{32}', name)
            and record.get('id') == name and record.get('child_pending') is False
            and type(record.get('helpers')) is list and record['helpers'] == [],
            'binding-terminal-owner')
    target = core.native_target({'ownership': 'external-reference', 'native_image': record.get('target')})
    old = metadata['native_image']
    require(type(target) is dict and set(target) == {'directory', 'component', 'parent', 'file', 'uuid'}
            and target['directory'] == str(path if source is None else source)
            and target['component'] == 'image.sfs' and target['uuid'] == old['uuid']
            and target['parent'][1] == old['object'][1] and target['file'][1] == old['file'][1]
            and target['parent'][0] == target['file'][0]
            and all(type(n) is int and 0 <= n < 1 << 64 for k in ('parent', 'file') for n in target[k]),
            'binding-operation-target')
    return target


def _catalog_receipt(row, target, *, status, phase, coverage, limit=0):
    # The complete fixed schema emitted by _image.c:receipt, not its partial
    # allocation-failure carrier. Enum values come from filesystem/image.h.
    require(type(row) is dict and set(row) == _C_RECEIPT_FIELDS
            and all(type(row[k]) is int and 0 <= row[k] < 1 << 64
                    for k in _C_RECEIPT_FIELDS - {'uuid', 'root_digest', 'transaction_active', 'poisoned'})
            and row['status'] == status and row['phase'] in phase and row['coverage'] == coverage
            and row['limit_reason'] == limit and row['system_errno'] == 0
            and row['incomplete_reason'] == row['fence_attempted'] == row['fence_succeeded'] == 0
            and row['transaction_active'] is False and row['poisoned'] is False
            and [row['device'], row['inode']] == target['file'] and row['uuid'] == target['uuid']
            and type(row['root_digest']) is str and re.fullmatch('[0-9a-f]{64}', row['root_digest'])
            and row['physical_end'] >= row['committed_end'], 'binding-catalog-failure')


def closed_catalog_failure(record, path, metadata, name):
    """Recognize a closed structure-limit refusal without changing its failure."""
    action = record.get('operation')
    if record.get('outcome') != 'incomplete' or action not in ('native-snapshot', 'native-restore'):
        return None
    target = _terminal_target(record, path, metadata, name)
    _native_recovery.validate_intent(path.name, record)
    fields = {'operation', 'workspace', 'id', 'target', 'outcome', 'child_pending', 'helpers',
              'previous_unresolved', 'bridge_attempted', 'name', 'native_image_result', 'error'}
    if action == 'native-restore':
        fields.add('recovery_name')
    error = record.get('error')
    require(set(semantic(record)) == fields and record['bridge_attempted'] is True
            and type(error) is dict and set(error) == {'type', 'message'}
            and error['type'] == 'StallionError' and type(error['message']) is str,
            'binding-catalog-failure')
    result = record['native_image_result']
    result_fields = {'ok', 'operation', 'error_code', 'committed', 'commit_attempted', 'outcome',
        'receipt', 'opened_receipt', 'staged_receipt', 'abort_attempted', 'abort_receipt',
        'close_attempted', 'close_receipt', 'guard_close_errno', 'path_errno', 'deadline_expired',
        'interrupted', 'view', 'recovery_view', 'snapshot', 'recovery', 'snapshots', 'identity'}
    require(type(result) is dict and set(result) == result_fields and result['ok'] is False
            and result['operation'] == ('snapshot' if action == 'native-snapshot' else 'restore')
            and type(result['error_code']) is int and result['error_code'] == errno.EOVERFLOW
            and result['committed'] is False and result['commit_attempted'] is False
            and result['outcome'] == 'not_committed' and result['abort_attempted'] is False
            and result['abort_receipt'] is None and result['close_attempted'] is True
            and result['interrupted'] is False and result['deadline_expired'] is False
            and all(type(result[k]) is int and result[k] == 0
                    for k in ('guard_close_errno', 'path_errno', 'recovery_view'))
            and type(result['view']) is int and (result['view'] == 0 if action == 'native-snapshot'
                                                else 1 <= result['view'] <= 32)
            and result['snapshot'] == record['name'] and result['recovery'] == record.get('recovery_name')
            and type(result['snapshots']) is list and result['snapshots'] == []
            and _same_evidence(result['identity'], {'file': target['file'], 'uuid': target['uuid']}),
            'binding-catalog-failure')
    opened, failed, staged, closed = (result[k] for k in
        ('opened_receipt', 'receipt', 'staged_receipt', 'close_receipt'))
    _catalog_receipt(opened, target, status=0, phase={5}, coverage=2)
    _catalog_receipt(failed, target, status=5, phase={6}, coverage=0, limit=3)
    _catalog_receipt(closed, target, status=0, phase={15}, coverage=0)
    require(_same_evidence(failed, staged) and all(_same_evidence(opened[k], row[k])
            for row in (failed, closed) for k in ('generation', 'committed_end', 'physical_end', 'root_digest')),
            'binding-catalog-failure')
    return closed


def _move_guard(receipt, target):
    require(type(receipt) is dict
            and set(receipt) == _C_RECEIPT_FIELDS | {'core_consumed', 'parent_close_errno'},
            'binding-move-incomplete')
    _pair_guard(receipt, target)
    _catalog_receipt({k: receipt[k] for k in _C_RECEIPT_FIELDS}, target,
                     status=0, phase={15}, coverage=0)


def _move_document(value):
    require(type(value) is dict and type(value.get('format', 1)) is int
            and value.get('format', 1) == 1, 'binding-move-location')
    return semantic(value)


def move_location(value, saved, name, target):
    current = _move_document(value)
    _move_guard(current.get('guard'), target)
    require(_same_evidence(current, dict(semantic(saved), operation=name, complete=True,
                                         guard=current['guard'])), 'binding-move-location')
    return current


def _move_failure_guard(value, *, entered_target=None):
    # Failure diagnostics can include an unsuccessful close or only a parent
    # close error. They never establish the location of a resource.
    require(type(value) is dict and type(value.get('parent_close_errno')) is int
            and 0 <= value['parent_close_errno'] < 1 << 31, 'binding-move-failure')
    if value.get('core_consumed') is False:
        require(entered_target is None and set(value) == {'core_consumed', 'core_receipt', 'parent_close_errno'}
                and value['core_receipt'] is None and value['parent_close_errno'] > 0,
                'binding-move-failure')
        return
    require(value.get('core_consumed') is True
            and set(value) == _C_RECEIPT_FIELDS | {'core_consumed', 'parent_close_errno'}
            and all(type(value[k]) is int and 0 <= value[k] < 1 << 64 for k in _C_RECEIPT_FIELDS -
                    {'uuid', 'root_digest', 'transaction_active', 'poisoned'})
            and value['phase'] == 15 and value['status'] <= 15 and value['system_errno'] < 1 << 31
            and (value['status'] != 0 or value['system_errno'] == 0)
            and value['coverage'] == value['incomplete_reason'] == value['limit_reason'] == 0
            and value['fence_attempted'] == value['fence_succeeded'] == 0
            and value['physical_end'] >= value['committed_end']
            and all(type(value[k]) is bool for k in ('transaction_active', 'poisoned'))
            and all(type(value[k]) is str and re.fullmatch('[0-9a-f]{%d}' % length, value[k])
                    for k, length in (('uuid', 32), ('root_digest', 64))), 'binding-move-failure')
    # Admission can fail on another file. The rename callback can only run
    # with the verified target open.
    if entered_target is not None:
        require([value['device'], value['inode']] == entered_target['file']
                and value['uuid'] == entered_target['uuid'], 'binding-move-failure')


def move_record(record, path, metadata, name, *, pending=False):
    """Validate the original disposition independently of a later resolution."""
    action = record.get('operation')
    source = 'workspaces' if action == 'native-retire' else 'trash'
    destination = 'trash' if source == 'workspaces' else 'workspaces'
    require(path.parent.name in ('workspaces', 'trash'), 'binding-move-location')
    historical = path.parent.parent / source / path.name
    target = _terminal_target(record, path, metadata, name, source=historical)
    _native_recovery.validate_intent(path.name, record, moving=True)
    require(action in _native_recovery.MOVES and record.get('previous_unresolved') is None
            and _same_evidence(_move_document(record.get('metadata')), semantic(metadata))
            and metadata.get('ownership') == 'store-created' and metadata.get('backend') == 'native-image'
            and type(metadata.get('transaction')) is str and re.fullmatch('[0-9a-f]{32}', metadata['transaction']),
            'binding-move-owner')
    locations = {}
    keys = {'schema', 'workspace', 'transaction', 'origin_target', 'collection', 'parent',
            'object', 'file', 'uuid', 'operation', 'complete', 'guard'}
    for key, collection in (('source_location', source), ('destination_location', destination)):
        value = _move_document(record.get(key))
        require(set(value) == keys and type(value['schema']) is int and value['schema'] == 1
                and value['workspace'] == path.name and value['transaction'] == metadata['transaction']
                and _same_evidence(value['origin_target'], metadata['native_image'])
                and value['collection'] == collection and _same_evidence(value['object'], target['parent'])
                and _same_evidence(value['file'], target['file']) and value['uuid'] == target['uuid']
                and type(value['parent']) is list and len(value['parent']) == 2
                and all(type(n) is int and 0 <= n < 1 << 64 for n in value['parent'])
                and value['parent'][0] == target['parent'][0]
                and type(value['operation']) is str and re.fullmatch('[0-9a-f]{32}', value['operation']),
                'binding-move-location')
        locations[key] = value
    old, new = locations['source_location'], locations['destination_location']
    require(old['complete'] is True and type(old['guard']) is dict
            and new['complete'] is False and new['guard'] is None and new['operation'] == name,
            'binding-move-location')
    _move_guard(old['guard'], target)
    workspace_location = old if source == 'workspaces' else new
    require(_same_evidence(workspace_location['parent'], metadata['native_image']['parent'])
            and _same_evidence(target, historical_target(historical, metadata))
            and old['operation'] != name and name != metadata['transaction']
            and (source == 'workspaces' or old['operation'] != metadata['transaction'])
            and old['parent'][1] != new['parent'][1], 'binding-move-location')
    fields = {'operation', 'workspace', 'id', 'target', 'outcome', 'child_pending', 'helpers',
              'previous_unresolved', 'metadata', 'source_location', 'destination_location', 'rename_attempted'}
    outcome = record['outcome']
    attempted = record['rename_attempted']
    current = None
    if 'stale_reset' in record:
        fields.update(('stale_reset', 'current_guard'))
        require(record['stale_reset'] is True and action == 'native-retire' and not attempted
                and outcome != 'prepared', 'binding-move-incomplete')
        _move_guard(record.get('current_guard'), target)
    elif 'current_location' in record:
        fields.add('current_location')
        require(attempted, 'binding-move-incomplete')
        current = move_location(record['current_location'], new, name, target)
    else:
        require(outcome != 'complete', 'binding-move-incomplete')

    if outcome == 'incomplete':
        fields.add('error')
        error = record.get('error')
        require(type(error) is dict and set(error) == {'type', 'message'}
                and all(type(v) is str for v in error.values()), 'binding-move-failure')
        # One original guard either raised, failed its postcondition or
        # returned successfully before publication. Recovery has its own guard.
        require(len({'current_location', 'failed_current_guard', 'native_image_result'}.intersection(record)) <= 1,
                'binding-move-failure')
        if 'failed_current_guard' in record:
            fields.add('failed_current_guard')
            _move_failure_guard(record['failed_current_guard'], entered_target=target if attempted else None)
        if 'native_image_result' in record:
            fields.add('native_image_result')
            result = record['native_image_result']
            # guarded checks this only after the callback and C close return.
            require(attempted and error['type'] == 'StallionError'
                    and type(result) is dict and set(result) == {'current_guard'}, 'binding-move-failure')
            failed = result['current_guard']
            _move_failure_guard(failed, entered_target=target)
            require(failed['status'] == failed['parent_close_errno'] == 0
                    and not _native._consumed(failed, target), 'binding-move-failure')
        if 'reset_error' in record:
            fields.add('reset_error')
            require(action == 'native-retire' and not attempted and type(record['reset_error']) is str,
                    'binding-move-failure')
            _move_guard(record.get('failed_current_guard'), target)
        if 'stale_reset' in record:
            require('reset_error' in record and _same_evidence(record['failed_current_guard'],
                    record['current_guard']), 'binding-move-failure')

    if 'recovery_failures' in record:
        fields.update(('recovery_failures', 'last_recovery_error'))
        error = record.get('last_recovery_error')
        require(type(record['recovery_failures']) is int and record['recovery_failures'] > 0
                and type(error) is dict and set(error) == {'type', 'message', 'guard'}
                and type(error['type']) is str and type(error['message']) is str, 'binding-move-failure')
        if error['guard'] is not None:
            _move_failure_guard(error['guard'])

    if 'resolution' in record:
        fields.add('resolution')
        resolution = record['resolution']
        require(type(resolution) is dict and set(resolution) == {'prior_outcome', 'current_location'}
                and resolution['prior_outcome'] == outcome, 'binding-move-resolution')
        resolved = resolution['current_location']
        require(type(resolved) is dict, 'binding-move-resolution')
        at_source = resolved.get('collection') == source
        require((at_source and current is None and 'native_image_result' not in record)
                or (not at_source and attempted), 'binding-move-resolution')
        current = move_location(resolved, old if at_source else new, name, target)
    else:
        require(pending or (outcome == 'complete' and 'recovery_failures' not in record),
                'binding-move-incomplete')
    require(set(_move_document(record)) == fields, 'binding-move-incomplete')
    return current


def terminal_move(record, path, metadata, name):
    if record.get('operation') not in _native_recovery.MOVES:
        return False
    move_record(record, path, metadata, name)
    return True


def completed_operation(record, path, metadata, name):
    """Admit archived terminal evidence against its own historical target."""
    from . import _native_recovery as recovery
    require(record.get('workspace') == path.name and record.get('id') == name
            and record.get('outcome') == 'complete' and record.get('child_pending') is False,
            'binding-unresolved-resources')
    if terminal_move(record, path, metadata, name):
        return
    target = core.native_target({'ownership': 'external-reference', 'native_image': record.get('target')})
    old = metadata['native_image']
    require(target['directory'] == str(path) and target['component'] == 'image.sfs'
            and target['uuid'] == old['uuid'] and target['parent'][1] == old['object'][1]
            and target['file'][1] == old['file'][1] and target['parent'][0] == target['file'][0],
            'binding-operation-target')
    action = record.get('operation')
    if action in recovery.CATALOG:
        recovery.validate_intent(path.name, record)
        result = record.get('native_image_result')
        mutation = action != 'native-catalog-observe'
        require(record.get('bridge_attempted') is True and type(result) is dict,
                'binding-operation-incomplete')
        require(result.get('ok') is True and result.get('operation') == {
                    'native-catalog-observe': 'snapshots', 'native-snapshot': 'snapshot',
                    'native-restore': 'restore'}[action]
                and result.get('committed') is mutation and result.get('commit_attempted') is mutation
                and result.get('outcome') == ('committed' if mutation else 'not_committed')
                and result.get('close_attempted') is True and result.get('abort_attempted') is False
                and all(type(result.get(k)) is int and result[k] == 0
                        for k in ('error_code', 'guard_close_errno', 'path_errno'))
                and result.get('interrupted') is False and result.get('deadline_expired') is False
                and result.get('response_complete', True) is True
                and result.get('snapshot') == record.get('name')
                and result.get('recovery') == record.get('recovery_name'), 'binding-operation-incomplete')
        receipt, closed = result.get('receipt'), result.get('close_receipt')
        require(type(receipt) is dict and type(closed) is dict, 'binding-operation-incomplete')
        anchor = {k: receipt.get(k) for k in ('generation', 'committed_end', 'root_digest')}
        require(recovery._valid_anchor(anchor) and all(
            type(row.get('status')) is int and row['status'] == 0
            and row.get('poisoned') is False and row.get('transaction_active') is False
            and [row.get('device'), row.get('inode')] == target['file'] and row.get('uuid') == target['uuid']
            and all(row.get(k) == v for k, v in anchor.items()) for row in (receipt, closed)),
            'binding-operation-incomplete')
    elif action in recovery.COMPOUND:
        recovery.validate_compound(path.name, record, metadata.get('transaction'))
        _native.check_helpers(record, {'verify-package', 'discover', 'unmount', 'mount'})
        require(all(h.get('outcome') in ('success', 'error', 'not-launched') for h in record['helpers']),
                'binding-operation-incomplete')
        # Its catalog transaction has the same bridge receipt contract as an
        # offline operation. Validate those bytes without changing the archive.
        completed_operation(dict(record, operation='native-snapshot' if action == recovery.COMPOUND[0]
                                 else 'native-restore', helpers=[]), path, metadata, name)
        require(recovery._confirmed_bridge(record) and record['phase'] == 'final-verified',
                'binding-operation-incomplete')
        row = record['final_evidence']['observation']
        if record['originally_mounted']:
            require(recovery._mount_completion_evidence(record, row), 'binding-operation-incomplete')
            last = len(record['remount_attempts']) - 1
            require(any(h.get('stage') == 'remount' and h.get('attempt') == last and h.get('label') == 'mount'
                        and h.get('outcome') == 'success' and h.get('returncode') == 0 for h in record['helpers']),
                    'binding-operation-incomplete')
        else:
            require(row is None, 'binding-operation-incomplete')
    elif action in ('native-mount', 'native-unmount'):
        _native.check_pending(path.name, record)
        require(_native._consumed(record.get('current_guard'), target)
                and 'observed_mount' in record, 'binding-operation-incomplete')
        helpers = record['helpers']
        require(all(h.get('outcome') == 'success' and h.get('returncode') == 0 for h in helpers),
                'binding-operation-incomplete')
        if action == 'native-mount':
            require(record.get('mount_attempted') is True and type(record['observed_mount']) is dict
                    and [h['label'] for h in helpers] == ['verify-package', 'discover', 'mount'],
                    'binding-operation-incomplete')
        else:
            require(record['observed_mount'] is None and (
                record.get('already_absent') is True and record.get('before_mount') is None and helpers == []
                or type(record.get('before_mount')) is dict and [h['label'] for h in helpers] == ['unmount']),
                'binding-operation-incomplete')
    else:
        require(False, 'binding-unresolved-resources')


def exclusions(store, a, path, metadata, *, reconciliation=None):
    """No stale ownership or mount evidence can authorize a new epoch/translation."""
    require(path.parent == a.root / 'workspaces', 'binding-moved')
    require(not a.exists(a.root / 'journals' / (path.name + '.json')), 'binding-pending-operation')
    for parent in ('protected', 'trash'):
        require(not os.path.lexists(a.root / parent / (path.name + ('.json' if parent == 'protected' else ''))),
                'binding-retirement')
    store._no_mounts(path)
    require(not a.names(path / 'volume'), 'occupied-volume')
    from ._native_interval import load
    if reconciliation is not None and reconciliation.get('complete') is True:
        from ._native_reconcile import validate_scope
        validate_scope(a, path, metadata, reconciliation)
    records = load(a, path)
    mounted = a.read(path / 'native-mount.json') if a.exists(path / 'native-mount.json') else None
    proof = a.read(path / 'native-install.json')
    if a.exists(path / 'native-location.json') or any(
            row.get('operation') in _native_recovery.MOVES for row in records.values()):
        # A returned legacy image can enroll at its original identity only.
        # The location chain never supplies an ordinary mount close.
        _native_recovery._exact_move_pairs(store, path, metadata, historical_target(path, metadata))
        _native_recovery.move_history(store, a, path, metadata, records, proof)
    return archive_anchor(records, path, metadata, mounted, proof, reconciliation=reconciliation)


def _same_evidence(left, right):
    """Compare full JSON evidence without Python's numeric type coercion."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(_same_evidence(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(_same_evidence(a, b) for a, b in zip(left, right))
    return left == right


def _pair_guard(receipt, target):
    """Validate each exceptional close independently before comparing witnesses."""
    from ._native_recovery import _valid_anchor
    require(type(receipt) is dict, 'binding-resolution-guard')
    anchor = {k: receipt.get(k) for k in ('generation', 'committed_end', 'root_digest')}
    require(_valid_anchor(anchor) and type(receipt.get('uuid')) is str
            and all(type(receipt.get(k)) is int and receipt[k] == 0
                    for k in ('status', 'parent_close_errno'))
            and all(type(receipt.get(k)) is int and 0 <= receipt[k] < 1 << 64
                    for k in ('device', 'inode'))
            and ('physical_end' not in receipt or type(receipt['physical_end']) is int
                 and receipt['committed_end'] <= receipt['physical_end'] < 1 << 64)
            and _native._consumed(receipt, target), 'binding-resolution-guard')



def _chain_observation(row, path, metadata):
    """Return only independently typed mount authority, never source text."""
    if row is None:
        return None
    profile = metadata.get('controller_profile')
    require(type(profile) is str and profile in _native.PROFILES, 'binding-operation-profile')
    require(type(row) is dict and type(row.get('path')) is str
            and row['path'] == str(path / 'volume')
            and type(row.get('filesystem')) is str
            and row['filesystem'] == _native.PROFILES[profile]['type']
            and type(row.get('owner')) is int and row['owner'] == os.getuid()
            and type(row.get('flags')) is int
            and type(row.get('fsid')) is list and len(row['fsid']) == 2
            and all(type(n) is int for n in row['fsid'])
            and row.get('readonly') is False and row.get('ignore_ownership') is False,
            'binding-resolution-observation')
    return {key: row[key] for key in ('path', 'filesystem', 'owner', 'flags', 'fsid')}


def _chain_member(record, path, metadata, name):
    """Validate an ordinary exceptional member without changing its outcome."""
    require(record.get('id') == name and record.get('workspace') == path.name
            and record.get('outcome') in ('incomplete', 'complete')
            and record.get('operation') in ('native-mount', 'native-unmount')
            and not any(k in record for k in ('observation_error', 'receipt_error'))
            and ('protocol' not in record or type(record['protocol']) is int
                 and record['protocol'] in (2, 3)), 'binding-unresolved-resources')
    _native.check_pending(path.name, record)
    target = core.native_target({'ownership': 'external-reference', 'native_image': record.get('target')})
    old = metadata['native_image']
    require(target['directory'] == str(path) and target['component'] == 'image.sfs'
            and target['uuid'] == old['uuid'] and target['parent'][1] == old['object'][1]
            and target['file'][1] == old['file'][1] and target['parent'][0] == target['file'][0],
            'binding-operation-target')
    require('observed_mount' in record, 'binding-resolution-observation')
    after = _chain_observation(record['observed_mount'], path, metadata)
    guard = record.get('current_guard')
    if 'current_guard' in record:
        _pair_guard(guard, target)
    if 'failed_current_guard' in record:
        _pair_guard(record['failed_current_guard'], target)
        require(guard is not None and _same_evidence(guard, record['failed_current_guard']),
                'binding-resolution-guard')
    helpers = record['helpers']
    require(all(k not in record or type(record[k]) is bool for k in
                ('mount_attempted', 'already_absent')), 'binding-operation-incomplete')
    if 'protocol' not in record and any(any(k in h for k in
            ('streams_eof', 'streams_durable', 'output_bytes')) for h in helpers):
        _native.check_helpers(dict(record, protocol=2), {'verify-package', 'discover', 'mount', 'unmount'})
    require(all(not any(k in h for k in ('receipt_error', 'collector_error', 'stream_close_errors',
                'interrupted', 'stop_errors')) for h in helpers), 'binding-operation-incomplete')
    require(all(h['outcome'] in ('success', 'error', 'not-launched') for h in helpers)
            and all(h['outcome'] == 'success' for h in helpers[:-1]), 'binding-operation-incomplete')
    profile = metadata.get('controller_profile')
    require(type(profile) is str and profile in _native.PROFILES, 'binding-operation-profile')
    if record['operation'] == 'native-mount':
        labels = ['verify-package', 'discover', 'mount']
        require(guard is not None and len(helpers) <= 3
                and [h['label'] for h in helpers] == labels[:len(helpers)], 'binding-operation-incomplete')
        for h in helpers:
            if h['label'] == 'mount':
                require(record.get('mount_attempted') is True, 'binding-mount-argv')
                from ._native_activation import validate_helper
                validate_helper(record, h, _native.PROFILES[profile]['type'], path, metadata.get('transaction'), guard)
            elif h['label'] == 'discover':
                require(len(h['argv']) == 2 and h['argv'][1] == '--discover-json'
                        and Path(h['argv'][0]).is_absolute()
                        and Path(h['argv'][0]).name == 'StallionFS'
                        and Path(h['argv'][0]).parent.name == 'MacOS', 'binding-mount-argv')
            else:
                # Package argv contains the historical signed app location.
                require(len(h['argv']) == 7
                        and h['argv'] == _native.package_argv(Path(h['argv'][-1]) / 'Contents/MacOS/StallionFS'),
                        'binding-mount-argv')
        if helpers:
            host = str(Path(helpers[0]['argv'][-1]) / 'Contents/MacOS/StallionFS')
            require('native_host' not in metadata or metadata['native_host'] == host, 'binding-mount-argv')
            if len(helpers) >= 2:
                require(helpers[1]['argv'] == [host, '--discover-json'], 'binding-mount-argv')
        if after is not None:
            require(len(helpers) == 3, 'binding-operation-incomplete')
        if record['outcome'] == 'complete' and 'write_probe' in record:
            probe = record['write_probe']
            require(type(probe) is dict and probe.get('complete') is True
                    and type(probe.get('path')) is str
                    and Path(probe['path']).parent == path / 'volume/repo'
                    and re.fullmatch(r'\.stallionfs-write-[0-9a-f]{32}', Path(probe['path']).name),
                    'binding-operation-incomplete')
        return None, after, guard, False
    require('before_mount' in record, 'binding-resolution-observation')
    before = _chain_observation(record['before_mount'], path, metadata)
    if before is None:
        require(record.get('already_absent') is True and helpers == []
                and after is None, 'binding-operation-incomplete')
    else:
        require(len(helpers) == 1 and helpers[0]['label'] == 'unmount'
                and helpers[0]['argv'] == ['/sbin/umount', str(path / 'volume')], 'binding-operation-incomplete')
        if helpers[0]['outcome'] == 'success':
            require(after is None, 'binding-operation-incomplete')
        else:
            require(record['outcome'] == 'incomplete' and guard is None
                    and _same_evidence(before, after), 'binding-operation-incomplete')
    if after is None and guard is None:
        # Absence is not a consumed close. Only versioned incomplete evidence
        # may await a fresh guard; Index validates its exact interval ancestry.
        from ._native_interval import versioned
        require(record['outcome'] == 'incomplete' and versioned(record),
                'binding-operation-incomplete')
    return before, after, guard, after is None and guard is not None


def _mount_acceptance(record, proof, path):
    """The producer persists initial acceptance before completing its mount."""
    require(type(proof) is dict and proof.get('first_mount_attempted') is True,
            'binding-initial-acceptance')
    first = proof.get('first_use')
    require(type(first) is dict and first.get('accepted') is True
            and type(first.get('operation')) is str
            and re.fullmatch('[0-9a-f]{32}', first['operation']), 'binding-initial-acceptance')
    probe = first.get('write_probe')
    require(type(probe) is dict and probe.get('complete') is True
            and type(probe.get('path')) is str
            and Path(probe['path']).parent == path / 'volume/repo'
            and re.fullmatch(r'\.stallionfs-write-[0-9a-f]{32}', Path(probe['path']).name),
            'binding-initial-acceptance')
    if first['operation'] == record['id']:
        require(_same_evidence(record.get('write_probe'), probe), 'binding-initial-acceptance')
    else:
        # _usable(initial=False) never emits a probe. A different initial
        # identity cannot explain a probe on this completed operation.
        require('write_probe' not in record, 'binding-initial-acceptance')


def archive_anchor(records, path, metadata, mounted, proof=None, *, reconciliation=None, collect_legacy=False):
    """Validate an Admission-bounded archive map without following any stored paths."""
    from ._native_interval import correlate_marker
    if mounted is not None:
        correlate_marker(records, mounted, path, metadata)
    closed = []
    incoming = {}
    paths = {str(path / 'native-operations' / name / 'record.json'): name for name in records}
    for name, record in records.items():
        require(type(name) is str and re.fullmatch('[0-9a-f]{32}', name)
                and type(record) is dict, 'binding-operation-schema')
        reference = record.get('previous_unresolved')
        if type(reference) is dict:
            # Count malformed incoming edges too, before judging their authority.
            targets = set()
            if type(reference.get('id')) is str and reference['id'] in records:
                targets.add(reference['id'])
            if type(reference.get('record')) is str and reference['record'] in paths:
                targets.add(paths[reference['record']])
            for target in targets:
                incoming.setdefault(target, []).append(name)
    exceptional = set()
    successor = {}
    for name, record in records.items():
        if terminal_move(record, path, metadata, name):
            require(name not in incoming, 'binding-move-owner')
            continue
        if record.get('outcome') == 'complete':
            completed_operation(record, path, metadata, name)
            if record['operation'] in ('native-snapshot', 'native-restore', 'native-catalog-observe',
                                       'native-mounted-snapshot', 'native-mounted-restore'):
                closed.append(record['native_image_result']['close_receipt'])
        elif closed_catalog_failure(record, path, metadata, name) is not None:
            # The failed mutation remains failed. Its own clean close, not a
            # later observation, proves that this archive owns no open resource.
            closed.append(record['native_image_result']['close_receipt'])
        else:
            exceptional.add(name)
            candidates = incoming.get(name, [])
            require(len(candidates) == 1 and candidates[0] != name, 'binding-resolution-edge')
            successor[name] = candidates[0]
    # Walk each suffix once; no recursion or ordering/timestamp assumptions.
    resolved = set()
    used = set()
    for start in exceptional:
        trail, visiting = [], set()
        current = start
        while current not in resolved:
            require(current not in visiting, 'binding-resolution-edge')
            visiting.add(current)
            trail.append(current)
            used.add(current)
            if current not in exceptional:
                require(records[current].get('outcome') == 'complete'
                        and records[current].get('operation') in ('native-mount', 'native-unmount'),
                        'binding-resolution-edge')
                break
            current = successor[current]
        resolved.update(trail)
    # Check every used incoming reference, including completed boundaries.
    pending = list(used)
    predecessors = {}
    while pending:
        name = pending.pop()
        record = records[name]
        require('previous_unresolved' in record, 'binding-resolution-edge')
        reference = record['previous_unresolved']
        if reference is None:
            continue
        require(type(reference) is dict and type(reference.get('id')) is str
                and re.fullmatch('[0-9a-f]{32}', reference['id'])
                and reference['id'] in records and reference['id'] != name, 'binding-resolution-edge')
        previous = reference['id']
        prior = records[previous]
        expected = dict(operation=prior.get('operation'), id=previous, outcome=prior.get('outcome'),
                        record=str(path / 'native-operations' / previous / 'record.json'))
        require(_same_evidence(reference, expected) and incoming.get(previous) == [name]
                and _same_evidence(record.get('target'), prior.get('target')), 'binding-resolution-edge')
        predecessors[name] = previous
        if previous not in used:
            require(prior.get('outcome') == 'complete', 'binding-resolution-edge')
            used.add(previous)
            pending.append(previous)
    members = {name: _chain_member(records[name], path, metadata, name) for name in used}
    require(mounted is not None or not any(records[n]['outcome'] == 'complete'
            and records[n]['operation'] == 'native-mount' for n in used), 'binding-missing-closed-anchor')
    completed_mounts = [n for n in used if records[n]['outcome'] == 'complete'
                        and records[n]['operation'] == 'native-mount']
    for name in completed_mounts:
        _mount_acceptance(records[name], proof, path)
    from ._native_interval import Index
    intervals = Index(records, path, metadata)
    require(not intervals.open, 'binding-open-interval')
    for name in intervals.origins:
        if records[name]['outcome'] == 'complete':
            _mount_acceptance(records[name], proof, path)
    closed.extend(intervals.closed_guards)
    legacy = set(completed_mounts) - intervals.origins.keys()
    if legacy:
        from ._native_reconcile import legacy_closes
        closed.extend(legacy_closes(records, path, metadata, legacy))
        require(type(reconciliation) is dict and legacy <= set(reconciliation['scope']['endpoints']),
                'binding-close-continuity-unproven')
        closed.append(reconciliation['guard'])
    for name in set(completed_mounts) - legacy:
        require(name in intervals.closes, 'binding-close-continuity-unproven')
    if intervals.origins or mounted is not None and 'lifecycle_version' in mounted:
        require(type(mounted) is dict and type(mounted.get('operation')) is str
                and mounted['operation'] in records, 'binding-resolution-marker')
        current = records[mounted['operation']]
        completed_operation(current, path, metadata, current['id'])
        require(_same_evidence(current.get('target'), mounted.get('target'))
                and _same_evidence(current.get('current_guard'), mounted.get('current_guard'))
                and _same_evidence(current.get('ordinary_interval'), mounted.get('ordinary_interval')),
                'binding-resolution-marker')
    # Propagate only witnessed guards along each explicit linear sequence.
    following = {previous: name for name, previous in predecessors.items()}
    seen = set()
    for root in used - predecessors.keys():
        current, previous_after, last_guard = root, None, None
        first = True
        while current is not None:
            require(current not in seen, 'binding-resolution-edge')
            seen.add(current)
            before, after, guard, is_close = members[current]
            if not first:
                require(_same_evidence(previous_after, before), 'binding-resolution-observation')
            if guard is not None and last_guard is not None:
                if before is None and current not in intervals.fresh_resolutions:
                    require(_same_evidence(guard, last_guard), 'binding-resolution-guard')
                else:
                    require(guard['generation'] >= last_guard['generation'], 'binding-resolution-guard')
                    if guard['generation'] == last_guard['generation']:
                        require(all(_same_evidence(guard[k], last_guard[k]) for k in
                                    ('generation', 'committed_end', 'root_digest')), 'binding-conflicting-anchors')
            if guard is not None:
                last_guard = guard
            if is_close:
                closed.append(guard)
            if mounted is not None and mounted.get('operation') == current:
                target = core.native_target({'ownership': 'external-reference', 'native_image': mounted.get('target')})
                _pair_guard(mounted.get('current_guard'), target)
                require(is_close and _same_evidence(mounted['target'], records[current]['target'])
                        and _same_evidence(mounted['current_guard'], guard), 'binding-resolution-marker')
            previous_after, first = after, False
            current = following.get(current)
    require(seen == used, 'binding-resolution-edge')
    if mounted is not None:
        require(mounted.get('state') == 'absent' and type(mounted.get('target')) is dict
                and mounted['target']['uuid'] == metadata['native_image']['uuid']
                and mounted['target']['file'][1] == metadata['native_image']['file'][1]
                and _native._consumed(mounted.get('current_guard'), mounted['target']), 'binding-mount-uncertain')
        closed.append(mounted['current_guard'])
    else:
        require(type(proof) is dict and proof.get('first_mount_attempted') is False,
                'binding-missing-closed-anchor')
        closed.append(proof['guard'])
    # Catalog commits advance the generation after an ordinary unmount. Use
    # affirmative close evidence for the newest generation without rewriting
    # that unmount or granting it a fresh cleanup timestamp.
    from ._native_recovery import _valid_anchor
    anchors = {}
    for receipt in closed:
        anchor = {k: receipt.get(k) for k in ('generation', 'committed_end', 'root_digest')}
        require(_valid_anchor(anchor), 'binding-missing-closed-anchor')
        generation = anchor['generation']
        require(generation not in anchors or anchors[generation] == anchor, 'binding-conflicting-anchors')
        anchors[generation] = anchor
    result = max(closed, key=lambda receipt: receipt['generation'])
    return (result, legacy) if collect_legacy else result


def validate(record, metadata, digest):
    require(type(record) is dict and type(record.get('schema')) is int
            and (record['schema'] == 1 and set(record) == KEYS
                 and record.get('authority') in ('installation', 'current-image-adoption')
                 or record['schema'] == 2 and set(record) == KEYS | {'basis'}
                 and record.get('authority') == 'legacy-offline-reconciliation') and record['complete'] is True
            and type(record['publication_file_id']) is int and 0 < record['publication_file_id'] < 1 << 64
            and record['authority'] in ('installation', 'current-image-adoption', 'legacy-offline-reconciliation')
            and isinstance(record['epoch'], str) and re.fullmatch('[0-9a-f]{32}', record['epoch'])
            and record['workspace'] == metadata['id'] and record['transaction'] == metadata['transaction']
            and record['origin_target'] == metadata['native_image'] and record['historical'] == digest,
            'invalid-native-binding')
    stable = record['stable']
    require(type(stable) is dict and set(stable) == {'volume_uuid', 'collection', 'object', 'file'}
            and type(stable['volume_uuid']) is str
            and re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', stable['volume_uuid'])
            and uuid.UUID(stable['volume_uuid']).int != 0
            and all(type(stable[k]) is int and 0 < stable[k] < 1 << 64 for k in ('collection', 'object', 'file'))
            and [stable[k] for k in ('collection', 'object', 'file')]
                == [metadata['native_image'][k][1] for k in ('parent', 'object', 'file')],
            'invalid-native-binding')
    core.native_target({'ownership': 'external-reference', 'native_image': record['admitted_target']})
    admitted = record['admitted_target']
    require(admitted['parent'][1] == stable['object'] and admitted['file'][1] == stable['file']
            and admitted['uuid'] == metadata['native_image']['uuid'] and admitted['component'] == 'image.sfs'
            and Path(admitted['directory']).name == metadata['id']
            and Path(admitted['directory']).parent.name == 'workspaces', 'invalid-native-binding')
    from ._native_recovery import _valid_anchor
    require(_valid_anchor(record['anchor']) and _native._consumed(record['guard'], record['admitted_target'], record['anchor']),
            'incomplete-native-binding')


def resolve(store, path, metadata, *, admission=None, _initial_move=None):
    """Return a live target. No binding is written by read-only resolution."""
    a = admission or Admission(store.root)
    try:
        binding = path / NAME
        if not a.exists(binding):
            # A pre-binding archive can outlive its journal. Preserve the idle
            # baseline until explicit restore has established the live owner.
            if not a.exists(path / 'native-operations'):
                return None
            journal = a.root / 'journals' / (path.name + '.json')
            pending = _initial_move
            if pending is None and a.exists(journal):
                pending = a.read(journal)
            initializing = _initial_move['id'] if _initial_move is not None else None
            for name, row in _native_interval.load(a, path, initializing=initializing).items():
                if row.get('operation') in _native_recovery.MOVES:
                    live = (pending is not None and pending.get('id') == name
                            and pending.get('operation') == row['operation'])
                    if live:
                        move_record(pending, path, metadata, name, pending=True)
                    move_record(row, path, metadata, name, pending=live)
            return None
        digest, proof = evidence(a, path, metadata)
        record = a.read(binding)
        validate(record, metadata, digest)
        require(a.files[binding][0][1] == record['publication_file_id'], 'binding-publication-substitution')
        require(record['admitted_target']['directory'] == str(a.root / 'workspaces' / path.name),
                'binding-store-location-changed')
        with descriptors(a, path, metadata) as (stable, target, observe):
            expected = record['stable']
            require(stable == expected, 'hosting-identity-changed')
            mounted_path = path / 'native-mount.json'
            has_marker = a.exists(mounted_path)
            mounted = a.read(mounted_path) if has_marker else {}
            from ._native_interval import correlate_marker, load, pending_ordinary
            journal = a.root / 'journals' / (path.name + '.json')
            pending = a.read(journal) if a.exists(journal) else None
            initializing = None
            if _initial_move is not None:
                require(pending is None or _same_evidence(pending, dict(_initial_move, initializing=True)),
                        'binding-move-owner')
                if pending is not None:
                    initializing = _initial_move['id']
                pending = _initial_move
            records = load(a, path, initializing=initializing)
            # Retained receipts keep their original workspace paths after a
            # managed move. Validate that historical identity without changing
            # it into current relocation or destructive authority.
            history_path = a.root / 'workspaces' / path.name
            # Correlate before excluding the live move. A marker naming that
            # intent must never fall back to the pre-archive legacy rules.
            correlate_marker(records, mounted, history_path, metadata, pending)
            reconciliation = None
            if record['schema'] == 2:
                reconciliation = _native_reconcile.read_basis(a, path, metadata, record['basis'], records=records)
                require(_same_evidence(stable, reconciliation['scope']['stable'])
                        and _same_evidence(record['admitted_target'], reconciliation['scope']['target']),
                        'reconciliation-host-changed')
                owner = mounted.get('operation')
                if owner not in records or any(row['id'] == owner for row in reconciliation['scope']['inventory']):
                    require(has_marker and _same_evidence(mounted, reconciliation['marker'])
                            and a.raw_hashes[mounted_path] == reconciliation['marker_hash'],
                            'binding-resolution-marker')
            moving = pending is not None and pending.get('operation') in _native_recovery.MOVES
            if moving:
                # The live intent is checked by explicit recovery. It cannot
                # stand in for a terminal row or hide any other pending owner.
                name = pending.get('id')
                require(type(name) is str and name != mounted.get('operation')
                        and (reconciliation is None or all(row['id'] != name for row in reconciliation['scope']['inventory'])),
                        'binding-move-owner')
                if name in records:
                    require(records[name].get('operation') == pending['operation'], 'binding-move-owner')
                    move_record(records.pop(name), history_path, metadata, name, pending=True)
                else:
                    require(name == initializing, 'binding-move-owner')
            if reconciliation is not None and (moving or pending is None and
                    _native.observe(path / 'volume', metadata['controller_profile']) is None):
                store._no_mounts(path)
                require(not a.names(path / 'volume'), 'occupied-volume')
                archive_anchor(records, history_path, metadata, mounted if has_marker else None,
                               proof, reconciliation=reconciliation)
            if moving or reconciliation is not None or a.exists(path / 'native-location.json') or any(
                    row.get('operation') in _native_recovery.MOVES for row in records.values()):
                _native_recovery.move_history(store, a, path, metadata, records, proof,
                                              pending=pending if moving else None)
            translated = target['file'][0] != record['admitted_target']['file'][0]
            if translated:
                require(pending is None or _same_evidence(pending.get('target'), target), 'binding-pending-operation')
                location_path = path / 'native-location.json'
                location = a.read(location_path) if a.exists(location_path) else {}
                located = (location.get('complete') is True and location.get('object') == target['parent']
                           and location.get('file') == target['file'] and location.get('uuid') == target['uuid']
                           and _native._consumed(location.get('guard'), target))
                if mounted.get('target') != target and not located:
                    if pending is None:
                        exclusions(store, a, path, metadata, reconciliation=reconciliation)
                    else:
                        pending_ordinary(records, pending, path, metadata)
                elif mounted.get('state') != 'mounted' and not located:
                    require(mounted.get('state') == 'absent' and _native._consumed(mounted.get('current_guard'), target),
                            'binding-mount-uncertain')
            # A mounted image cannot acquire an offline guard. Its exact live
            # target still needs the ordinary mount observation checks at use.
            if translated and admission is None and pending is None and (mounted.get('state') != 'mounted' or mounted.get('target') != target):
                _native.guarded(target, lambda token: require(observe() == (stable, target), 'hosting-binding-changed'))
            require(a.read(binding) == record and evidence(a, path, metadata)[0] == digest, 'binding-evidence-changed')
            return target
    finally:
        if admission is None:
            a.close()


def enroll(store, a, path, metadata, *, adopt=False, reconciliation=None):
    """Caller holds store/use/workspace locks. Publish only after consumed close."""
    if a.exists(path / NAME):
        existing = a.read(path / NAME)
        if existing.get('schema') == 2:
            from ._native_reconcile import read_basis
            reconciliation = read_basis(a, path, metadata, existing.get('basis'))
        if adopt:
            exclusions(store, a, path, metadata, reconciliation=reconciliation)
            require(a.read(path / NAME).get('authority') in ('current-image-adoption', 'legacy-offline-reconciliation'),
                    'image-already-has-installation-binding')
        resolve(store, path, metadata, admission=a)
        return {'status': 'current-image-adopted' if adopt else 'bound', 'already_adopted': True,
                'workspace': path.name, 'transaction': metadata['transaction']}
    digest, _ = evidence(a, path, metadata)
    closed = exclusions(store, a, path, metadata, reconciliation=reconciliation)
    require(closed.get('physical_end') == closed.get('committed_end'), 'binding-uncertain-physical-end')
    anchor = {k: closed[k] for k in ('generation', 'committed_end', 'root_digest')}
    with descriptors(a, path, metadata) as (stable, target, observe):
        if reconciliation is not None:
            require(_same_evidence(stable, reconciliation['scope']['stable']), 'reconciliation-host-changed')
        if not adopt:
            require(target == historical_target(path, metadata)
                    and pair(os.fstat(a.directory(path.parent))) == metadata['native_image']['parent'],
                    'legacy-device-changed-use-adopt-current')
        def held(token):
            exclusions(store, a, path, metadata, reconciliation=reconciliation)
            require(observe() == (stable, target) and evidence(a, path, metadata)[0] == digest,
                    'binding-evidence-changed')
        receipt = _native.guarded(target, held, anchor=anchor, expected_anchor=anchor)
        require(receipt.get('physical_end') == anchor['committed_end'], 'binding-uncertain-physical-end')
        require(observe() == (stable, target) and evidence(a, path, metadata)[0] == digest,
                'binding-evidence-changed')
        exclusions(store, a, path, metadata, reconciliation=reconciliation)
        record = dict(schema=1, epoch=uuid.uuid4().hex,
                      authority='current-image-adoption' if adopt else 'installation', workspace=path.name,
                      transaction=metadata['transaction'], historical=digest, origin_target=metadata['native_image'],
                      stable=stable, admitted_target=target, anchor=anchor, guard=receipt, complete=True)
        if reconciliation is not None:
            from ._native_reconcile import binding_basis
            record.update(schema=2, authority='legacy-offline-reconciliation',
                          basis=binding_basis(a, path, reconciliation))
        publish(a, path / NAME, record)
        require(a.read(path / NAME) == record and observe() == (stable, target), 'binding-publication-changed')
    return {'status': 'current-image-adopted' if adopt else 'bound', 'workspace': path.name,
            'transaction': metadata['transaction'], 'authority': record['authority'], 'epoch': record['epoch']}


def publish(a, path, record):
    """Retain the publication descriptor through name-relative identity checks."""
    parent = a.directory(path.parent)
    require(not a.exists(path), 'binding-already-exists')
    temporary = '.' + NAME + '.' + uuid.uuid4().hex
    fd = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=parent)
    try:
        record['publication_file_id'] = os.fstat(fd).st_ino
        data = json.dumps({'format': 1, **record}, sort_keys=True, allow_nan=False).encode() + b'\n'
        pending = memoryview(data)
        while pending:
            count = os.write(fd, pending)
            require(count > 0, 'binding-short-write')
            pending = pending[count:]
        os.fsync(fd)
        before = os.fstat(fd)
        a.check()
        require(not a.exists(path), 'binding-already-exists')
        _scan._publish_no_replace(parent, temporary, path.name)
        after = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require(pair(before) == pair(after) == pair(os.fstat(fd)) and safe(after)
                and before.st_size == after.st_size, 'binding-publication-substitution')
        os.lseek(fd, 0, os.SEEK_SET)
        require(os.read(fd, len(data) + 1) == data, 'binding-publication-content')
        os.fsync(parent)
        a.check()
    finally:
        os.close(fd)


def adopt_current(root, workspace, transaction):
    from ._native_create_recovery import diagnostic
    response = {'workspace': workspace, 'transaction': transaction, 'status': 'blocked'}
    try:
        core.identifier(workspace, 32); core.identifier(transaction, 32)
        with core.Store.existing(root, shared=False) as (store, a):
            a.lock(a.root / 'locks' / ('use-' + workspace))
            a.lock(a.root / 'locks' / ('workspace-' + workspace))
            path = a.root / 'workspaces' / workspace
            metadata = a.read(path / 'meta.json')
            require(metadata.get('id') == workspace and metadata.get('transaction') == transaction, 'transaction-mismatch')
            from ._native_create_authority import installed
            installed(path, metadata)
            from ._native_create_recovery import discover, conflicts
            _, owners, affected = discover(a)
            require(not affected, 'inventory-incomplete')
            conflicts(a, {'status': 'already-installed', 'origin': metadata['origin']}, owners)
            response.update(enroll(store, a, path, metadata, adopt=True))
    except (OSError, ValueError, TypeError, KeyError, core.StallionError) as error:
        response.update(diagnostic(error))
        if isinstance(error, BlockingIOError): response['status'] = 'busy'
    return response
