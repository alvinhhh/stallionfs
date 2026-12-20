"""Bounded observation and exact, offline continuation of completed native creates."""
from __future__ import annotations

import contextlib
import copy
import fcntl
import json
import hashlib
import math
import os
from pathlib import Path
import re
import stat
import uuid

from . import core, _native

MAX_ENTRIES = 16384
MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
PARENTS = ('journals', 'staging', 'workspaces', 'locks', 'lifecycle')
KEYS = {'operation', 'workspace', 'transaction', 'seed', 'stage', 'stage_identity', 'candidate', 'object', 'final'}
PRODUCER = KEYS | {'creation_attempted', 'outcome', 'native_image', 'result', 'helpers', 'child_pending', 'discovery'}
PROTOCOL2 = {'protocol', 'spec_digest', 'phase', 'actors', 'replacement', 'disposal', 'completion_file',
             'scratch', 'input_cleanup'}
META = {'id', 'seed', 'transaction', 'name', 'branch', 'commit', 'created', 'backend', 'ownership', 'state',
        'capacity_gib', 'native_image', 'creation_proof'}
PROOF = {'operation', 'id', 'transaction', 'seed', 'native_image', 'import_contract', 'result'}


class Refusal(core.StallionError):
    def __init__(self, code, path=None):
        super().__init__(code)
        self.code, self.path = code, str(path) if path is not None else None


class BudgetRefusal(Refusal, core.MetadataLimitError):
    """Admission exhaustion with structured diagnostics and public no-write semantics."""


def budget_require(condition, code, path):
    if not condition:
        raise BudgetRefusal(code, path)


def require(condition, code, path=None):
    if not condition:
        raise Refusal(code, path)


def pair(info):
    return [info.st_dev, info.st_ino]


def safe(info, directory=False):
    return (info.st_uid == os.getuid() and not info.st_mode & 0o077
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1))


def semantic(value):
    result = dict(value)
    result.pop('format', None)
    return result


class Admission:
    """Existing descriptors only; no repair, automatic reconciliation or seed access."""
    def __init__(self, root):
        self.root = Path(root).expanduser().absolute()
        self.fds, self.bindings, self.files = {}, {}, {}
        self.raw_hashes = {}
        self.entries = self.bytes = 0

    def close(self):
        first = None
        for fd in reversed(list(self.fds.values())):
            try:
                os.close(fd)
            except BaseException as error:
                if first is None:
                    first = error
        self.fds.clear()
        if first is not None:
            raise first

    def directory(self, path):
        path = Path(path)
        if path in self.fds:
            self.check(path)
            return self.fds[path]
        if path == self.root:
            require(path.resolve() == path, 'aliased-root', path)
            parent_fd, name = None, str(path)
        else:
            require(path.is_relative_to(self.root), 'outside-store', path)
            parent_fd, name = self.directory(path.parent), path.name
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
        self.fds[path] = fd
        info = os.fstat(fd)
        require(safe(info, True), 'unsafe-directory', path)
        require(path == self.root or info.st_dev == os.fstat(self.fds[self.root]).st_dev, 'foreign-filesystem', path)
        core.private_directory(path)
        self.bindings[path] = pair(info)
        self.check(path)
        return fd

    def check(self, path=None):
        paths = list(self.bindings) if path is None else [Path(path)]
        for item in paths:
            parent = self.fds.get(item.parent)
            info = os.stat(item.name if parent is not None else item, dir_fd=parent, follow_symlinks=False)
            expected = self.bindings[item]
            require(pair(info) == expected and pair(os.fstat(self.fds[item])) == expected
                    and safe(info, stat.S_ISDIR(os.fstat(self.fds[item]).st_mode)), 'binding-changed', item)

    def exists(self, path):
        parent = self.directory(path.parent)
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False

    def names(self, path):
        fd = self.directory(path)
        result = []
        with os.scandir(fd) as entries:
            for item in entries:
                self.entries += 1
                budget_require(self.entries <= MAX_ENTRIES, 'entry-budget', path)
                result.append(item.name)
        self.check(path)
        return sorted(result)

    def read(self, path):
        parent = self.directory(path.parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(fd)
            require(safe(before), 'unsafe-metadata', path)
            scoped_limit = core._json_read_limit.get()
            limit = MAX_DOCUMENT_BYTES if scoped_limit is None else min(MAX_DOCUMENT_BYTES, scoped_limit)
            budget_require(before.st_size <= limit, 'document-budget', path)
            data = bytearray()
            while True:
                allowance = min(limit - len(data), MAX_TOTAL_BYTES - self.bytes)
                block = os.read(fd, min(65536, allowance + 1))
                if not block:
                    break
                data.extend(block)
                self.bytes += len(block)
                budget_require(len(data) <= limit, 'document-budget', path)
                budget_require(self.bytes <= MAX_TOTAL_BYTES, 'read-budget', path)
            after = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            require(safe(after) and (pair(before), before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    == (pair(after), after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'metadata-changed', path)
            stamp = (pair(after), after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            require(path not in self.files or self.files[path] == stamp, 'metadata-substitution', path)
            self.files[path] = stamp
            self.raw_hashes[path] = hashlib.sha256(data).hexdigest()
            value = json.loads(data, parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
                               object_pairs_hook=unique_object)
            require(type(value) is dict and type(value.get('format')) is int and value['format'] == 1,
                    'unknown-format', path)
            self.check(path.parent)
            return semantic(value)
        finally:
            os.close(fd)

    def lock(self, path, shared=False):
        parent = self.directory(path.parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        self.fds[path] = fd
        info = os.fstat(fd)
        require(safe(info), 'unsafe-lock', path)
        self.bindings[path] = pair(info)
        fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        self.check(path)

    def publish(self, path, value):
        """Atomic descriptor-relative publication; interruptions retain temporary evidence."""
        self.check()
        parent = self.directory(path.parent)
        if self.exists(path):
            self.read(path)  # Refuse aliases and hardlinked metadata before replacement.
        data = json.dumps({'format': 1, **value}, sort_keys=True, allow_nan=False).encode() + b'\n'
        budget_require(len(data) <= MAX_DOCUMENT_BYTES, 'document-budget', path)
        temporary = '.' + path.name + '.' + uuid.uuid4().hex
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        try:
            remaining = memoryview(data)
            while remaining:
                written = os.write(fd, remaining)
                require(written > 0, 'short-write', path)
                remaining = remaining[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        self.check()
        os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        self.files[path] = (pair(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        os.fsync(parent)


def unique_object(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate-json-key')
        result[key] = value
    return result


@contextlib.contextmanager
def existing(root, *, shared):
    admission = Admission(root)
    primary = None
    try:
        admission.directory(admission.root)
        admission.lock(admission.root / '.lock', shared=shared)
        marker = admission.read(admission.root / 'store.json')
        require(marker == {'application': 'stallionfs'}, 'invalid-store')
        for name in PARENTS:
            admission.directory(admission.root / name)
        store = core.Store.__new__(core.Store)
        store.root = admission.root
        yield store, admission
        admission.check()
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            admission.close()
        except BaseException:
            if primary is None:
                raise


def ownership(a, record, workspace):
    require(type(record) is dict and KEYS <= record.keys() and record['operation'] == 'native-create', 'invalid-owner')
    core.identifier(workspace, 32)
    core.identifier(record['transaction'], 32)
    core.identifier(record['seed'], 64)
    require(record['workspace'] == workspace, 'workspace-mismatch')
    stage = Path(record['stage'])
    require(stage.parent == a.root / 'staging' and stage.name not in ('', '.', '..')
            and str(stage) == record['stage'] and record['candidate'] == str(stage / 'owned')
            and record['final'] == str(a.root / 'workspaces' / workspace), 'invalid-location')
    for key in ('stage_identity', 'object'):
        require(type(record[key]) is list and len(record[key]) == 2
                and all(type(n) is int and n >= 0 for n in record[key]), 'invalid-identity')
    return stage


# Exact current _image.c import_json/append_receipt transport; additions require explicit review.
RECEIPT_UINT = {'generation', 'committed_end', 'physical_end', 'device', 'inode'}
RECEIPT_ENUM = {'status', 'phase', 'system_errno', 'coverage', 'incomplete_reason', 'limit_reason',
                'fence_attempted', 'fence_succeeded'}
RECEIPT_KEYS = RECEIPT_UINT | RECEIPT_ENUM | {'uuid', 'root_digest', 'transaction_active', 'poisoned'}
BUDGET_KEYS = {'raw_cells', 'metadata_read_bytes', 'metadata_hash_bytes', 'checks', 'auxiliary_bytes', 'auxiliary_io_bytes'}
RESULT_KEYS = {'ok', 'candidate_complete', 'creation_attempted', 'creation_disposition', 'import_committed',
               'verified', 'outcome', 'reason', 'error_code', 'local_error', 'descriptor_close_error', 'failed_record',
               'observed_file', 'identity', 'anchor', 'resources', 'budget_explicit', 'budget_saturated', 'parent_steps',
               'creation', 'original', 'commit', 'abort', 'verify', 'close', 'reopen', 'reopen_close',
               'failure_path_error', 'xattr_names_scratch_high_water', 'failure_path'}


def uint64(value, *, positive=False):
    return type(value) is int and (1 if positive else 0) <= value < 1 << 64


def completed_result(result, target):
    require(type(result) is dict and set(result) == RESULT_KEYS, 'unknown-result-schema')
    require(all(result[key] is True for key in ('ok', 'candidate_complete', 'creation_attempted', 'import_committed', 'verified'))
            and result['creation_disposition'] == 'known_created' and result['outcome'] == 'candidate-created'
            and result['reason'] == 'none' and result['failure_path'] is None and result['abort'] is None
            and all(type(result[key]) is int and result[key] == 0 for key in
                    ('error_code', 'local_error', 'descriptor_close_error', 'failure_path_error'))
            and type(result['failed_record']) is int and result['failed_record'] == (1 << 64) - 1,
            'incomplete-result')
    require(type(result['identity']) is dict and set(result['identity']) == {'file', 'uuid'}
            and result['identity'] == {'file': target['file'], 'uuid': target['uuid']}
            and type(result['observed_file']) is list and result['observed_file'] == target['file']
            and all(uint64(n) for n in result['observed_file']) and result['anchor'] == target['anchor'], 'invalid-result-identity')
    for operation in ('creation', 'original', 'commit', 'verify', 'close', 'reopen', 'reopen_close'):
        receipt = result[operation]
        require(type(receipt) is dict and set(receipt) == RECEIPT_KEYS, 'unknown-result-receipt')
        require(all(uint64(receipt[key]) for key in RECEIPT_UINT)
                and all(type(receipt[key]) is int for key in RECEIPT_ENUM)
                and all(receipt[key] == 0 for key in ('status', 'system_errno', 'incomplete_reason', 'limit_reason'))
                and 0 <= receipt['phase'] <= 16 and 0 <= receipt['coverage'] <= 3
                and 0 <= receipt['fence_attempted'] <= 3 and receipt['fence_succeeded'] == receipt['fence_attempted']
                and receipt['transaction_active'] is False and receipt['poisoned'] is False
                and [receipt['device'], receipt['inode']] == target['file'] and receipt['uuid'] == target['uuid']
                and isinstance(receipt['root_digest'], str) and re.fullmatch('[0-9a-f]{64}', receipt['root_digest'])
                and receipt['generation'] > 0 and receipt['committed_end'] >= 16384
                and receipt['committed_end'] % 4096 == 0 and receipt['physical_end'] >= receipt['committed_end'],
                'invalid-result-receipt')
        if operation != 'creation':
            require(all(receipt[key] == value for key, value in target['anchor'].items()), 'result-anchor-mismatch')
    require(result['creation']['generation'] == 1 and result['commit']['generation'] == 2
            and result['commit']['fence_attempted'] == 3 and result['verify']['coverage'] == 1, 'incomplete-result')
    resources = result['resources']
    require(type(resources) is dict and set(resources) == {'entries', 'scratch_bytes', 'xattr_memory_high_water', 'policy', 'budget'}
            and resources['policy'] == 'finite-traversal-v2'
            and all(uint64(resources[key]) for key in ('entries', 'scratch_bytes', 'xattr_memory_high_water'))
            and type(resources['budget']) is dict and set(resources['budget']) == BUDGET_KEYS
            and all(uint64(value, positive=True) for value in resources['budget'].values())
            and all(type(result[key]) is bool for key in ('budget_explicit', 'budget_saturated'))
            and uint64(result['parent_steps']) and uint64(result['xattr_names_scratch_high_water']), 'invalid-result-resources')


def origin_metadata(metadata, proof):
    require(set(metadata) == META and set(proof) in (PROOF, PROOF | {'writer'}), 'unknown-creation-schema')
    core.validate_native_creation_proof(metadata, proof)
    completed_result(proof['result'], metadata['native_image'])
    name = metadata['name']
    require(isinstance(name, str) and (not name or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name)), 'invalid-name')
    require(metadata['branch'] == f"stallionfs/{name + '-' if name else ''}{metadata['id']}"
            and isinstance(metadata['commit'], str) and re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', metadata['commit'])
            and type(metadata['created']) in (int, float) and math.isfinite(metadata['created']) and metadata['created'] > 0
            and type(metadata['capacity_gib']) is int and 1 <= metadata['capacity_gib'] <= 65536
            and metadata['creation_proof'] == 'native-create.json', 'invalid-origin')


def settings(profile, host):
    host = str(host or _native.HOST)
    path = Path(host)
    require(profile in _native.PROFILES and '\0' not in host and path.is_absolute()
            and path.name == 'StallionFS' and path.parent.name == 'MacOS' and '..' not in path.parts,
            'invalid-settings')
    return profile, host


def installed_metadata(origin, parent, profile, host):
    profile, host = settings(profile, host)
    target = {**origin['native_image'], 'parent': parent}
    target.pop('anchor')
    return {**origin, 'state': 'installed-unconfirmed', 'origin': origin, 'native_image': target,
            'installation_proof': 'native-install.json', 'controller_profile': profile, 'native_host': host}


def backing(a, path, origin):
    fd = a.directory(path)
    require(pair(os.fstat(fd)) == origin['native_image']['object'], 'object-substitution')
    info = os.stat('image.sfs', dir_fd=fd, follow_symlinks=False)
    require(safe(info) and pair(info) == origin['native_image']['file'], 'backing-substitution')
    return {'directory': str(path), 'component': 'image.sfs', 'parent': origin['native_image']['object'],
            'file': origin['native_image']['file'], 'uuid': origin['native_image']['uuid']}


def install_proof(proof, metadata, target):
    require(set(proof) <= {'operation', 'id', 'transaction', 'target', 'complete', 'guard', 'previous_installation',
                           'first_mount_attempted', 'first_use', 'continuation_receipts', 'lifecycle'}
            and proof.get('operation') == 'native-install' and proof.get('id') == metadata['id']
            and proof.get('transaction') == metadata['transaction'] and proof.get('target') == metadata['native_image']
            and proof.get('complete') is True and type(proof.get('previous_installation')) is dict
            and proof['previous_installation'].get('metadata') == dict(metadata, state='installed-unconfirmed')
            and proof['previous_installation'].get('first_mount_attempted') is False
            and proof['previous_installation'].get('rename_attempted') is True
            and type(proof.get('first_mount_attempted')) is bool
            and type(proof.get('first_use')) is dict and type(proof['first_use'].get('accepted')) is bool
            and (proof['first_mount_attempted'] or proof['first_use'] == {'accepted': False})
            and _native._consumed(proof.get('guard'), target, metadata['origin']['native_image']['anchor']), 'invalid-install-proof')
    if 'lifecycle' in proof:
        require(valid_lifecycle(proof['lifecycle'], metadata['id'], metadata['origin'])
                and ('lifecycle' not in proof['previous_installation']
                     or proof['lifecycle'] == proof['previous_installation']['lifecycle']), 'lifecycle-proof-conflict')


def valid_lifecycle(state, workspace, origin):
    return (type(state) is dict and set(state) == {'id', 'generation', 'status', 'enrolled', 'object', 'payload'}
            and state['id'] == workspace and isinstance(state['generation'], str)
            and re.fullmatch('[0-9a-f]{32}', state['generation']) and state['status'] == 'open'
            and state['enrolled'] is False and state['object'] == origin['native_image']['object']
            and state['payload'] == origin['native_image']['file'])


def lifecycle(a, workspace, origin, expected=None):
    require(expected is None or valid_lifecycle(expected, workspace, origin), 'invalid-lifecycle-intent')
    path = a.root / 'lifecycle' / (workspace + '.json')
    if not a.exists(path):
        return None
    state = a.read(path)
    require(valid_lifecycle(state, workspace, origin), 'lifecycle-conflict')
    if expected is not None:
        require(state == expected, 'lifecycle-generation-conflict')
    return state


def lifecycle_intent(installation, origin):
    """Select once; callers persist this intent before publishing installation."""
    if 'lifecycle' not in installation:
        installation['lifecycle'] = {'id': origin['id'], 'generation': uuid.uuid4().hex,
            'status': 'open', 'enrolled': False, 'object': origin['native_image']['object'],
            'payload': origin['native_image']['file']}
    require(valid_lifecycle(installation['lifecycle'], origin['id'], origin), 'invalid-lifecycle-intent')
    return installation['lifecycle']


def publish_lifecycle(a, origin, expected):
    """Publish a missing generation, or validate the exact durable generation."""
    if lifecycle(a, origin['id'], origin, expected) is None:
        a.publish(a.root / 'lifecycle' / (origin['id'] + '.json'), expected)
    a.check()
    require(lifecycle(a, origin['id'], origin, expected) == expected, 'missing-lifecycle')
    # A prior attempt may have replaced the file before syncing its directory.
    # Revalidation alone cannot complete that durability boundary on retry.
    os.fsync(a.directory(a.root / 'lifecycle'))


def preflight_archive(a, record, stage):
    from ._native_create_request import digest
    archive = stage / 'discovery'
    if 'helpers' in record or 'child_pending' in record:
        require('helpers' in record and 'child_pending' in record and a.exists(archive), 'missing-helper-archive')
        archived = a.read(archive / 'record.json')
        expected = {k: record[k] for k in KEYS | {'helpers', 'child_pending'}}
        if 'discovery' in record:
            require(type(record['discovery']) is dict and type(record['discovery'].get('protocol')) is int
                    and record['discovery']['protocol'] == 1
                    and record['discovery'].get('ok') is True and type(record['discovery'].get('modules')) is list,
                    'invalid-discovery')
            expected['discovery'] = record['discovery']
        expected.update(creation_attempted=False, outcome='preparing',
                        native_image={'component': 'image.sfs', 'file': None, 'uuid': None, 'anchor': None})
        if record.get('protocol') in (2, 3):
            expected.update(protocol=record['protocol'], spec_digest=record['spec_digest'], phase='preflight', actors=[])
        require(digest(archived) == digest(expected), 'archive-journal-disagreement')
    else:
        require('discovery' not in record and not a.exists(archive), 'unexpected-helper-archive')


def inspect_creation(origin, proof):
    """Check recorded import settings without granting writer authority."""
    origin_metadata(origin, proof)
    if 'writer' in proof:
        from . import _native_create_request as request
        writer = proof['writer']
        spec = writer.get('spec') if type(writer) is dict else None
        require(type(spec) is dict and 'budget' in spec, 'request-budget')
        request.validate_budget(spec['budget'], historical=True)
        request.result_budget(spec, proof['result'])


def read_installed_proof(a, path, metadata):
    """Before first use, the proof must still identify the published generation."""
    from ._native_binding import historical_target
    proof = a.read(path / 'native-install.json')
    target = historical_target(path, metadata)
    install_proof(proof, semantic(metadata), target)
    check_install_close(proof['guard'], target, metadata['origin'])
    if not proof['first_mount_attempted']:
        workspace, origin = metadata['id'], metadata['origin']
        expected = proof.get('lifecycle', proof['previous_installation'].get('lifecycle'))
        require(valid_lifecycle(expected, workspace, origin), 'missing-lifecycle-binding')
        require(lifecycle(a, workspace, origin, expected) is not None, 'missing-lifecycle')
    return proof


def load(a, workspace, transaction=None, *, profile=None, host=None):
    journal = a.root / 'journals' / (workspace + '.json')
    final = a.root / 'workspaces' / workspace
    from ._native_creation_purge import completed, disposal_state
    if a.exists(journal):
        record = a.read(journal)
        if 'disposal' in record:
            return disposal_state(a, record, workspace, transaction)
    completion = completed(a, workspace, transaction)
    if completion is not None:
        return {'status': 'purged', 'path': Path(completion['stage']), 'record': completion,
                'origin': {'id': workspace, 'transaction': completion['transaction']}}
    if not a.exists(journal):
        require(a.exists(final), 'no-authoritative-journal')
        metadata = a.read(final / 'meta.json')
        origin = metadata.get('origin')
        require(type(origin) is dict, 'no-installed-lineage')
        inspect_creation(origin, a.read(final / 'native-create.json'))
        require(metadata == dict(installed_metadata(origin, metadata['native_image']['parent'], metadata.get('controller_profile'),
                                                   metadata.get('native_host')), state='installed'), 'installed-metadata-mismatch')
        require(origin['id'] == workspace and (transaction is None or origin['transaction'] == transaction), 'transaction-mismatch')
        require((profile is None or profile == metadata['controller_profile']) and (host is None or str(host) == metadata['native_host']),
                'settings-frozen')
        from ._native_binding import resolve
        store = core.Store.__new__(core.Store); store.root = a.root
        current = resolve(store, final, metadata, admission=a)
        require(current is not None or metadata['native_image']['parent'] == a.bindings[final.parent],
                'installed-collection-changed')
        target = current or backing(a, final, origin)
        proof = read_installed_proof(a, final, metadata)
        return {'status': 'already-installed', 'path': final, 'metadata': metadata, 'origin': origin,
                'target': target, 'proof': proof, 'journal': journal}
    record = a.read(journal)
    require(set(record) <= PRODUCER | {'installation'} | (PROTOCOL2 if record.get('protocol') in (2, 3) else set()), 'unknown-journal-schema')
    stage = ownership(a, record, workspace)
    require(transaction is None or record['transaction'] == transaction, 'transaction-mismatch')
    a.directory(stage)
    require(a.bindings[stage] == record['stage_identity'], 'stage-substitution')
    marker = a.read(stage / 'native-create')
    if record.get('protocol') in (2, 3):
        from . import _native_create_request as request
        spec = request.validate(a, record, stage_required=False)
        if record.get('phase') in request.PREINSTALL and record.get('result', {}).get('candidate_complete') is not True:
            return {'status': 'retained', 'path': stage, 'stage': stage, 'record': record, 'journal': journal,
                    'spec': spec, 'origin': {'id': workspace, 'transaction': record['transaction']}}
    else:
        require(set(marker) <= PRODUCER and {k: record.get(k) for k in PRODUCER if k in record} == marker,
                'marker-journal-disagreement')
    require(record.get('creation_attempted') is True and record.get('outcome') == 'candidate-created'
            and set(record.get('native_image', {})) == {'component', 'file', 'uuid', 'anchor'}, 'incomplete-candidate')
    _native.check_pending(workspace, record)
    preflight_archive(a, record, stage)
    source = stage / 'owned'
    present_source, present_final = a.exists(source), a.exists(final)
    require(present_source != present_final, 'ambiguous-location')
    path = source if present_source else final
    metadata = a.read(path / 'meta.json')
    origin = metadata if metadata.get('state') == 'candidate' else metadata.get('origin')
    require(type(origin) is dict, 'missing-origin')
    proof = a.read(path / 'native-create.json')
    inspect_creation(origin, proof)
    require(origin['id'] == workspace and origin['transaction'] == record['transaction'] and origin['seed'] == record['seed']
            and origin['native_image']['parent'] == record['stage_identity'] and origin['native_image']['object'] == record['object']
            and proof['result'] == record.get('result')
            and record['native_image'] == {k: origin['native_image'][k] for k in ('component', 'file', 'uuid', 'anchor')},
            'creation-proof-disagreement')
    target = backing(a, path, origin)
    if 'protocol' in record and 'input_contract' in spec and spec['install']:
        require((profile is None or profile == spec['profile']) and (host is None or str(host) == spec['host']),
                'settings-frozen')
        profile, host = spec['profile'], spec['host']
    installed, installed_proof, state = admit_installation(
        a, path, record, metadata, origin, target, profile=profile, host=host)
    return {'status': 'candidate' if present_source else 'installed-unconfirmed', 'record': record, 'journal': journal,
            'path': path, 'source': source, 'final': final, 'stage': stage, 'origin': origin, 'metadata': installed,
            'target': target, 'proof': installed_proof, 'state': state}


def admit_installation(a, path, record, metadata, origin, target, *, profile=None, host=None):
    """Read-only install evidence under the caller's existing locks."""
    from ._native_create_request import digest
    workspace = origin['id']
    final = a.root / 'workspaces' / workspace
    present_source = path != final
    installation = record.get('installation')
    if installation is None:
        require(present_source and metadata == origin, 'missing-installation')
        installed = installed_metadata(origin, a.bindings[final.parent], profile or 'production', host)
    else:
        require(type(installation) is dict and set(installation) <= {'metadata', 'first_mount_attempted', 'rename_attempted',
                'guard', 'outcome', 'continuation_receipts', 'lifecycle'} and installation.get('first_mount_attempted') is False
                and type(installation.get('rename_attempted')) is bool and installation.get('outcome') in ('prepared', 'rename-attempted'),
                'invalid-installation')
        require({'metadata', 'first_mount_attempted', 'rename_attempted', 'guard', 'outcome'} <= installation.keys()
                and (installation['outcome'] == 'rename-attempted') == installation['rename_attempted']
                and (installation['guard'] is None or type(installation['guard']) is dict), 'invalid-installation')
        installed = installation.get('metadata')
        require(type(installed) is dict, 'installation-metadata-mismatch')
        expected = installed_metadata(origin, a.bindings[final.parent], installed.get('controller_profile'),
                                      installed.get('native_host'))
        require(digest(installed) == digest(expected), 'installation-metadata-mismatch')
        require((profile is None or profile == installed['controller_profile']) and (host is None or str(host) == installed['native_host']),
                'settings-frozen')
        allowed = (origin, installed) if present_source else (installed, dict(installed, state='installed'))
        require(any(digest(metadata) == digest(value) for value in allowed),
                'metadata-transition-mismatch')
        if not present_source:
            require(installation['rename_attempted'], 'missing-rename-authority')
        require(len(continuation_receipts(installation, target, origin)) < 128, 'receipt-limit')
        if 'lifecycle' in installation:
            require(valid_lifecycle(installation['lifecycle'], workspace, origin), 'invalid-lifecycle-intent')
    names = a.names(path)
    require(set(names) <= {'image.sfs', 'meta.json', 'native-create.json', 'native-install.json', 'volume'}
            | {n for n in names if re.fullmatch(r'\.(meta\.json|native-install\.json)\.[0-9a-f]{32}', n)}, 'unexpected-object-entry')
    if 'volume' in names:
        require(not a.names(path / 'volume'), 'occupied-volume')
    elif not present_source:
        raise Refusal('missing-volume')
    installed_proof = a.read(path / 'native-install.json') if 'native-install.json' in names else None
    if installed_proof is not None:
        require(not present_source, 'premature-install-proof')
        install_proof(installed_proof, installed, target)
        check_install_close(installed_proof['guard'], target, origin)
        previous = installed_proof['previous_installation']
        # Only lifecycle attribution and the attempt log can grow on retry.
        fixed = {'metadata', 'first_mount_attempted', 'rename_attempted', 'outcome', 'guard'}
        require(digest({k: v for k, v in previous.items() if k not in ('lifecycle', 'continuation_receipts')})
                == digest({k: installation[k] for k in fixed})
                and digest(installed_proof['target']) == digest(installed['native_image']), 'invalid-install-proof')
        for binding in (installed_proof, previous):
            if 'lifecycle' in binding:
                require('lifecycle' in installation and digest(binding['lifecycle']) == digest(installation['lifecycle']),
                        'lifecycle-proof-conflict')
        require(len(merged_receipts(installed_proof, installation, target, origin)) < 128, 'receipt-limit')
        require(installed_proof['first_mount_attempted'] is False and installed_proof['first_use'] == {'accepted': False},
                'first-mount-handoff')
    state = lifecycle(a, workspace, origin, installation.get('lifecycle') if installation else None)
    require(state is None or (installation is not None and 'lifecycle' in installation), 'unattributed-lifecycle')
    check_publication_order(metadata, installed_proof, state)
    return installed, installed_proof, state


def check_publication_order(metadata, proof, state):
    # A cut can leave an earlier publication on its own, never a later one.
    if metadata['state'] == 'installed' or state is not None:
        require(proof is not None, 'missing-install-proof')
    if state is not None:
        require(metadata['state'] == 'installed', 'premature-lifecycle')


def check_install_close(receipt, target, origin):
    from ._native_binding import _pair_guard
    _pair_guard(receipt, target)
    require(_native._consumed(receipt, target, origin['native_image']['anchor'])
            and receipt.get('physical_end') == receipt['committed_end'], 'invalid-install-close')


def continuation_receipts(record, target, origin):
    receipts = record.get('continuation_receipts', [])
    require(type(receipts) is list and len(receipts) <= 128, 'receipt-limit')
    for item in receipts:
        require(type(item) is dict and set(item) <= {'attempt', 'outcome', 'guard'}
                and isinstance(item.get('attempt'), str) and re.fullmatch('[0-9a-f]{32}', item['attempt'])
                and item.get('outcome') in ('guard-pending', 'failed', 'consumed')
                and (item.get('guard') is None or type(item['guard']) is dict), 'invalid-continuation-receipt')
        if item['outcome'] == 'consumed':
            check_install_close(item.get('guard'), target, origin)
    require(len({item['attempt'] for item in receipts}) == len(receipts), 'duplicate-continuation-receipt')
    return receipts


def merged_receipts(proof, installation, target, origin):
    """A cut between journal and proof publication can leave attempts only in the journal."""
    from ._native_create_request import digest
    previous = continuation_receipts(proof['previous_installation'], target, origin)
    receipts = list(continuation_receipts(proof, target, origin))
    known = {item['attempt']: item for item in previous + receipts}
    require(len(known) == len(previous) + len(receipts), 'duplicate-continuation-receipt')
    for item in continuation_receipts(installation, target, origin):
        if item['attempt'] in known:
            require(digest(item) == digest(known[item['attempt']]), 'continuation-receipt-conflict')
        else:
            receipts.append(item)
    return receipts


def diagnostic(error, path=None):
    return {'status': 'blocked', 'code': getattr(error, 'code', type(error).__name__),
            'path': getattr(error, 'path', None) or (str(path) if path is not None else None)}


def discover(a):
    rows, owners, affected = [], [], []
    for container in ('journals', 'staging'):
        parent = a.root / container
        try:
            names = a.names(parent)
        except (OSError, ValueError, RecursionError, core.StallionError) as error:
            rows.append(diagnostic(error, parent)); affected.append(str(parent))
            continue
        for name in names:
            path = parent / name
            try:
                if container == 'journals':
                    temporary = re.fullmatch(r'\.([0-9a-f]{32})\.json\.[0-9a-f]{32}', name)
                    if temporary:
                        info = os.stat(name, dir_fd=a.directory(parent), follow_symlinks=False)
                        require(safe(info) and info.st_size <= MAX_DOCUMENT_BYTES, 'unsafe-publication-remnant', path)
                        # This reserved name identifies a destination, never a transaction or valid payload.
                        rows.append({'path': str(path), 'kind': 'publication-remnant', 'status': 'retained',
                                     'destination_workspace': temporary[1], 'authoritative': False})
                        continue
                    record = a.read(path)
                    row = {'path': str(path), 'kind': 'journal', 'status': 'unclassified'}
                    if record.get('operation') == 'native-create':
                        ownership(a, record, name.removesuffix('.json'))
                        require(name == record['workspace'] + '.json', 'journal-basename')
                        row.update(workspace=record['workspace'], transaction=record['transaction'], status='retained')
                    else:
                        row.update(status='blocked', code='unsupported-journal-operation')
                    owners.append((str(path), record))
                else:
                    a.directory(path)
                    # Fixed children only: input repositories and backing bytes are never read.
                    children = a.names(path)
                    row = {'path': str(path), 'kind': 'stage', 'status': 'unclassified',
                           'remnants': [n for n in ('native-create', 'discovery', 'owned', 'image.sfs', 'meta.json') if n in children]}
                    if 'native-create' in children:
                        record = a.read(path / 'native-create')
                        ownership(a, record, record.get('workspace'))
                        require(record['stage'] == str(path), 'marker-location')
                        row.update(workspace=record['workspace'], transaction=record['transaction'], status='retained')
                        owners.append((str(path / 'native-create'), record))
                    for relative in ('discovery/record.json', 'owned/meta.json', 'owned/native-create.json'):
                        child = path / relative
                        if child.parent.name in children and a.exists(child):
                            record = a.read(child)
                            row.setdefault('records', []).append({'path': relative, 'operation': record.get('operation'),
                                                                  'state': record.get('state')})
                            if relative == 'discovery/record.json':
                                owners.append((str(child), record))
                rows.append(row)
            except (OSError, ValueError, TypeError, RecursionError, core.StallionError) as error:
                rows.append(diagnostic(error, path)); affected.append(str(path))
    return rows, owners, affected


def conflicts(a, loaded, owners):
    if loaded['status'] == 'purged':
        completion = loaded['record']
        for path, other in owners:
            related = any(other.get(key) == completion[key] for key in ('workspace', 'transaction', 'stage'))
            if related:
                require(path == str(a.root / 'journals' / (completion['workspace'] + '.json'))
                        and other.get('disposal') == completion['disposal']
                        and other.get('spec_digest') == completion['spec_digest'], 'conflicting-owner', path)
        return
    record = loaded.get('record')
    if record is None:
        record = {'workspace': loaded['origin']['id'], 'transaction': loaded['origin']['transaction'],
                  'object': loaded['origin']['native_image']['object']}
    for path, other in owners:
        related = any(other.get(key) == record[key] for key in ('workspace', 'transaction', 'stage', 'object') if key in record)
        if not related:
            continue
        if 'stage' not in record:
            # Surviving marker is diagnostic, never needed to authorize an independent install proof.
            require(other.get('workspace') == record['workspace'] and other.get('transaction') == record['transaction']
                    and other.get('object') == record['object'], 'conflicting-owner', path)
        else:
            require(all(other.get(key) == record[key] for key in KEYS), 'conflicting-owner', path)
            expected_paths = {str(loaded['journal']), str(loaded['stage'] / 'native-create'),
                              str(loaded['stage'] / 'discovery' / 'record.json')}
            require(path in expected_paths, 'duplicate-owner', path)


def inventory(root, workspace=None):
    """Read-only bounded inventory. Completeness is scoped to the requested ID when supplied."""
    result = {'status': 'observed', 'inventory_complete': False, 'scope': workspace or 'store',
              'entries': [], 'incomplete_paths': [], 'targeted_inspection': True}
    try:
        if workspace is not None:
            core.identifier(workspace, 32)
        with core.Store.existing(root, shared=True) as (_, a):
            result['store'] = str(a.root)
            if workspace is None:
                rows, owners, affected = discover(a)
                result['entries'].extend(rows)
                result['incomplete_paths'].extend(affected)
                identifiers = {r['workspace'] for r in rows if 'workspace' in r}
                for name in a.names(a.root / 'lifecycle'):
                    if re.fullmatch(r'[0-9a-f]{32}\.json', name):
                        if name[:-5] in identifiers:
                            continue  # Its journal loader admits any partial completion.
                        try:
                            state = a.read(a.root / 'lifecycle' / name)
                            if state.get('operation') == 'native-create-purge':
                                identifiers.add(name[:-5])
                        except (OSError, ValueError, TypeError, RecursionError, core.StallionError) as error:
                            result['entries'].append(diagnostic(error, a.root / 'lifecycle' / name))
                            result['incomplete_paths'].append(str(a.root / 'lifecycle' / name))
                identifiers = sorted(identifiers)
            else:
                identifiers, owners = [workspace], []
            for value in identifiers:
                try:
                    loaded = load(a, value)
                    conflicts(a, loaded, owners)
                    result['entries'].append({'workspace': value, 'transaction': loaded['origin']['transaction'],
                                              'status': loaded['status'], 'path': str(loaded['path']),
                                              'authoritative': True,
                                              **loaded.get('inspection', {}),
                                              **({'replacement': loaded['record']['replacement']}
                                                 if loaded.get('record', {}).get('replacement') else {})})
                except (OSError, ValueError, TypeError, RecursionError, core.StallionError) as error:
                    result['entries'].append(dict(diagnostic(error), workspace=value))
                    if isinstance(error, (OSError, ValueError, RecursionError)) or getattr(error, 'code', '') in ('entry-budget', 'document-budget', 'read-budget'):
                        result['incomplete_paths'].append(str(a.root / 'journals' / (value + '.json')))
            result['inventory_complete'] = not result['incomplete_paths']
    except (OSError, ValueError, TypeError, RecursionError, core.StallionError) as error:
        result.update(status='busy' if isinstance(error, BlockingIOError) else 'unavailable', inventory_complete=False)
        result['entries'].append(diagnostic(error, root))
    return result


def check_candidate_record(record, created):
    """Bind the journal to an already verified creation proof before installation."""
    from . import _native_create_request as request
    writer = created['writer']
    spec = writer['spec']
    target = created['native_image']
    image = {key: target[key] for key in ('component', 'file', 'uuid', 'anchor')}
    require(record.get('creation_attempted') is True and record.get('outcome') == 'candidate-created'
            and not {'replacement', 'disposal', 'completion_file'}.intersection(record)
            and request.digest(record.get('result')) == request.digest(created['result'])
            and request.digest(record.get('native_image')) == request.digest(image)
            and all(record.get(key) == spec[key] for key in
                    ('workspace', 'transaction', 'seed', 'stage', 'stage_identity', 'object')),
            'creation-proof-disagreement')
    # A legacy marker can lack protocol fields altogether. Never infer this
    # format from a partially stripped request or a current writer.
    if 'input_contract' in spec or PROTOCOL2.intersection(record):
        require(type(record.get('protocol')) is int and record['protocol'] == spec['protocol']
                and record.get('spec_digest') == writer['spec_digest']
                and record.get('phase') in ('import', 'complete', 'install')
                and request.digest(record.get('actors')) == request.digest(writer['actors']),
                'creation-proof-disagreement')
    request.journal_result(spec, record)


def finish_input(a, journal, record, origin, writer):
    """Resume only the one removal authorized by the last durable journal."""
    from . import _native_create_request as request, _native_create_authority as authority
    from ._native_creation_purge import fence_record
    spec = writer['spec']
    stage = Path(spec['stage'])
    host, owned = stage / 'input', stage / 'owned'
    scratch = request.validate_scratch(spec, record)
    require(scratch is not None and 'actors' in record and record.get('spec_digest') == writer['spec_digest']
            and request.digest(authority.packet(spec, record)) == request.digest(writer)
            and scratch['repository'] == writer['actors'][0]['input']['repository']
            and 'replacement' not in record and 'disposal' not in record, 'creation-proof-disagreement')
    request.bind_controller(a, spec)
    request.bind_lock(a, a.root / '.lock', spec['store_lock'])
    request.bind_lock(a, a.root / 'locks' / ('seed-' + spec['seed']), spec['seed_lock'])
    if record['phase'] == 'import':
        # No pending removal can explain an absent input at this boundary.
        request.check_input(a, spec, scratch, ('repo', *request.SCRATCH_NAMES))
    fence_record(a, journal, record)
    if record.get('input_cleanup') == 'complete':
        request.check_stage(a, spec, record, owned=a.exists(owned), host=False)
        os.fsync(a.directory(stage))
        return

    def check_candidate():
        a.check()
        request.bind_controller(a, spec)
        require(not a.exists(Path(record['final'])) and request.digest(a.read(journal)) == request.digest(record),
                'journal-changed', journal)
        require(set(a.names(owned)) == {'image.sfs', 'meta.json', 'native-create.json'}
                and a.read(owned / 'meta.json') == origin, 'candidate-changed', owned)
        created = a.read(owned / 'native-create.json')
        require(request.digest(created.get('writer')) == request.digest(writer), 'creation-proof-disagreement')
        origin_metadata(origin, created)
        check_candidate_record(record, created)
        backing(a, owned, origin)

    check_candidate()
    request.check_stage(a, spec, record, owned=True, host=a.exists(host))
    if record['phase'] == 'import':
        # Both metadata files survived but their directory fence may have failed.
        os.fsync(a.directory(owned))
        # Recheck after the directory fence, before advancing the journal.
        request.check_input(a, spec, scratch, ('repo', *request.SCRATCH_NAMES))
        request.phase(a, journal, record, 'complete')
    order = request.CLEANUP_ORDER
    start = order.index(record['input_cleanup']) if 'input_cleanup' in record else 0
    for index in range(start, len(order) - 1):
        name = order[index]
        pending = record.get('input_cleanup') == name
        remaining = order[index:-2]  # scratch followed by repo, inside input
        if name == 'input':
            parent = a.directory(stage)
            present = a.exists(host)
            if present:
                request.check_input(a, spec, scratch, ())
        else:
            present = a.exists(host / name)
            expected = remaining if present else remaining[1:]
            parent = request.check_input(a, spec, scratch, expected)
        require(present or pending, 'unexplained-absence', host if name == 'input' else host / name)
        if not pending:
            request.publish(a, journal, dict(record, input_cleanup=name))
            record['input_cleanup'] = name
        if present:
            check_candidate()
            request.check_stage(a, spec, record, owned=True, host=True)
            if name == 'input':
                request.check_input(a, spec, scratch, ())
                os.rmdir(name, dir_fd=parent)
                a.bindings.pop(host)
                os.close(a.fds.pop(host))
            elif name == 'repo':
                core.remove_tree(host / name, jobs=spec['jobs'],
                                 before_delete=lambda: request.check_input(a, spec, scratch, remaining))
            else:
                request.check_input(a, spec, scratch, remaining)
                os.unlink(name, dir_fd=parent)
        os.fsync(parent)
        if name == 'input':
            require(not a.exists(host), 'input-remains', host)
        else:
            request.check_input(a, spec, scratch, remaining[1:])
    check_candidate()
    request.check_stage(a, spec, record, owned=True, host=False)
    request.publish(a, journal, dict(record, input_cleanup='complete'))
    record['input_cleanup'] = 'complete'


def publish_installation(a, final, metadata, installation, target, receipt, previous):
    """Complete an admitted install without rewriting its original close or first-use history."""
    from ._native_create_request import digest
    origin = metadata['origin']
    expected = installation['lifecycle']
    path = final / 'native-install.json'
    check_install_close(receipt, target, origin)
    state = lifecycle(a, origin['id'], origin, expected)
    current = a.read(path) if a.exists(path) else None
    require(digest(current) == digest(previous), 'install-proof-changed')
    check_publication_order(a.read(final / 'meta.json'), current, state)
    if previous is None:
        proof = {'operation': 'native-install', 'id': origin['id'], 'transaction': origin['transaction'],
                 'target': metadata['native_image'], 'complete': True, 'guard': receipt,
                 'previous_installation': copy.deepcopy(installation), 'first_mount_attempted': False,
                 'first_use': {'accepted': False}, 'lifecycle': expected}
    else:
        receipts = merged_receipts(previous, installation, target, origin)
        require(len(receipts) <= 128, 'receipt-limit')
        proof = dict(previous, lifecycle=expected, continuation_receipts=receipts)
    install_proof(proof, metadata, target)
    require(proof['first_mount_attempted'] is False and proof['first_use'] == {'accepted': False}, 'first-mount-handoff')
    a.publish(path, proof)
    installed = dict(metadata, state='installed')
    if a.read(final / 'meta.json') != installed:
        a.publish(final / 'meta.json', installed)
    publish_lifecycle(a, origin, expected)
    return installed, proof


def verify_installation(a, final, installed, target, proof, expected):
    """Check the exact published receipts and generation before retiring their journal."""
    from ._native_create_request import digest
    a.check()
    completed = a.read(final / 'native-install.json')
    install_proof(completed, installed, target)
    require(digest(completed) == digest(proof) and completed.get('lifecycle') == expected
            and completed['first_mount_attempted'] is False and completed['first_use'] == {'accepted': False},
            'install-proof-changed')
    require(digest(a.read(final / 'meta.json')) == digest(installed), 'final-metadata-changed')
    require(backing(a, final, installed['origin']) == target, 'backing-changed')
    require(lifecycle(a, installed['id'], installed['origin'], expected) == expected, 'missing-lifecycle')
    a.check()


def sync_install_parents(a, token, source, final, origin, target):
    """Confirm the completed rename under the guard, including on restart."""
    require(not a.exists(source), 'ambiguous-location')
    require(a.bindings[source.parent] == origin['native_image']['parent'], 'stage-substitution')
    a.check()
    require(backing(a, final, origin) == target, 'postmove-backing-changed')
    token.verify(target)
    os.fsync(a.directory(final.parent))
    os.fsync(a.directory(source.parent))
    a.check()


def finalize(a, loaded):
    """Publish only missing installation stages, without recreating lifecycle generations."""
    origin, metadata, record = loaded['origin'], loaded['metadata'], loaded['record']
    source, final, journal = loaded['source'], loaded['final'], loaded['journal']
    target = loaded['target']
    anchor = origin['native_image']['anchor']
    from ._native_create_authority import proof
    created = a.read(loaded['path'] / 'native-create.json')
    writer = proof(origin, created)
    check_candidate_record(record, created)
    from . import _native_create_request as request
    cleanup = 'input_contract' in writer['spec']
    if cleanup:
        finish_input(a, journal, record, origin, writer)
        if record['phase'] != 'install':
            request.phase(a, journal, record, 'install')
    require(request.digest(a.read(journal)) == request.digest(record), 'journal-changed')
    current = dict(target, directory=str(final))
    tokens = []

    def relocate(token):
        a.check()
        token.verify(target)
        require(backing(a, loaded['path'], origin) == target, 'backing-changed')
        if cleanup:
            request.check_stage(a, writer['spec'], record, owned=loaded['path'] == source, host=False)
        installation = record.get('installation')
        if installation is None:
            installation = {'metadata': metadata, 'first_mount_attempted': False, 'rename_attempted': False,
                            'guard': None, 'outcome': 'prepared'}
            record['installation'] = installation
        lifecycle_intent(installation, origin)
        attempts = installation.setdefault('continuation_receipts', [])
        attempts.append({'attempt': uuid.uuid4().hex, 'outcome': 'guard-pending'})
        tokens.append(token)  # Only this attempt can be marked failed.
        a.publish(journal, record)
        if loaded['path'] == source:
            volume = source / 'volume'
            if not a.exists(volume):
                a.check()
                os.mkdir('volume', mode=0o700, dir_fd=a.directory(source))
                os.fsync(a.directory(source))
            require(not a.names(volume), 'occupied-volume')
            if a.read(source / 'meta.json') != metadata:
                a.publish(source / 'meta.json', metadata)
            installation.update(rename_attempted=True, outcome='rename-attempted')
            a.publish(journal, record)
            a.check()
            token.verify(target)
            if cleanup:
                request.check_stage(a, writer['spec'], record, owned=True, host=False)
            require(not a.exists(final), 'destination-appeared')
            # Existing move uses RENAME_EXCL; a newly appeared destination is never replaced.
            _native._scan.move(source, final)
            # Transfer existing pins to their new names before validating post-move binding.
            moved = [p for p in a.fds if p == source or p.is_relative_to(source)]
            for old in moved:
                new = final / old.relative_to(source)
                a.fds[new] = a.fds.pop(old)
                a.bindings[new] = a.bindings.pop(old)
            for old in list(a.files):
                if old.is_relative_to(source):
                    a.files[final / old.relative_to(source)] = a.files.pop(old)
        sync_install_parents(a, token, source, final, origin, current)

    receipt = None
    try:
        receipt = _native.guarded(target, relocate, anchor=anchor, expected_anchor=anchor)
        check_install_close(receipt, current, origin)
    except BaseException:
        if tokens:
            if receipt is None:
                receipt = getattr(tokens[0], 'close_result', None)
            attempts = record.get('installation', {}).get('continuation_receipts', [])
            if attempts:
                attempts[-1] = {**attempts[-1], 'outcome': 'failed', 'guard': receipt}
                try:
                    a.publish(journal, record)
                except BaseException:
                    pass  # The durable pending attempt still records uncertainty.
        raise
    installation = record['installation']
    installation['continuation_receipts'][-1].update(outcome='consumed', guard=receipt)
    a.publish(journal, record)
    installed, published = publish_installation(a, final, metadata, installation, current, receipt, loaded['proof'])
    os.fsync(a.directory(final))
    os.fsync(a.directory(a.root / 'lifecycle'))
    if cleanup:
        request.check_stage(a, writer['spec'], record, owned=False, host=False)
    require(request.digest(a.read(final / 'native-create.json')) == request.digest(created),
            'creation-proof-disagreement')
    require(request.digest(a.read(journal)) == request.digest(record), 'journal-changed')
    verify_installation(a, final, installed, current, published, installation['lifecycle'])
    os.unlink(journal.name, dir_fd=a.directory(journal.parent))
    os.fsync(a.directory(journal.parent))
    from ._native_binding import enroll
    store = core.Store.__new__(core.Store); store.root = a.root
    enroll(store, a, final, installed)
    return {'status': 'installed-unmounted', 'workspace': origin['id'], 'transaction': origin['transaction'], 'path': str(final)}


def sync_absent_journal(a, journal):
    """A visible unlink may still need its directory sync before first enrollment."""
    a.check()
    require(not a.exists(journal), 'binding-pending-operation')
    os.fsync(a.directory(journal.parent))
    a.check()
    require(not a.exists(journal), 'binding-pending-operation')


def installed_result(a, loaded):
    response = {'workspace': loaded['origin']['id'], 'transaction': loaded['origin']['transaction'],
                'path': str(loaded['path'])}
    if loaded['proof']['first_mount_attempted']:
        return {**response, 'status': 'already-installed', 'handoff': 'mount-state'}
    from ._native_create_authority import proof
    proof(loaded['origin'], a.read(loaded['path'] / 'native-create.json'))
    require(not a.names(loaded['path'] / 'volume'), 'occupied-volume')
    from ._native_binding import NAME, enroll
    if not a.exists(loaded['path'] / NAME):
        # Installation may have finished and removed its journal before binding
        # publication. An exact retry must finish that guarded enrollment too.
        store = core.Store.__new__(core.Store); store.root = a.root
        sync_absent_journal(a, loaded['journal'])
        enroll(store, a, loaded['path'], a.read(loaded['path'] / 'meta.json'))
        a.check()
    else:
        anchor = loaded['origin']['native_image']['anchor']
        _native.guarded(loaded['target'], lambda token: a.check(), anchor=anchor, expected_anchor=anchor)
        a.check()
        os.fsync(a.directory(loaded['journal'].parent))
    return {**response, 'status': 'installed-unmounted', 'already_installed': True}


def continue_creation(root, workspace, transaction, *, profile=None, host=None):
    """Exact transaction continuation. Internal statuses carry no CLI wording."""
    response = {'status': 'blocked', 'workspace': workspace, 'transaction': transaction}
    try:
        core.identifier(workspace, 32)
        core.identifier(transaction, 32)
        with core.Store.existing(root, shared=False) as (store, a):
            from ._native_creation_purge import completed, disposal_state
            journal = a.root / 'journals' / (workspace + '.json')
            if a.exists(journal):
                record = a.read(journal)
                if 'disposal' in record:
                    loaded = disposal_state(a, record, workspace, transaction)
                    return {**response, 'status': loaded['status'], **loaded['inspection']}
            completion = completed(a, workspace, transaction)
            if completion is not None:
                from ._native_create_retry import follow_purged
                return follow_purged(store, a, completion)
            journal = a.root / 'journals' / (workspace + '.json')
            if a.exists(journal):
                record = a.read(journal)
                if record.get('protocol') in (2, 3):
                    from . import _native_create_request as request, _native_create_retry as retry
                    require(record.get('transaction') == transaction, 'transaction-mismatch')
                    require(type(record.get('result', {})) is dict, 'invalid-result-resources')
                    if record.get('phase') in request.PREINSTALL and record.get('result', {}).get('candidate_complete') is not True:
                        spec, held = retry.acquire(a, record)
                        require((profile is None or profile == spec['profile'])
                                and (host is None or str(host) == spec['host']), 'settings-frozen')
                        return retry.continue_locked(store, a, record, spec, held)
                    if 'scratch' in record:
                        a.lock(a.root / 'locks' / ('seed-' + core.identifier(record.get('seed'), 64)), shared=True)
            a.lock(a.root / 'locks' / ('use-' + workspace))
            a.lock(a.root / 'locks' / ('workspace-' + workspace))
            rows, owners, affected = discover(a)
            require(not affected, 'inventory-incomplete')
            loaded = load(a, workspace, transaction, profile=profile, host=host)
            conflicts(a, loaded, owners)
            if loaded['status'] == 'already-installed':
                response.update(installed_result(a, loaded))
            else:
                response.update(finalize(a, loaded))
    except (OSError, ValueError, TypeError, RecursionError, core.StallionError) as error:
        response.update(diagnostic(error))
        if isinstance(error, BlockingIOError):
            response['status'] = 'busy'
    return response
