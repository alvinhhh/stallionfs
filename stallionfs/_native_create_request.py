"""Durable immutable requests and controller identity for native creation."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from . import core
from ._native_create_recovery import Admission, KEYS, pair, require, safe

PROTOCOL = 3
INPUT_CONTRACT = 'scratch-v1'
METHOD = 'git-exact-checkout-v3'
LEGACY_METHOD = 'git-exact-checkout-v2'
DEFAULT_BUDGET = {
    'policy': 'finite-traversal-v2-derived',
    'header_sha256': 'fdc0e99ed384381bd60ef0058e1bcab2b7c33e7a50a2cc18aaede9cf01f8c30b',
    'implementation_sha256': 'eda139bb114542b03d9736a182b4144368ebe649988e3b9836f0a5a1f792df05',
}
HISTORICAL_BUDGET = {
    'policy': 'finite-traversal-v2-derived',
    'header_sha256': '9e4d18292efc23bda796609d9c4a0e695fca921d859562096eac6440fcad868c',
    'implementation_sha256': 'a9d2934ba3b2b21f184dc67148892d9fbc9e52f62a670d624218dec2b46460a1',
}
PREVIOUS_BUDGET = dict(HISTORICAL_BUDGET,
    implementation_sha256='bad196d30359ca5410cf3474771ccb3ebad9b874507a6cbb63ab59d700af9841')
PREINSTALL = {'specified', 'preflight', 'clone', 'branch', 'import'}
FIELDS = {'protocol', 'workspace', 'transaction', 'seed', 'seed_identity', 'commit', 'name', 'branch',
          'capacity_gib', 'jobs', 'budget', 'install', 'profile', 'host', 'stage', 'stage_identity',
          'input_identity', 'object', 'store_lock', 'seed_lock', 'lease', 'workspace_lock', 'method', 'runtime', 'parent'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def branch_name(name, workspace):
    core.identifier(workspace, 32)
    require(isinstance(name, str) and (not name or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name)), 'invalid-name')
    # Generated ref must obey Git's grammar, including names otherwise valid as labels.
    require('..' not in name and '@{' not in name, 'invalid-branch-name')
    return f"stallionfs/{name + '-' if name else ''}{workspace}"


def immutable(a, path, value):
    """Exclusive publication, complete data/namespace fencing, and exact readback."""
    a.check()
    parent = a.directory(path.parent)
    data = json.dumps({'format': 1, **value}, sort_keys=True, allow_nan=False).encode() + b'\n'
    fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
    try:
        require(os.write(fd, data) == len(data), 'short-write', path)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(parent)
    require(a.read(path) == value, 'request-readback', path)
    a.check()


def publish(a, path, value):
    a.publish(path, value)
    require(a.read(path) == value, 'journal-readback', path)
    a.check()


def marker(record):
    return {**{key: record[key] for key in KEYS}, 'protocol': record['protocol'], 'spec_digest': record['spec_digest']}


SCRATCH_NAMES = ('native-inventory', 'native-values', 'native-ranges', 'native-xattr-names')
CLEANUP_ORDER = (*reversed(SCRATCH_NAMES), 'repo', 'input', 'complete')


def validate_scratch(spec, record):
    """Validate retained identities without opening a possibly retired stage."""
    from ._native_create_recovery import uint64
    require(type(spec) is dict and type(record) is dict, 'invalid-scratch')
    if 'input_contract' not in spec:
        require('scratch' not in record and 'input_cleanup' not in record, 'unexpected-scratch')
        return None
    require(spec['input_contract'] == INPUT_CONTRACT and type(spec.get('protocol')) is int
            and spec['protocol'] == PROTOCOL, 'invalid-input-contract')
    phase = record.get('phase')
    if 'scratch' not in record:
        require('input_cleanup' not in record and 'installation' not in record, 'unexpected-input-cleanup')
        # A compact purge receipt omits the pre-import journal. Its disposal
        # manifest independently binds any scratch prefix, including an empty one.
        if record.get('operation') != 'native-create-purge' or 'phase' in record:
            require(phase in PREINSTALL and record.get('creation_attempted') is False
                    and record.get('outcome') == 'preparing' and 'result' not in record, 'missing-scratch')
        return None
    scratch = record['scratch']
    require(type(record.get('protocol')) is int and record['protocol'] == PROTOCOL
            and phase in ('import', 'complete', 'install')
            and type(record.get('creation_attempted')) is bool
            and type(scratch) is dict and set(scratch) == {'parent', 'repository', 'files'}
            and type(scratch['files']) is dict, 'invalid-scratch')
    files = scratch['files']
    # JSON publication sorts keys. Only the set of names encodes the prefix.
    require(set(files) == set(SCRATCH_NAMES[:len(files)])
            and (len(files) == len(SCRATCH_NAMES)
                 or phase == 'import' and not record['creation_attempted'] and 'result' not in record
                 and record.get('outcome', 'preparing') == 'preparing'), 'invalid-scratch-prefix')
    complete = type(record.get('result')) is dict and record['result'].get('candidate_complete') is True
    if 'result' not in record and record.get('operation') != 'native-create-purge':
        require(record.get('outcome') == ('creation-attempted' if record['creation_attempted'] else 'preparing'),
                'invalid-scratch-phase')
    if phase != 'import' or complete:
        require(complete and record['creation_attempted'] and record.get('actors')
                and 'replacement' not in record and 'disposal' not in record, 'invalid-scratch-phase')
    require(('input_cleanup' not in record or phase != 'import' and record['input_cleanup'] in CLEANUP_ORDER)
            and ('installation' not in record or phase == 'install' and type(record['installation']) is dict)
            and (phase != 'install' or record.get('input_cleanup') == 'complete'), 'invalid-input-cleanup')
    parent = scratch['parent']
    seen = set()
    for identity in (parent, scratch['repository'], *files.values()):
        require(type(identity) is list and len(identity) == 2 and all(uint64(n) for n in identity)
                and identity[0] == parent[0] and identity[1] not in seen, 'invalid-scratch-identity')
        seen.add(identity[1])
    require(parent == spec.get('input_identity') and all(type(n) is int for n in spec['input_identity']),
            'scratch-parent')
    for key in ('stage_identity', 'object'):
        if key in spec:
            require(type(spec[key]) is list and len(spec[key]) == 2 and all(uint64(n) for n in spec[key])
                    and spec[key][0] == parent[0] and spec[key][1] not in seen, 'invalid-scratch-identity')
            seen.add(spec[key][1])
    actors = record.get('actors')
    if actors:
        require(type(actors) is list and len(actors) == 5
                and all(type(row) is dict and type(row.get('input')) is dict
                        and digest(row['input'].get('repository')) == digest(scratch['repository'])
                        for row in actors), 'actor-input-disagreement')
    return scratch


def check_input(a, spec, scratch, names, *, empty=False):
    """Check the entire remaining namespace before using any one entry."""
    host = Path(spec['stage']) / 'input'
    parent = a.directory(host)
    require(a.bindings[host] == spec['input_identity'] == scratch['parent'], 'scratch-parent', host)
    require(set(a.names(host)) == set(names), 'unexpected-input-entry', host)
    for name in names:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if name == 'repo':
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                    and pair(info) == scratch['repository'], 'repository-substitution', host / name)
        else:
            require(safe(info) and stat.S_IMODE(info.st_mode) == 0o600
                    and pair(info) == scratch['files'][name] and (not empty or not info.st_size),
                    'scratch-substitution', host / name)
    a.check()
    return parent


def check_import(a, journal, spec, record, *, empty=False):
    scratch = validate_scratch(spec, record)
    require(scratch is not None and len(scratch['files']) == len(SCRATCH_NAMES), 'incomplete-scratch')
    require(validate(a, record) == spec and digest(a.read(journal)) == digest(record), 'journal-changed')
    bind_controller(a, spec)
    bind_lock(a, a.root / 'locks' / ('seed-' + spec['seed']), spec['seed_lock'])
    stage = Path(spec['stage'])
    require(not a.exists(Path(record['final'])) and not a.names(stage / 'owned'), 'candidate-collision')
    check_stage(a, spec, record, owned=True, host=True)
    check_input(a, spec, scratch, ('repo', *SCRATCH_NAMES), empty=empty)


def prepare_scratch(a, journal, spec, record):
    """Never infer ownership of an entry left between creation and publication."""
    actors = record['actors']
    require(len(actors) == 5, 'unverified-writer')
    scratch = {'parent': spec['input_identity'], 'repository': actors[0]['input']['repository'], 'files': {}}
    initial = dict(record, scratch=scratch)
    validate_scratch(spec, initial)
    parent = check_input(a, spec, scratch, ('repo',))
    os.fsync(parent)
    publish(a, journal, initial)
    record['scratch'] = scratch
    for name in SCRATCH_NAMES:
        bind_controller(a, spec)
        check_input(a, spec, scratch, ('repo', *scratch['files']), empty=True)
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(safe(info) and stat.S_IMODE(info.st_mode) == 0o600 and not info.st_size, 'unsafe-scratch')
            os.fsync(fd)
            os.fsync(parent)
            next_scratch = dict(scratch, files={**scratch['files'], name: pair(info)})
            next_record = dict(record, scratch=next_scratch)
            validate_scratch(spec, next_record)
            check_input(a, spec, next_scratch, ('repo', *next_scratch['files']), empty=True)
            publish(a, journal, next_record)
            record['scratch'] = scratch = next_scratch
        finally:
            os.close(fd)
    # The bridge must not share mutable identity lists with the journal or spec.
    return copy.deepcopy(scratch)


def check_stage(a, spec, record, *, owned, host):
    """Preserve the controls and log layout needed for offline maintenance."""
    from ._native_create_recovery import preflight_archive
    stage = Path(spec['stage'])

    def layout(path, names):
        require(set(a.names(path)) == set(names), 'unexpected-stage-entry', path)

    def control(path):
        info = os.stat(path.name, dir_fd=a.directory(path.parent), follow_symlinks=False)
        require(safe(info) and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe-stage-control', path)
        return info.st_size

    expected = {'create-spec.json', 'native-create', 'actors', 'discovery'}
    if owned:
        expected.add('owned')
    if host:
        expected.add('input')
    layout(stage, expected)
    if owned:
        info = os.stat('owned', dir_fd=a.directory(stage), follow_symlinks=False)
        require(safe(info, True) and pair(info) == spec['object'], 'object-substitution')
    require(a.bindings[stage] == spec['stage_identity'] and record['stage'] == str(stage)
            and digest(a.read(stage / 'create-spec.json')) == digest(spec)
            and digest(a.read(stage / 'native-create')) == digest(marker(record)), 'stage-substitution')
    for name in ('create-spec.json', 'native-create', 'discovery/record.json'):
        control(stage / name)
    preflight_archive(a, record, stage)
    actors, discovery = stage / 'actors', stage / 'discovery'
    helpers = ('00-verify-package', '01-discover') if spec['install'] else ('00-verify-package',)
    roles = ('00-config', '01-refs', '02-head', '03-head-state', '04-checkout')
    layout(actors, ('environment', *roles))
    layout(discovery, ('record.json', *helpers))
    env = actors / 'environment'
    dirs = ('home', 'xdg', 'tmp', 'inspect')
    layout(env, ('empty-config', *dirs))
    require(control(env / 'empty-config') == 0, 'changed-empty-config')
    for name in dirs:
        layout(env / name, ())
    for directory, names, rows in ((actors, roles, record['actors']), (discovery, helpers, record['helpers'])):
        require(len(names) == len(rows), 'missing-stage-logs')
        for name, row in zip(names, rows):
            log = directory / name
            layout(log, ('stdout', 'stderr'))
            require(control(log / 'stdout') + control(log / 'stderr') == row.get('output_bytes'),
                    'changed-stage-log', log)
    a.check()


def bind_lock(a, path, expected):
    """Check an already-held descriptor and its namespace, never create a replacement."""
    a.check(path)
    require(a.bindings[path] == expected, 'lock-substitution', path)


def bind_controller(a, spec):
    lease = a.root / 'locks' / ('use-' + spec['workspace'])
    work = a.root / 'locks' / ('workspace-' + spec['workspace'])
    bind_lock(a, lease, spec['lease']['file'])
    require(os.pread(a.fds[lease], 66, 0) == (spec['lease']['generation'] + '\n').encode(), 'lease-generation')
    bind_lock(a, work, spec['workspace_lock'])


def validate(a, record, *, stage_required=True):
    """Bind request/marker/journal without inspecting the old input or partial image."""
    from ._native_create_recovery import ownership, PRODUCER, PROTOCOL2
    require(type(record) is dict and set(record) <= PRODUCER | PROTOCOL2 | {'installation'}
            and record.get('phase') in PREINSTALL | {'complete', 'install'}
            and ('completion_file' not in record or 'disposal' in record)
            and type(record.get('creation_attempted')) is bool, 'request-journal-schema')
    stage = ownership(a, record, record['workspace'])
    require(type(record.get('protocol')) is int and record['protocol'] in (2, PROTOCOL), 'legacy-request')
    spec = a.read(stage / 'create-spec.json')
    schema(spec)
    require(spec['protocol'] == record['protocol'], 'request-protocol')
    require(spec['stage'] == str(a.root / 'staging' / ('native-create-' + spec['transaction'])), 'request-stage')
    require(digest(spec) == record.get('spec_digest'), 'request-digest')
    require(a.read(stage / 'native-create') == marker(record), 'marker-journal-disagreement')
    require(all(spec[key] == record[key] for key in ('workspace', 'transaction', 'seed', 'stage', 'stage_identity', 'object')), 'request-owner')
    require(spec['branch'] == branch_name(spec['name'], spec['workspace']), 'request-branch')
    journal_result(spec, record)
    bind_lock(a, a.root / '.lock', spec['store_lock'])
    require(a.bindings[stage] == spec['stage_identity'], 'stage-substitution')
    lease = a.root / 'locks' / ('use-' + record['workspace'])
    work = a.root / 'locks' / ('workspace-' + record['workspace'])
    if lease in a.fds:
        bind_lock(a, lease, spec['lease']['file'])
        require(os.pread(a.fds[lease], 66, 0) == (spec['lease']['generation'] + '\n').encode(), 'lease-generation')
    if work in a.fds:
        bind_lock(a, work, spec['workspace_lock'])
    if stage_required:
        for path, expected in ((stage / 'input', spec['input_identity']), (stage / 'owned', spec['object'])):
            info = os.stat(path.name, dir_fd=a.directory(stage), follow_symlinks=False)
            require(safe(info, True) and pair(info) == expected, 'directory-substitution', path)
    return spec



def phase(a, journal, record, value):
    require(value in PREINSTALL | {'complete', 'install'}, 'invalid-phase')
    record['phase'] = value
    publish(a, journal, record)


def encoded(value):
    return json.dumps({'format': 1, **value}, sort_keys=True, allow_nan=False).encode() + b'\n'


def generation(parent, workspace, transaction):
    parent_digest = parent['spec_digest'] if parent else None
    return hashlib.sha256(b'sfs replacement lease v1\0' + json.dumps(
        [parent_digest, workspace, transaction], separators=(',', ':')).encode()).hexdigest()


def _control(a, path, expected, *, finish=False):
    """Only append an exact expected suffix to the same bootstrap inode."""
    parent = a.directory(path.parent)
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if not a.exists(path):
        require(finish, 'bootstrap-missing', path)
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(path.name, flags, 0o600, dir_fd=parent)
    try:
        info = os.fstat(fd)
        require(safe(info) and info.st_size <= len(expected), 'unsafe-bootstrap-control', path)
        data = os.pread(fd, len(expected) + 1, 0)
        require(expected.startswith(data), 'bootstrap-prefix', path)
        require(pair(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) == pair(info), 'bootstrap-substitution')
        if finish:
            if len(data) != len(expected):
                os.lseek(fd, len(data), os.SEEK_SET)
                require(os.write(fd, expected[len(data):]) == len(expected) - len(data), 'bootstrap-short-write')
            os.fsync(fd)
            os.fsync(parent)
            require(os.pread(fd, len(expected) + 1, 0) == expected, 'bootstrap-readback')
        return len(data) == len(expected)
    finally:
        os.close(fd)


@contextlib.contextmanager
def prepare_controller(root, held, seed_path, seed_meta, *, workspace, transaction, name, jobs, capacity,
                       budget, install_profile, host, runtime, parent=None, resume=False):
    """One bounded bootstrap, optionally completing a reserved control-only prefix."""
    from ._native_create_recovery import settings
    from ._native_create_authority import qualified
    policy = {'explicit': budget} if budget is not None else DEFAULT_BUDGET.copy()
    validate_budget(policy)
    validate_runtime(runtime, PROTOCOL)
    qualified(runtime)
    profile, effective_host = settings(install_profile or 'production', host)
    core.identifier(workspace, 32); core.identifier(transaction, 32)
    a = Admission(root)
    stage = a.root / 'staging' / ('native-create-' + transaction)
    lease = a.root / 'locks' / ('use-' + workspace)
    work = a.root / 'locks' / ('workspace-' + workspace)
    journal = a.root / 'journals' / (workspace + '.json')
    paths = [stage, stage / 'input', stage / 'owned', lease, work,
             stage / 'create-spec.json', stage / 'native-create', journal]
    try:
        a.directory(a.root)
        for path, descriptor in ((a.root / '.lock', held[0]),
                                 (a.root / 'locks' / ('seed-' + seed_meta['id']), held[1])):
            a.directory(path.parent)
            a.fds[path] = os.dup(descriptor)
            a.bindings[path] = pair(os.fstat(descriptor))
            a.check(path)
            os.fsync(descriptor)
            os.fsync(a.directory(path.parent))
        present = [os.path.lexists(path) for path in paths]
        require(resume or not any(present), 'bootstrap-collision')
        require(not a.exists(a.root / 'workspaces' / workspace)
                and not a.exists(a.root / 'lifecycle' / (workspace + '.json')), 'bootstrap-final-collision')
        # Only a dependency prefix can have been produced before the effect barrier.
        require(present == sorted(present, reverse=True), 'bootstrap-dependency-gap')
        if present[0]:
            require(set(a.names(stage)) <= {'input', 'owned', 'create-spec.json', 'native-create'}, 'bootstrap-extra')
        for path, exists in zip(paths[1:3], present[1:3]):
            if exists:
                require(not a.names(path), 'bootstrap-payload')
        lease_data = (generation(parent, workspace, transaction) + '\n').encode()
        if present[3]:
            complete = _control(a, lease, lease_data)
            require(complete or not any(present[4:]), 'bootstrap-dependency-incomplete')
        if present[4]:
            require(_control(a, work, b''), 'bootstrap-workspace-lock')

        def values():
            spec = {'protocol': PROTOCOL, 'workspace': workspace, 'transaction': transaction, 'seed': seed_meta['id'],
                'seed_identity': pair(seed_path.lstat()), 'commit': seed_meta['commit'], 'name': name,
                'branch': branch_name(name, workspace), 'capacity_gib': capacity, 'jobs': jobs,
                'budget': policy, 'input_contract': INPUT_CONTRACT,
                'install': install_profile is not None, 'profile': profile, 'host': effective_host,
                'stage': str(stage), 'stage_identity': pair(stage.lstat()), 'input_identity': pair((stage / 'input').lstat()),
                'object': pair((stage / 'owned').lstat()), 'store_lock': pair(os.fstat(held[0])),
                'seed_lock': pair(os.fstat(held[1])), 'lease': {'file': pair(lease.lstat()), 'generation': lease_data.decode().strip()},
                'workspace_lock': pair(work.lstat()), 'method': METHOD, 'runtime': runtime, 'parent': parent}
            record = {'operation': 'native-create', 'transaction': transaction, 'workspace': workspace, 'seed': seed_meta['id'],
                'stage': str(stage), 'stage_identity': spec['stage_identity'], 'candidate': str(stage / 'owned'),
                'object': spec['object'], 'final': str(a.root / 'workspaces' / workspace),
                'creation_attempted': False, 'outcome': 'preparing',
                'native_image': {'component': 'image.sfs', 'file': None, 'uuid': None, 'anchor': None},
                'protocol': PROTOCOL, 'spec_digest': digest(spec), 'phase': 'specified', 'actors': []}
            return spec, record
        # Validate every existing control BEFORE completing even an earlier suffix.
        if present[5]:
            spec, record = values()
            for index, expected in ((5, spec), (6, marker(record)), (7, record)):
                if present[index]:
                    complete = _control(a, paths[index], encoded(expected))
                    require(complete or not any(present[index + 1:]), 'bootstrap-dependency-incomplete')
        for path in paths[:3]:
            if not os.path.lexists(path):
                os.mkdir(path.name, mode=0o700, dir_fd=a.directory(path.parent))
            a.directory(path)
            os.fsync(a.directory(path))
            os.fsync(a.directory(path.parent))
        # Holding a descriptor is not permission to refresh an existing identity.
        for path, expected in ((lease, lease_data), (work, b'')):
            if not a.exists(path):
                fd = os.open(path.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=a.directory(path.parent))
                os.close(fd)
            a.lock(path)
            _control(a, path, expected, finish=True)
        spec, record = values()
        for path, value in ((paths[5], spec), (paths[6], marker(record)), (journal, record)):
            _control(a, path, encoded(value), finish=True)
            require(a.read(path) == value, 'bootstrap-readback')
        validate(a, record)
        yield a, spec, record
        a.check()
    finally:
        a.close()


def schema(spec):
    from ._native_create_recovery import settings
    require(type(spec) is dict and set(spec) in (FIELDS, FIELDS | {'input_contract'})
            and type(spec['protocol']) is int
            and spec['protocol'] in (2, PROTOCOL)
            and spec['method'] == (LEGACY_METHOD if spec['protocol'] == 2 else METHOD), 'request-schema')
    current = 'input_contract' in spec
    require(not current or spec['protocol'] == PROTOCOL and spec['input_contract'] == INPUT_CONTRACT,
            'invalid-input-contract')
    for key, length in (('workspace', 32), ('transaction', 32), ('seed', 64)):
        core.identifier(spec[key], length)
    require(type(spec['commit']) is str and re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', spec['commit'])
            and spec['branch'] == branch_name(spec['name'], spec['workspace'])
            and type(spec['capacity_gib']) is int and 1 <= spec['capacity_gib'] <= 65536
            and type(spec['jobs']) is int and 1 <= spec['jobs'] <= 4
            and type(spec['install']) is bool, 'request-values')
    settings(spec['profile'], spec['host'])
    for key in ('seed_identity', 'stage_identity', 'input_identity', 'object', 'store_lock', 'seed_lock', 'workspace_lock'):
        require(type(spec[key]) is list and len(spec[key]) == 2
                and all(type(n) is int and n >= 0 for n in spec[key]), 'request-identity')
    lease = spec['lease']
    require(type(lease) is dict and set(lease) == {'file', 'generation'} and type(lease['file']) is list
            and len(lease['file']) == 2 and all(type(n) is int and n >= 0 for n in lease['file'])
            and type(lease['generation']) is str and re.fullmatch('[0-9a-f]{64}', lease['generation']), 'request-lease')
    parent = spec['parent']
    if parent is not None:
        keys = {'workspace', 'transaction', 'spec_digest'}
        require(type(parent) is dict and (set(parent) == keys or current
                and set(parent) == keys | {'input_contract'} and parent['input_contract'] == INPUT_CONTRACT),
                'request-parent')
        core.identifier(parent['workspace'], 32); core.identifier(parent['transaction'], 32); core.identifier(parent['spec_digest'], 64)
    require(lease['generation'] == generation(parent, spec['workspace'], spec['transaction']), 'request-generation')
    validate_budget(spec['budget'], historical=not current)
    require(current or spec['budget'] != DEFAULT_BUDGET, 'missing-input-contract')
    validate_runtime(spec['runtime'], spec['protocol'])


def validate_budget(budget, *, historical=False):
    from ._native_create_recovery import BUDGET_KEYS
    if historical and budget in (HISTORICAL_BUDGET, PREVIOUS_BUDGET):
        return
    if budget != DEFAULT_BUDGET:
        require(type(budget) is dict and set(budget) == {'explicit'} and type(budget['explicit']) is dict
                and set(budget['explicit']) == BUDGET_KEYS
                and all(type(n) is int and 0 < n < 1 << 64 for n in budget['explicit'].values()), 'request-budget')


def journal_result(spec, record):
    if 'result' in record:
        result_budget(spec, record['result'])
        require(record.get('outcome') == record['result']['outcome'], 'invalid-result-state')
    else:
        require(record.get('outcome') in ('preparing', 'creation-attempted'),
                'invalid-result-state')
    validate_scratch(spec, record)
    if 'replacement' in record:
        from ._native_create_retry import _reservation
        _reservation(record['replacement'], spec)


def result_budget(spec, result):
    from ._native_create_recovery import BUDGET_KEYS, uint64
    resources = result.get('resources') if type(result) is dict else None
    actual = resources.get('budget') if type(resources) is dict else None
    require(type(actual) is dict and set(actual) == BUDGET_KEYS
            and resources.get('policy') == 'finite-traversal-v2'
            and all(uint64(n) for n in actual.values()), 'invalid-result-resources')
    # A missing success flag must never turn a finished candidate into disposable input.
    flags = ('ok', 'candidate_complete', 'creation_attempted', 'import_committed', 'verified')
    require(all(type(result.get(key)) is bool for key in flags), 'invalid-result-state')
    complete, attempted = result['candidate_complete'], result['creation_attempted']
    outcome = 'candidate-created' if complete else 'retained-incomplete' if attempted else 'not-created'
    require(result['ok'] is complete and result.get('outcome') == outcome
            and (not complete or result['verified'])
            and (not result['verified'] or result['import_committed'])
            and (not result['import_committed'] or attempted), 'invalid-result-state')
    # The importer selects a budget only after committing the imported tree.
    if not result['import_committed']:
        require(result.get('budget_explicit') is False and not any(actual.values()), 'result-budget-disagreement')
        return
    budget = spec['budget']
    explicit = 'explicit' in budget
    require(result.get('budget_explicit') is explicit and all(actual.values())
            and (not explicit or actual == budget['explicit']), 'result-budget-disagreement')


def validate_runtime(runtime, protocol):
    from . import _bundle
    from ._bundle import PUBLISHER_TEAM
    contract = _bundle.LEGACY_GIT_CONTRACT if protocol == 2 else _bundle.GIT_CONTRACT
    require(type(runtime) is dict and set(runtime) == set(contract) | {'input_inventory_sha256', 'payload_entries', 'payload_sha256',
                'descriptor_sha256', 'executable_sha256', 'source_build_id', 'publisher'}
            and all(runtime[key] == value for key, value in contract.items())
            and runtime['publisher'] == PUBLISHER_TEAM and type(runtime['payload_entries']) is int
            and 0 < runtime['payload_entries'] <= 4096, 'request-runtime')
    for key in ('input_inventory_sha256', 'payload_sha256', 'descriptor_sha256', 'executable_sha256', 'source_build_id'):
        core.identifier(runtime[key], 64)
