"""Deliberate, journaled disposal of an exactly selected pre-install creation."""
from __future__ import annotations

import errno
import os
from pathlib import Path
import stat

from . import core, _native
from . import _native_create_request as request
from ._native_create_recovery import require, pair, safe, diagnostic

ACTORS = ('00-config', '01-refs', '02-head', '03-head-state', '04-checkout')


def isolation(a, record, backing):
    stage = Path(record['stage'])
    from ._scan import mounts
    require(not any(Path(row['path']) == stage or Path(row['path']).is_relative_to(stage)
                    for row in mounts()), 'occupied-stage')
    _references(a, record, backing)


def _references(a, record, backing):
    stage = Path(record['stage'])
    for name in a.names(a.root / 'journals'):
        if name == record['workspace'] + '.json':
            continue
        other = a.read(a.root / 'journals' / name)
        require(not any(other.get(key) == record[key] for key in ('workspace', 'transaction', 'stage', 'object')),
                'conflicting-owner')
    for kind in ('workspaces', 'trash'):
        container = a.root / kind
        for name in a.names(container):
            metadata = a.read(container / name / 'meta.json')
            target = metadata.get('native_image', {})
            require(type(target) is dict and target.get('directory') != str(stage / 'owned')
                    and (backing is None or target.get('file') != backing), 'external-backing-reference')


def writers(record):
    """A free controller lease cannot repair missing process completion evidence."""
    if 'helpers' in record or 'child_pending' in record:
        try:
            _native.check_helpers(record, {'verify-package', 'discover'})
        except core.StallionError:
            require(False, 'unverified-writer')
    actors = record.get('actors')
    require(type(actors) is list and len(actors) <= len(ACTORS), 'unverified-writer')
    for number, actor in enumerate(actors):
        require(type(actor) is dict and actor.get('role') == ACTORS[number]
                and actor.get('environment') == 'native-git-empty-environment-v3', 'unverified-writer')
        if actor.get('outcome') == 'not-launched':
            require(actor.get('pid') is None and actor.get('reaped') is False
                    and actor.get('child_pending') is False and actor.get('returncode') is None, 'unverified-writer')
        else:
            require(actor.get('child_pending') is False and actor.get('reaped') is True
                    and type(actor.get('returncode')) is int and actor.get('streams_eof') is True
                    and actor.get('streams_durable') is True and actor.get('outcome') in ('success', 'error')
                    and not actor.get('stream_close_errors') and not actor.get('receipt_error'), 'unverified-writer')


def _checkout_writer(record, spec):
    """Import follows a successful preflight and all five checkout commands."""
    from ._native_create_retry import actors
    from ._native_create_authority import packet, validate_preflight

    rows = record.get('actors')
    require(type(rows) is list and len(rows) == len(ACTORS), 'unverified-writer')
    actors(record, spec, pending=False)
    for row, code in zip(rows, (0, 0, 0, 1, 0)):
        require(row['returncode'] == code and row['outcome'] == ('error' if code else 'success')
                and row['executable'] == rows[0]['executable']
                and request.digest(row['runtime']) == request.digest(spec['runtime']), 'unverified-writer')
    writer = packet(spec, record)
    validate_preflight(spec, writer['preflight'])
    return writer


def _checkout_logs(record, entries):
    # The manifest retains the original lengths even after authorized removals.
    stage = Path(record['stage'])
    sizes = {item['path']: item['stamp'][0] for item in entries if item['kind'] == 'file'}
    for row in record['actors'] + record['helpers']:
        stdout, stderr = (str(Path(row[key]).relative_to(stage)) for key in ('stdout', 'stderr'))
        require(stdout in sizes and stderr in sizes and sizes[stdout] + sizes[stderr] == row['output_bytes'],
                'unverified-writer')


def scope(a, record, spec):
    """Fixed metadata grammar; the clone tree uses the existing native deleter."""
    stage = Path(record['stage'])
    require(record.get('phase') in request.PREINSTALL and 'installation' not in record
            and not a.exists(a.root / 'workspaces' / record['workspace']), 'installation-entered')
    require(set(a.names(stage)) <= {'input', 'owned', 'actors', 'discovery', 'create-spec.json', 'native-create'}, 'unexpected-stage-entry')
    result = []
    def entry(path, kind, expected=None):
        parent = a.directory(path.parent)
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require(info.st_dev == os.fstat(parent).st_dev, 'foreign-filesystem')
        item = {'path': str(path.relative_to(stage)), 'kind': kind, 'authorized': False,
                'file': pair(info) if expected is None else expected}
        if kind == 'file':
            item['stamp'] = [info.st_size, info.st_mtime_ns, info.st_ctime_ns]
        _check_entry(path, item, info)
        result.append(item)

    source = stage / 'input'
    scratch = request.validate_scratch(spec, record)
    names = set(a.names(source))
    if scratch is None:
        require(names <= {'repo'}, 'unexpected-input-entry')
    else:
        require(a.bindings[source] == scratch['parent'] and names == {'repo', *scratch['files']},
                'unexpected-input-entry')
        # Keep the repository in place until every recorded sibling is gone.
        for name in request.SCRATCH_NAMES:
            if name in scratch['files']:
                entry(source / name, 'file', scratch['files'][name])
    if 'repo' in names:
        entry(source / 'repo', 'tree', scratch['repository'] if scratch is not None else None)
    owned = stage / 'owned'
    contents = set(a.names(owned))
    # The producer writes both controls only after a successful import.
    require(contents.isdisjoint({'meta.json', 'native-create.json'}), 'installation-entered')
    require(contents <= {'image.sfs'}, 'unexpected-owned-entry')
    if contents:
        entry(owned / 'image.sfs', 'file')
    backing = next((item['file'] for item in result if item['path'] == 'owned/image.sfs'), None)
    isolation(a, record, backing)
    if a.exists(stage / 'actors'):
        actors = stage / 'actors'
        names = a.names(actors)
        require(set(names) <= {'environment', *ACTORS}, 'unexpected-actor-entry')
        for number, role in enumerate(ACTORS):
            path = actors / role
            if not a.exists(path):
                require(number >= len(record['actors']), 'missing-actor-logs')
                continue
            require(number < len(record['actors']), 'unattributed-actor-logs')
            require(set(a.names(path)) <= {'stdout', 'stderr'}, 'unexpected-actor-log')
            for name in ('stdout', 'stderr'):
                if a.exists(path / name):
                    entry(path / name, 'file')
            entry(path, 'directory')
        env = actors / 'environment'
        if a.exists(env):
            require(set(a.names(env)) <= {'home', 'xdg', 'tmp', 'inspect', 'empty-config'}, 'unexpected-environment')
            for name in ('home', 'xdg', 'tmp', 'inspect'):
                if a.exists(env / name):
                    require(not a.names(env / name), 'occupied-environment')
                    entry(env / name, 'directory')
            if a.exists(env / 'empty-config'):
                require(os.stat('empty-config', dir_fd=a.directory(env), follow_symlinks=False).st_size == 0, 'changed-empty-config')
                entry(env / 'empty-config', 'file')
            entry(env, 'directory')
        entry(actors, 'directory')
    if a.exists(stage / 'discovery'):
        discovery = stage / 'discovery'
        require(set(a.names(discovery)) <= {'record.json', '00-verify-package', '01-discover'}, 'unexpected-discovery')
        require('helpers' in record, 'unattributed-discovery')
        archived = a.read(discovery / 'record.json')
        require(archived.get('workspace') == record['workspace'] and archived.get('transaction') == record['transaction']
                and archived.get('helpers') == record['helpers'] and archived.get('child_pending') is False, 'discovery-disagreement')
        for number, role in enumerate(('00-verify-package', '01-discover')):
            path = discovery / role
            if not a.exists(path):
                require(number >= len(record['helpers']), 'missing-helper-logs')
                continue
            require(number < len(record['helpers']) and set(a.names(path)) <= {'stdout', 'stderr'}, 'unexpected-helper-logs')
            for name in ('stdout', 'stderr'):
                if a.exists(path / name):
                    entry(path / name, 'file')
            entry(path, 'directory')
        entry(discovery / 'record.json', 'file')
        entry(discovery, 'directory')
    for path in (source, owned):
        entry(path, 'directory')
    for name in ('native-create', 'create-spec.json'):
        entry(stage / name, 'file')
    result.append({'path': '.', 'kind': 'directory', 'file': spec['stage_identity'], 'authorized': False})
    return result


def _forget_binding(a, path):
    a.bindings.pop(path, None)
    a.files.pop(path, None)
    descriptor = a.fds.pop(path, None)
    if descriptor is not None:
        os.close(descriptor)


def _check_entry(path, item, info):
    require(not item.get('absent') and pair(info) == item['file'], 'disposal-substitution', path)
    if item['kind'] == 'tree':
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid(), 'unsafe-input', path)
    else:
        require(safe(info, item['kind'] == 'directory'), 'unsafe-disposal-entry', path)
    if item['kind'] == 'file':
        if item['path'].startswith('input/'):
            require(stat.S_IMODE(info.st_mode) == 0o600, 'unsafe-scratch', path)
        require(item['stamp'] == [info.st_size, info.st_mtime_ns, info.st_ctime_ns], 'disposal-content-changed', path)


def _validate_remaining(a, stage, entries):
    """Reject substitutions and unexpected siblings before any resumed removal."""
    by_parent = {}
    for item in entries:
        path = stage if item['path'] == '.' else stage / item['path']
        require(path == stage or path.is_relative_to(stage), 'disposal-path')
        if not path.parent.exists():
            require(item['authorized'] is True, 'missing-disposal-parent')
            continue
        parent = a.directory(path.parent)
        try:
            info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            require(item['authorized'] is True, 'unexplained-absence')
            continue
        _check_entry(path, item, info)
        if item['kind'] == 'directory':
            # Check even an emptied input directory for newly arrived siblings.
            by_parent.setdefault(path, set())
        by_parent.setdefault(path.parent, set()).add(path.name)
    for parent, names in by_parent.items():
        if parent == stage.parent:
            continue
        require(set(a.names(parent)) == names, 'unexpected-disposal-entry', parent)


def completion_value(record):
    proof = {key: record[key] for key in ('scratch', 'phase', 'creation_attempted')} if 'scratch' in record else {}
    return {**proof, 'operation': 'native-create-purge', 'workspace': record['workspace'], 'transaction': record['transaction'],
            'spec_digest': record['spec_digest'], 'stage': record['stage'], 'stage_identity': record['stage_identity'],
            'spec': record['disposal']['spec'], 'replacement': record.get('replacement'), 'disposal': record['disposal']}


def _completion_prefix(a, path, fd, expected, identity=None):
    info = os.fstat(fd)
    require(safe(info) and info.st_size <= len(expected), 'unsafe-completion', path)
    require(identity is None or pair(info) == identity, 'completion-substitution', path)
    data = os.pread(fd, len(expected) + 1, 0)
    after = os.stat(path.name, dir_fd=a.directory(path.parent), follow_symlinks=False)
    require(safe(after) and (pair(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            == (pair(after), after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'completion-substitution', path)
    require(len(data) == info.st_size and expected.startswith(data), 'completion-conflict', path)
    return info, len(data)


def fence_record(a, path, value):
    """Reestablish authority after a previous file/namespace fence may have failed."""
    require(a.read(path) == value, 'journal-changed', path)
    parent = a.directory(path.parent)
    fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        require(pair(os.fstat(fd)) == a.files[path][0], 'metadata-substitution', path)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(parent)
    require(a.read(path) == value, 'journal-readback', path)


def publish_completion(a, record):
    """Finish only the reserved exact prefix, then fence it before journal retirement."""
    from ._native_create_recovery import MAX_DOCUMENT_BYTES
    path = a.root / 'lifecycle' / (record['workspace'] + '.json')
    journal = a.root / 'journals' / (record['workspace'] + '.json')
    value = completion_value(record)
    data = request.encoded(value)
    require(len(data) <= MAX_DOCUMENT_BYTES, 'document-budget', path)
    parent = a.directory(path.parent)
    exists = a.exists(path)
    require(exists or 'completion_file' not in record, 'missing-completion', path)
    fd = os.open(path.name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                 | (0 if exists else os.O_CREAT | os.O_EXCL), 0o600, dir_fd=parent)
    try:
        info, length = _completion_prefix(a, path, fd, data, record.get('completion_file'))
        if 'completion_file' not in record:
            # Fence the reserved control inode before durably recording its identity.
            os.fsync(fd)
            os.fsync(parent)
            record['completion_file'] = pair(info)
            request.publish(a, journal, record)
            current, current_length = _completion_prefix(a, path, fd, data, record['completion_file'])
            require((current_length, current.st_mtime_ns, current.st_ctime_ns)
                    == (length, info.st_mtime_ns, info.st_ctime_ns), 'completion-substitution', path)
        os.lseek(fd, length, os.SEEK_SET)
        while length < len(data):
            written = os.write(fd, data[length:])
            require(written > 0, 'short-write', path)
            length += written
        os.fsync(fd)
        info, length = _completion_prefix(a, path, fd, data, record['completion_file'])
        require(length == len(data), 'completion-readback', path)
        # This exact inode was changed only by the admitted append above.
        a.files[path] = (pair(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    finally:
        os.close(fd)
    os.fsync(parent)
    require(a.read(path) == value, 'completion-readback', path)
    a.check()
    return value


def disposal_state(a, record, workspace, transaction=None):
    """Read-only recovery from the journal, even after its stage controls are gone."""
    from ._native_create_recovery import PRODUCER, PROTOCOL2, ownership
    require(type(record) is dict and set(record) <= PRODUCER | PROTOCOL2
            and record.get('operation') == 'native-create' and record.get('protocol') in (2, 3)
            and record.get('workspace') == workspace
            and (transaction is None or record.get('transaction') == transaction), 'transaction-mismatch')
    stage = ownership(a, record, workspace)
    disposal = record.get('disposal')
    require(type(disposal) is dict, 'invalid-disposal')
    spec = disposal['spec']; request.schema(spec)
    require(type(record['protocol']) is int and record['protocol'] == spec['protocol'], 'request-protocol')
    request.journal_result(spec, record)
    require(request.digest(spec) == record.get('spec_digest')
            and all(spec[key] == record[key] for key in ('workspace', 'transaction', 'seed', 'stage', 'stage_identity', 'object'))
            and stage == a.root / 'staging' / ('native-create-' + spec['transaction']), 'request-digest')
    request.bind_lock(a, a.root / '.lock', spec['store_lock'])
    require(record.get('phase') in request.PREINSTALL and record.get('result', {}).get('candidate_complete') is not True
            and not a.exists(a.root / 'workspaces' / workspace), 'installation-entered')
    _entries(disposal, record)
    _validate_remaining(a, stage, disposal['entries'])
    for name, expected in (('create-spec.json', spec), ('native-create', request.marker(record))):
        if a.exists(stage) and a.exists(stage / name):
            require(a.read(stage / name) == expected, 'disposal-control-disagreement')
    if record.get('replacement') is not None:
        from ._native_create_retry import _reservation
        _reservation(record['replacement'], spec)
    identity = record.get('completion_file')
    require(identity is None or type(identity) is list and len(identity) == 2
            and all(type(n) is int and n >= 0 for n in identity), 'invalid-completion-identity')
    path = a.root / 'lifecycle' / (workspace + '.json')
    if a.exists(path):
        require(all(item.get('absent') is True for item in disposal['entries']), 'premature-completion')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=a.directory(path.parent))
        try:
            _completion_prefix(a, path, fd, request.encoded(completion_value(record)), identity)
        finally:
            os.close(fd)
    else:
        require(identity is None, 'missing-completion')
    return {'status': 'purge-interrupted', 'path': stage, 'stage': stage, 'record': record,
            'journal': a.root / 'journals' / (workspace + '.json'), 'spec': spec,
            'origin': {'id': workspace, 'transaction': record['transaction']},
            'inspection': {'stage': str(stage), 'input': str(stage / 'input/repo'),
                'backing': str(stage / 'owned/image.sfs'), 'replacement': record.get('replacement'),
                'disposal': {'entries': disposal['entries'], 'completion_pending': True}}}


def _recheck_authority(a, record, spec):
    """Recheck the held controls after mount enumeration and before any removal."""
    journal = a.root / 'journals' / (record['workspace'] + '.json')
    a.check()
    request.bind_lock(a, a.root / '.lock', spec['store_lock'])
    request.bind_controller(a, spec)
    request.bind_lock(a, a.root / 'locks' / ('seed-' + spec['seed']), spec['seed_lock'])
    require(request.digest(a.read(journal)) == request.digest(record), 'journal-changed', journal)
    _check_replacement(a, record, spec, confirm=False, held=True)
    if 'disposal' in record:
        from ._native_create_recovery import preflight_archive
        stage = Path(record['stage'])
        archive = next((item for item in record['disposal']['entries']
                        if item['path'] == 'discovery/record.json'), None)
        require((archive is not None) == ('helpers' in record), 'missing-helper-archive')
        if archive is not None:
            # A pending unlink can have either outcome. Compare every surviving
            # copy, even if its removal was already authorized.
            if a.exists(stage) and a.exists(stage / 'discovery') and a.exists(stage / archive['path']):
                preflight_archive(a, record, stage)
            else:
                require(archive['authorized'], 'unexplained-absence', stage / archive['path'])


def _before_repository_delete(a, record, item, parent):
    spec = record['disposal']['spec']
    stage = Path(record['stage'])
    source = stage / 'input'
    _recheck_authority(a, record, spec)
    backing = next((e['file'] for e in record['disposal']['entries'] if e['path'] == 'owned/image.sfs'), None)
    _references(a, record, backing)
    disposal_state(a, record, record['workspace'], record['transaction'])
    # Recovery permits an authorized absence. A live recursive delete needs
    # the original directory to still be present under the same held parent.
    require(item['path'] == 'input/repo' and parent == a.directory(source)
            and pair(os.fstat(parent)) == spec['input_identity'], 'directory-substitution', source)
    a.check()
    _check_entry(source / 'repo', item, os.stat('repo', dir_fd=parent, follow_symlinks=False))


def execute(a, record):
    from ._native_create_authority import recorded
    recorded(record['disposal']['spec'])
    journal = a.root / 'journals' / (record['workspace'] + '.json')
    disposal = record['disposal']
    stage = Path(record['stage'])
    _validate_remaining(a, stage, disposal['entries'])
    fence_record(a, journal, record)
    for item in disposal['entries']:
        path = stage if item['path'] == '.' else stage / item['path']
        resuming = item['authorized']
        if not resuming:
            item['authorized'] = True
            request.publish(a, journal, record)
        if 'scratch' in record and path.parent == stage / 'input' and not item.get('absent'):
            _validate_remaining(a, stage, disposal['entries'])
        if path.parent.exists():
            parent = a.directory(path.parent)
            a.check()
            try:
                info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                require(resuming, 'unexplained-absence', path)
            else:
                _check_entry(path, item, info)
                if item['kind'] == 'tree':
                    core.remove_tree(path, jobs=1,
                                     before_delete=lambda: _before_repository_delete(a, record, item, parent))
                elif item['kind'] == 'directory':
                    os.rmdir(path.name, dir_fd=parent)
                else:
                    os.unlink(path.name, dir_fd=parent)
                _forget_binding(a, path)
            os.fsync(parent)
        else:
            require(resuming, 'missing-disposal-parent', path)
        item['absent'] = True
        request.publish(a, journal, record)
    publish_completion(a, record)
    require(a.read(journal) == record, 'journal-changed')
    os.unlink(journal.name, dir_fd=a.directory(journal.parent))
    a.files.pop(journal, None)
    os.fsync(a.directory(journal.parent))
    return {'status': 'purged', 'workspace': record['workspace'], 'transaction': record['transaction'],
            'replacement': record.get('replacement')}


def _operation_errno(receipt):
    """Match the enum and errno conversion in the native image bridge."""
    status = receipt['status']
    if status == 5:  # SFS_LIMIT
        require(type(receipt.get('limit_reason')) is int, 'invalid-result-receipt')
        return errno.ENOSPC if receipt['limit_reason'] == 1 else errno.EOVERFLOW
    codes = {1: errno.EINVAL, 3: errno.EBUSY, 4: errno.ENOTSUP, 10: errno.ENOENT,
             11: errno.EEXIST, 13: errno.ENOMEM, 14: errno.ECANCELED}
    if status in codes:
        return codes[status]
    require(type(receipt.get('system_errno')) is int, 'invalid-result-receipt')
    return receipt['system_errno'] if receipt['system_errno'] > 0 else errno.EIO


def _failed_image(record, item):
    """An attempt, an observed name and a failed exclusive create confer no ownership."""
    from ._native_create_recovery import uint64
    from ._native_recovery import _valid_anchor

    result = record.get('result')
    target = record.get('native_image')
    empty = dict(component='image.sfs', file=None, uuid=None, anchor=None)
    path = Path(record['stage']) / 'owned/image.sfs'
    if result is None:
        require(item is None, 'unproved-image-ownership', path)
        require(record.get('creation_attempted') is (record.get('outcome') == 'creation-attempted')
                and (not record['creation_attempted'] or record['phase'] == 'import'), 'invalid-result-state')
        require(target == empty, 'invalid-result-identity', path)
        return

    require(type(result.get('error_code')) is int and result['error_code'] > 0, 'invalid-result-state')
    disposition = result.get('creation_disposition')
    attempted = result['creation_attempted']
    require(record['phase'] == 'import' and type(record.get('creation_attempted')) is bool
            and (not attempted or record['creation_attempted']), 'invalid-result-state')
    require(disposition != 'known_existing', 'preexisting-image', path)
    identity, observed = result.get('identity'), result.get('observed_file')
    creation = result.get('creation')
    if disposition != 'known_created':
        # The controller publishes intent before the importer's last cancellation
        # and namespace checks. It can legitimately report no create syscall.
        require(item is None, 'unproved-image-ownership', path)
        require(disposition == ('unknown' if attempted else 'not_attempted')
                and not result['import_committed'] and result.get('anchor') is None
                and identity is None and observed is None and target == empty, 'invalid-result-identity', path)
        if attempted:
            require(type(creation) is dict and type(creation.get('status')) is int
                    and creation['status'] != 0 and all(uint64(creation.get(k)) and creation[k] == 0
                                                        for k in ('device', 'inode')),
                    'invalid-result-receipt', path)
        else:
            require(creation is None, 'invalid-result-receipt', path)
        return

    require(attempted and type(identity) is dict and set(identity) == {'file', 'uuid'}
            and type(identity['file']) is list and len(identity['file']) == 2
            and all(uint64(n) for n in identity['file']), 'invalid-result-identity', path)
    core.identifier(identity['uuid'], 32)
    anchor = result.get('anchor')
    require((_valid_anchor(anchor) if result['import_committed'] else anchor is None)
            and request.digest(target) == request.digest(dict(component='image.sfs', anchor=anchor, **identity))
            and 'observed_file' in result
            and request.digest(observed) == request.digest(identity['file']), 'invalid-result-identity', path)
    require(item is not None, 'unexplained-absence', path)
    require(item['file'] == identity['file'], 'disposal-substitution', path)
    success = {'status': 0, 'system_errno': 0, 'generation': 1}
    require(type(creation) is dict and all(type(creation.get(k)) is int and creation[k] == value
                                           for k, value in success.items()), 'invalid-result-receipt', path)
    for operation in ('creation', 'original', 'commit', 'abort', 'verify', 'close', 'reopen', 'reopen_close'):
        receipt = result.get(operation)
        committed = operation == 'commit' and result['import_committed']
        if receipt is None and not committed:
            continue
        require(type(receipt) is dict and type(receipt.get('status')) is int and 0 <= receipt['status'] <= 15
                and all(uint64(receipt.get(k)) for k in ('device', 'inode')),
                'invalid-result-receipt', path)
        file = [receipt['device'], receipt['inode']]
        # A failed operation with no handle carries a zero-initialized identity.
        if file == [0, 0] and operation != 'creation' and not committed and receipt['status'] != 0:
            require(receipt.get('uuid') == '0' * 32, 'invalid-result-identity', path)
            continue
        # Reopen can fail after fstat and before reading either slot.
        unopened = (operation == 'reopen' and receipt['status'] != 0
                    and receipt.get('generation') == 0 and receipt.get('uuid') == '0' * 32)
        require(file == identity['file'] and (unopened or receipt.get('uuid') == identity['uuid']),
                'invalid-result-identity', path)
        if committed:
            require(receipt['status'] == 0 and request.digest({k: receipt.get(k) for k in anchor})
                    == request.digest(anchor), 'result-anchor-mismatch', path)

    # Verification precedes close and reopen. A successful scan alone
    # does not set verified until the second source comparison finishes.
    verify = result.get('verify')
    reopened = result.get('reopen')
    closed = result.get('close')
    original = result.get('original')
    commit = result.get('commit')
    require(original is not None and closed is not None
            and result['import_committed'] == (commit is not None and commit['status'] == 0)
            and (verify is None or result['import_committed'])
            and (result.get('abort') is None or not result['import_committed']),
            'invalid-result-state', path)
    if result['verified']:
        require(original['status'] == 0 and verify is not None and verify['status'] == 0
                and type(verify.get('coverage')) is int and verify['coverage'] == 1,
                'invalid-result-state', path)
    require((reopened is not None) == (result['verified'] and closed['status'] == 0)
            and (result.get('reopen_close') is not None) == (reopened is not None and reopened['status'] == 0),
            'invalid-result-state', path)

    # The bridge selects a local failure first, then descriptor cleanup,
    # then the first failed image operation. A positive errno by itself
    # cannot turn a successful import into a disposable failure.
    local, cleanup = result.get('local_error'), result.get('descriptor_close_error')
    require(uint64(local) and uint64(cleanup) and type(result.get('reason')) is str
            and result['reason'] not in ('', 'none'), 'invalid-result-state', path)
    failed = next((result[key] for key in ('commit', 'verify', 'close', 'reopen', 'reopen_close', 'original')
                   if result.get(key) is not None and result[key]['status'] != 0), None)
    # When cleanup is the first failure, the importer also sets local_error.
    require(local or failed is not None, 'invalid-result-state', path)
    require(result['error_code'] == (local or cleanup or _operation_errno(failed)),
            'invalid-result-state', path)


def _scratch_digest(record, disposal):
    entries = disposal['entries']
    # Bind the original capture independently of authorization and removal progress.
    stamps = {item['path']: item['stamp'] for item in entries
              if item['kind'] == 'file' and item['path'].startswith('input/')}
    capture = [record['scratch'], record['creation_attempted'], stamps]
    if 'image' in disposal:
        capture.append(disposal['image'])
    return request.digest(capture)


def _entries(disposal, record):
    spec, entries = disposal['spec'], disposal['entries']
    scratch = request.validate_scratch(spec, record)
    # An empty prefix still binds the repository. Dropping that proof must
    # never turn an interrupted import into a historical clone disposal.
    expected = {'spec', 'entries'}
    if 'image' in disposal:
        expected.add('image')
    require(('scratch' in record) == (scratch is not None), 'scratch-disagreement')
    if scratch is not None:
        expected.add('scratch_digest')
        require(record['phase'] == 'import' and type(record['creation_attempted']) is bool, 'scratch-disagreement')
    require(set(disposal) == expected, 'invalid-disposal')
    allowed = {'input/repo': 'tree', 'input': 'directory', 'owned': 'directory',
               'owned/image.sfs': 'file', 'owned/meta.json': 'file', 'owned/native-create.json': 'file',
               'native-create': 'file', 'create-spec.json': 'file', '.': 'directory',
               'actors': 'directory', 'actors/environment': 'directory',
               'actors/environment/empty-config': 'file', 'discovery': 'directory', 'discovery/record.json': 'file'}
    if scratch is not None:
        allowed.update({'input/' + name: 'file' for name in scratch['files']})
    for name in ('home', 'xdg', 'tmp', 'inspect'):
        allowed['actors/environment/' + name] = 'directory'
    for parent in [*('actors/' + name for name in ACTORS), 'discovery/00-verify-package', 'discovery/01-discover']:
        allowed[parent] = 'directory'
        for name in ('stdout', 'stderr'):
            allowed[parent + '/' + name] = 'file'
    require(type(entries) is list and 0 < len(entries) <= len(allowed), 'invalid-disposal-manifest')
    seen = set()
    for item in entries:
        require(type(item) is dict and set(item) <= {'path', 'kind', 'file', 'authorized', 'absent', 'stamp'}
                and item.get('path') in allowed and item.get('kind') == allowed[item['path']]
                and item['path'] not in seen and type(item.get('authorized')) is bool
                and type(item.get('file')) is list and len(item['file']) == 2
                and all(type(n) is int and n >= 0 for n in item['file'])
                and ('absent' not in item or item['absent'] is True and item['authorized']), 'invalid-disposal-entry')
        seen.add(item['path'])
        require((item['kind'] != 'file' and 'stamp' not in item) or (item['kind'] == 'file'
                and type(item.get('stamp')) is list and len(item['stamp']) == 3
                and all(type(n) is int and n >= 0 for n in item['stamp'])), 'invalid-disposal-stamp')
    require(entries[-1]['path'] == '.' and {'input', 'owned', 'native-create', 'create-spec.json'} <= seen,
            'invalid-disposal-order')
    identities = {item['path']: item['file'] for item in entries}
    require(identities['.'] == spec['stage_identity'] and identities['input'] == spec['input_identity']
            and identities['owned'] == spec['object'], 'disposal-request-disagreement')
    if scratch is None and record.get('actors'):
        require(all(identities.get('input/repo') == row['input']['repository'] for row in record['actors']),
                'actor-input-disagreement')
    if scratch is not None:
        inputs = {'input/' + name: scratch['files'][name] for name in request.SCRATCH_NAMES if name in scratch['files']}
        inputs['input/repo'] = scratch['repository']
        require(list(identities)[:len(inputs)] == list(inputs)
                and all(identities[name] == identity for name, identity in inputs.items())
                and all(identity[0] == spec['stage_identity'][0] for identity in identities.values())
                and len(set(map(tuple, identities.values()))) == len(entries)
                and disposal['scratch_digest'] == _scratch_digest(record, disposal), 'scratch-disagreement')
        for previous, current in zip(entries, entries[1:]):
            require(not current['authorized'] or previous.get('absent'), 'invalid-disposal-order')
    image = next((item for item in entries if item['path'] == 'owned/image.sfs'), None)
    compact = record.get('operation') == 'native-create-purge'
    if not compact:
        require(seen.isdisjoint({'owned/meta.json', 'owned/native-create.json'}), 'installation-entered')
        _failed_image(record, image)
    # Older completions contain only the all-absent manifest. They never
    # authorize an unlink. Live journals always need the original result.
    if image is not None and 'input_contract' in spec:
        require(scratch is not None and record['creation_attempted'] is True
                and len(scratch['files']) == len(request.SCRATCH_NAMES)
                and 'image' in disposal, 'disposal-image-disagreement')
    if 'image' in disposal:
        proof = disposal['image']
        require(image is not None and type(proof) is dict and set(proof) == {'file', 'uuid', 'stamp'}
                and request.digest(proof['file']) == request.digest(image['file'])
                and request.digest(proof['stamp']) == request.digest(image['stamp']), 'disposal-image-disagreement')
        core.identifier(proof['uuid'], 32)
        if not compact:
            require(proof['uuid'] == record['result']['identity']['uuid'], 'disposal-image-disagreement')
    positions = {item['path']: index for index, item in enumerate(entries)}
    for name, index in positions.items():
        for parent in Path(name).parents:
            if str(parent) in positions:
                require(index < positions[str(parent)], 'invalid-disposal-order')


def _locked_spec(a, spec):
    request.schema(spec)
    request.bind_lock(a, a.root / '.lock', spec['store_lock'])
    seed = a.root / 'locks' / ('seed-' + core.identifier(spec['seed'], 64))
    a.lock(seed, shared=True)
    request.bind_lock(a, seed, spec['seed_lock'])
    lease = a.root / 'locks' / ('use-' + core.identifier(spec['workspace'], 32))
    a.lock(lease)
    request.bind_lock(a, lease, spec['lease']['file'])
    require(os.pread(a.fds[lease], 66, 0) == (spec['lease']['generation'] + '\n').encode(), 'lease-generation')
    work = a.root / 'locks' / ('workspace-' + spec['workspace'])
    a.lock(work)
    request.bind_lock(a, work, spec['workspace_lock'])


def _purged_replacement(a, workspace, transaction, receipt):
    """Observe a finished trash purge without entering purge recovery."""
    from . import _native_purge as purge

    purge.validate(receipt, workspace, complete=True)
    require(receipt['cleanup_complete'] and receipt['ownership']['transaction'] == transaction
            and receipt['unlink_outcome'] in ('returned', 'observed-absent-after-authorization')
            and set(receipt['target']) == {'directory', 'component', 'parent', 'file', 'uuid'}
            and receipt['target']['directory'] == str(a.root / 'trash' / workspace)
            and receipt['target']['component'] == 'image.sfs', 'child-purge-disagreement')
    # A retry may observe an authorized unlink after losing the guard response.
    require((receipt['guard_outcome'] == 'unknown' and 'guard' not in receipt)
            or (receipt['guard_outcome'] == 'consumed' and receipt['unlink_outcome'] == 'returned'
                and _native._consumed(receipt.get('guard'), receipt['target'])),
            'child-purge-disagreement')
    for name, expected in receipt['parents'].items():
        path = a.root if name == 'store' else a.root / name
        require(purge.matches(os.fstat(a.directory(path)), expected, directory=True), 'child-purge-parent', path)
    require(not a.exists(a.root / 'staging' / receipt['container']), 'child-conflict')
    creation = receipt['creation']
    require(type(creation) is dict and type(creation.get('origin')) is dict, 'child-purge-disagreement')
    purge.writer_authority(receipt)
    origin = creation['origin']
    installed = dict(origin['native_image'], parent=a.bindings[a.root / 'workspaces'])
    installed.pop('anchor')
    require(origin['transaction'] == transaction and installed == receipt['ownership']['origin_target']
            and ('hosting' not in creation or creation['hosting']['binding']['origin_target'] == installed),
            'child-purge-disagreement')
    spec = creation['proof']['writer']['spec']
    # Installation moves only owned/. A surviving creation stage must still
    # name this request and cannot contain a second candidate.
    stage = a.root / 'staging' / ('native-create-' + transaction)
    if a.exists(stage):
        marker = dict(workspace=workspace, transaction=transaction, seed=spec['seed'], operation='native-create',
                      stage=str(stage), stage_identity=spec['stage_identity'], candidate=str(stage / 'owned'),
                      object=spec['object'], final=str(a.root / 'workspaces' / workspace),
                      protocol=spec['protocol'], spec_digest=request.digest(spec))
        require(not a.exists(stage / 'owned') and a.bindings[stage] == spec['stage_identity']
                and a.read(stage / 'create-spec.json') == spec and a.read(stage / 'native-create') == marker,
                'child-conflict')
    return spec


def _imported_replacement(a, child, stage):
    """Validate only the journal hold between result and metadata publication."""
    from ._native_create_recovery import backing, completed_result, preflight_archive
    from ._native_recovery import _valid_anchor

    require(child.get('creation_attempted') is True and not {'installation', 'replacement', 'disposal'} & child.keys(),
            'child-conflict')
    spec = request.validate(a, child)
    _native.check_pending(child['workspace'], child)
    preflight_archive(a, child, stage)
    writer = _checkout_writer(child, spec)
    image = child['native_image']
    require(set(image) == {'component', 'file', 'uuid', 'anchor'} and image['component'] == 'image.sfs'
            and _valid_anchor(image['anchor']), 'invalid-result-identity')
    completed_result(child['result'], image)
    owned = stage / 'owned'
    target = dict(image, parent=child['stage_identity'], object=child['object'])
    core.native_target({'ownership': 'external-reference', 'native_image': backing(a, owned, {'native_image': target})})
    require(not any(a.exists(owned / name) for name in ('volume', 'native-install.json', 'native-binding.json',
                                                       'native-mount.json', 'native-location.json', 'native-operations')),
            'child-conflict')
    # The proof is published first. If present it must match the producer's
    # exact packet. Never manufacture missing metadata or finalize this child.
    path = owned / 'native-create.json'
    if a.exists(path):
        expected = dict(operation='native-create', id=child['workspace'], transaction=child['transaction'],
                        seed=child['seed'], native_image=target, import_contract='prepared-tree-v1',
                        result=child['result'], writer=writer)
        require(request.digest(a.read(path)) == request.digest(expected), 'creation-proof-disagreement')
    return spec


def _replacement_evidence(a, workspace, transaction, journal, lifecycle, final):
    from ._native_create_recovery import check_candidate_record, load
    from ._native_create_authority import packet, proof
    from ._native_create_retry import _reservation

    if a.exists(journal):
        child = a.read(journal)
        if (child.get('phase') == 'import' and child.get('outcome') == 'candidate-created'
                and 'installation' not in child):
            stage = a.root / 'staging' / ('native-create-' + transaction)
            require(child.get('workspace') == workspace and child.get('transaction') == transaction
                    and child.get('stage') == str(stage) and not a.exists(final) and not a.exists(lifecycle),
                    'child-conflict')
            if not a.exists(stage / 'owned/meta.json'):
                return _imported_replacement(a, child, stage), journal, child
    elif a.exists(lifecycle):
        receipt = a.read(lifecycle)
        if receipt.get('operation') == 'native-purge-complete':
            require(not a.exists(final), 'child-conflict')
            return _purged_replacement(a, workspace, transaction, receipt), lifecycle, receipt

    loaded = load(a, workspace, transaction)
    status = loaded['status']
    child = loaded.get('record')
    if status == 'retained':
        # Even a parseable specified journal can be an unfenced bootstrap
        # prefix. Only the parent can complete that exact attempt.
        require(child['phase'] != 'specified' or 'replacement' in child, 'child-bootstrap-incomplete')
        require(not a.exists(final) and not a.exists(lifecycle) and 'installation' not in child, 'child-conflict')
        child_spec = request.validate(a, child)
        if 'replacement' in child:
            _reservation(child['replacement'], child_spec)
    elif status == 'purge-interrupted':
        child_spec = loaded['spec']
    elif status == 'purged':
        return child['spec'], lifecycle, child
    else:
        require(status in ('candidate', 'installed-unconfirmed', 'already-installed'), 'child-unavailable')
        created = a.read(loaded['path'] / 'native-create.json')
        writer = proof(loaded['origin'], created)
        child_spec = writer['spec']
        if child is not None:
            check_candidate_record(child, created)
            require('actors' in child and request.digest(packet(child_spec, child)) == request.digest(writer),
                    'creation-proof-disagreement')
        if status == 'already-installed':
            return child_spec, final / 'native-install.json', loaded['proof']
    return child_spec, journal, child


def _check_replacement(a, record, spec, *, confirm, held=False):
    """Keep the parent's bootstrap authority until the child stands on its own."""
    if 'replacement' not in record:
        return
    from ._native_create_retry import _reservation, INHERITED

    value = record['replacement']
    parent = _reservation(value, spec)
    workspace, transaction = value['workspace'], value['transaction']
    journal = a.root / 'journals' / (workspace + '.json')
    lifecycle = a.root / 'lifecycle' / journal.name
    final = a.root / 'workspaces' / workspace
    require(a.exists(journal) or a.exists(lifecycle) or a.exists(final), 'child-bootstrap-incomplete')
    # Observe existing controller identities under the store lock. Never run
    # continuation, installation, or bootstrap on behalf of a purge.
    if not held:
        for prefix in ('use-', 'workspace-'):
            a.lock(a.root / 'locks' / (prefix + workspace), shared=True)
    require(not a.exists(a.root / 'trash' / workspace)
            and not a.exists(a.root / 'protected' / journal.name)
            and not a.exists(a.root / 'protected' / (workspace + '.restored')), 'child-conflict')
    child_spec, path, evidence = _replacement_evidence(a, workspace, transaction, journal, lifecycle, final)
    require(child_spec['workspace'] == workspace and child_spec['transaction'] == transaction
            and child_spec['stage'] == str(a.root / 'staging' / ('native-create-' + transaction))
            and child_spec['parent'] == parent and all(child_spec[k] == spec[k] for k in INHERITED),
            'child-request-disagreement')
    request.bind_controller(a, child_spec)
    if confirm:
        # A previous controller may have died after rename but before dirsync.
        fence_record(a, path, evidence)


def purge_creation(root, workspace, transaction, *, confirm=False):
    response = {'status': 'blocked', 'workspace': workspace, 'transaction': transaction, 'files_removed': False}
    started = False
    observed_disposal = False
    try:
        core.identifier(workspace, 32)
        core.identifier(transaction, 32)
        with core.Store.existing(root, shared=False) as (_, a):
            journal = a.root / 'journals' / (workspace + '.json')
            complete = a.root / 'lifecycle' / (workspace + '.json')
            if not a.exists(journal):
                completion = completed(a, workspace, transaction)
                require(completion is not None, 'completion-conflict')
                _locked_spec(a, completion['spec'])
                if confirm:
                    fence_record(a, complete, completion)
                    os.fsync(a.directory(journal.parent))
                return {**response, 'status': 'purged', 'already_complete': True, 'replacement': completion.get('replacement')}
            record = a.read(journal)
            require(record.get('operation') == 'native-create' and record.get('protocol') in (2, 3)
                    and record.get('workspace') == workspace and record.get('transaction') == transaction, 'transaction-mismatch')
            stage = Path(record['stage'])
            require(stage.parent == a.root / 'staging' and stage.name == 'native-create-' + transaction, 'invalid-location')
            disposal = record.get('disposal')
            require(disposal is not None or 'completion_file' not in record, 'premature-completion')
            spec = disposal['spec'] if disposal is not None else a.read(stage / 'create-spec.json')
            require(request.digest(spec) == record.get('spec_digest') and spec['workspace'] == workspace
                    and spec['transaction'] == transaction and spec['stage'] == str(stage), 'request-digest')
            if disposal is not None:
                observed = disposal_state(a, record, workspace, transaction)
                response.update(observed['inspection'])
                observed_disposal = True
            from ._native_create_authority import recorded
            recorded(spec)
            _locked_spec(a, spec)
            require(type(record.get('result', {})) is dict, 'invalid-result-resources')
            require(record.get('phase') in request.PREINSTALL and 'installation' not in record
                    and record.get('result', {}).get('candidate_complete') is not True
                    and not a.exists(a.root / 'workspaces' / workspace), 'installation-entered')
            writers(record)
            # A pre-checkout failure may have only a terminal prefix. The import
            # phase is published after checkout, even before the first scratch file.
            if record['phase'] == 'import':
                _checkout_writer(record, spec)
            else:
                from ._native_create_retry import actors
                actors(record, spec, pending=False)
            _check_replacement(a, record, spec, confirm=confirm)
            if disposal is None:
                request.validate(a, record)
                from ._native_create_recovery import preflight_archive
                preflight_archive(a, record, stage)
                entries = scope(a, record, spec)
                disposal = {'spec': spec, 'entries': entries}
                image = next((item for item in entries if item['path'] == 'owned/image.sfs'), None)
                if image is not None:
                    _failed_image(record, image)
                    disposal['image'] = dict(record['result']['identity'], stamp=image['stamp'])
                if 'scratch' in record:
                    disposal['scratch_digest'] = _scratch_digest(record, disposal)
                _entries(disposal, record)
            else:
                backing = next((item['file'] for item in disposal['entries'] if item['path'] == 'owned/image.sfs'), None)
                isolation(a, record, backing)
            if record['phase'] == 'import':
                _checkout_logs(record, disposal['entries'])
            _recheck_authority(a, record, spec)
            # Mount inspection may have outlived the original request or stage.
            # A preview and a confirmed purge require the same live evidence.
            if 'disposal' in record:
                disposal_state(a, record, workspace, transaction)
            else:
                request.validate(a, record)
                _validate_remaining(a, stage, entries)
            response.update(stage=str(stage), input=str(stage / 'input/repo'), backing=str(stage / 'owned/image.sfs'),
                            replacement=record.get('replacement'), eligible=True)
            if not confirm:
                if 'disposal' in record:
                    return {**response, 'status': 'interrupted', 'files_removed': None,
                            'disposal': {'entries': disposal['entries'], 'completion_pending': True}}
                return {**response, 'status': 'preview'}
            if 'disposal' not in record:
                record['disposal'] = disposal
                request.publish(a, journal, record)
            started = True
            return execute(a, record)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, core.StallionError, KeyboardInterrupt) as error:
        response.update(diagnostic(error))
        if started or observed_disposal:
            response['status'] = 'interrupted'
            response['files_removed'] = None
        elif isinstance(error, BlockingIOError) or getattr(error, 'code', None) in {'unverified-writer', 'unqualified-actor', 'unqualified-actor-command', 'unqualified-actor-input', 'actor-input-disagreement'}:
            response['status'] = 'writer-unverified'
    return response


def completed(a, workspace, transaction=None):
    path = a.root / 'lifecycle' / (workspace + '.json')
    if not a.exists(path):
        return None
    value = a.read(path)
    if value.get('operation') != 'native-create-purge':
        return None
    extra = {'scratch', 'phase', 'creation_attempted'} if 'scratch' in value else set()
    require(set(value) == extra | {'operation', 'workspace', 'transaction', 'spec_digest', 'stage', 'stage_identity',
                                   'spec', 'replacement', 'disposal'} and value['workspace'] == workspace
            and (transaction is None or value['transaction'] == transaction), 'completion-conflict')
    spec = value['spec']; request.schema(spec)
    require(request.digest(spec) == value['spec_digest'] and spec['workspace'] == workspace
            and spec['transaction'] == value['transaction'] and spec['stage'] == value['stage']
            and spec['stage_identity'] == value['stage_identity'] and value['disposal']['spec'] == spec
            and value['stage'] == str(a.root / 'staging' / ('native-create-' + value['transaction'])), 'completion-disagreement')
    _entries(value['disposal'], dict(value, protocol=spec['protocol']))
    require(all(item.get('authorized') is True and item.get('absent') is True for item in value['disposal']['entries']),
            'incomplete-disposal')
    require(not a.exists(Path(value['stage'])) and not a.exists(a.root / 'workspaces' / workspace), 'namespace-reused')
    request.bind_lock(a, a.root / '.lock', spec['store_lock'])
    if value['replacement'] is not None:
        from ._native_create_retry import _reservation
        _reservation(value['replacement'], spec)
    journal = a.root / 'journals' / (workspace + '.json')
    if a.exists(journal):
        record = a.read(journal)
        require(completion_value(record) == value, 'completion-journal-disagreement')
        if 'completion_file' in record:
            require(a.files[path][0] == record['completion_file'], 'completion-substitution')
    return value
