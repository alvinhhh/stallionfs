"""Read-only existing-store observation and structural resource consistency."""
import ctypes
import contextlib
import copy
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
import types

READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
COLLECTIONS = ('seeds', 'workspaces', 'trash', 'staging', 'locks', 'journals',
               'lifecycle', 'snapshots', 'recovery', 'protected')
LIMITS = dict(entries=16384, document=8*1024*1024, control_bytes=32*1024*1024,
              roots=64, output=64*1024*1024)

class Refusal(ValueError):
    def __init__(self, code, path=None):
        self.code, self.path = code, str(path) if path is not None else None
        super().__init__(code)

def require(condition, code, path=None):
    if not condition:
        raise Refusal(code, path)

def has_fields(value, keys):
    return type(value) is dict and set(value) == keys


def identifier(value, length):
    require(type(value) is str and re.fullmatch('[0-9a-f]{'+str(length)+'}', value), 'invalid-identifier')
    return value

def unique_object(items):
    value = {}
    for key, item in items:
        require(key not in value, 'duplicate-json-key')
        value[key] = item
    return value

def strict_json(data):
    def finite(token):
        value = float(token)
        require(math.isfinite(value), 'nonfinite-json')
        return value
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=finite, parse_float=finite)


def stamp(info):
    return [getattr(info, key) for key in ('st_dev', 'st_ino', 'st_uid', 'st_gid',
            'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')]

def valid_identity(value):
    return type(value) is list and len(value) == 2 and all(type(n) is int and n >= 0 for n in value)


def pair(info):
    return [info.st_dev, info.st_ino]

def fd_identity(fd):
    return pair(os.fstat(fd))


def empty_acl(fd, *, ancestor=False):
    """Read Darwin ACLs. Deny-only ancestors are accepted; controls require no ACL."""
    require(sys.platform == 'darwin', 'unsupported-acl-platform')
    c = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    for name, arguments, result in (
        ('acl_get_fd_np', [ctypes.c_int, ctypes.c_int], ctypes.c_void_p),
        ('acl_get_entry', [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_int),
        ('acl_get_tag_type', [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)], ctypes.c_int),
        ('acl_valid', [ctypes.c_void_p], ctypes.c_int),
        ('acl_free', [ctypes.c_void_p], ctypes.c_int)):
        function = getattr(c, name); function.argtypes = arguments; function.restype = result
    ctypes.set_errno(0)
    acl = c.acl_get_fd_np(fd, 0x100)
    if not acl:
        require(ctypes.get_errno() == errno.ENOENT, 'acl-unreadable')
        return
    try:
        require(c.acl_valid(acl) == 0, 'invalid-acl')
        entry = ctypes.c_void_p(); index = 0
        while True:
            ctypes.set_errno(0)
            result = c.acl_get_entry(acl, index, ctypes.byref(entry)); index = -1
            if result:
                require(ctypes.get_errno() == errno.EINVAL, 'acl-unreadable')
                break
            tag = ctypes.c_int()
            require(ancestor and c.acl_get_tag_type(entry, ctypes.byref(tag)) == 0
                    and tag.value == 2, 'unsupported-acl')
    finally:
        require(c.acl_free(acl) == 0, 'acl-close-failed')

def cleanup_log(owner):
    return getattr(owner, 'cleanup_failures', [])


def merge_cleanup(*histories):
    """Keep shared failure records once, preserving distinct events and order."""
    merged = []; seen = set()
    for history in histories:
        for record in history:
            if id(record) not in seen:
                seen.add(id(record)); merged.append(record)
    return merged


def close_owned(owned, primary=None, *, failures=None, code='close-failed'):
    """Consume ownership before close; a failed close may have consumed the fd."""
    failures = failures if failures is not None else []
    added = []; unexpected = None
    for path in reversed(list(owned)):
        fd = owned.pop(path)
        try:
            os.close(fd)
        except BaseException as error:
            added.append(dict(code='close-failed', path=str(path), fd=fd,
                              errno=getattr(error, 'errno', None), detail=str(error)))
            if not isinstance(error, OSError) and unexpected is None:
                unexpected = error
    failures.extend(added)
    if added:
        error = primary if primary is not None else unexpected
        if error is None:
            if code is None: return failures
            error = Refusal(code)
        error.cleanup_failures = [*cleanup_log(error), *added]
        if primary is None:
            raise error
    return failures


@contextlib.contextmanager
def owned_descriptors(owned):
    primary = None
    try:
        yield owned
    except BaseException as error:
        primary = error
        raise
    finally:
        close_owned(owned, primary)


class Existing:
    """Descriptor-relative, no-create observation; all held bindings rechecked."""
    def __init__(self, literal, limits):
        require(type(literal) is not str or not literal.startswith('//'), 'unsupported-root-spelling', literal)
        require(type(literal) is str and literal.startswith('/') and '\0' not in literal
                and '..' not in literal.split('/') and '.' not in literal.split('/'), 'invalid-root', literal)
        self.root = Path(literal)
        self.limits, self.fds, self.stamps, self.paths = limits, {}, {}, {}
        self.entries = self.bytes = 0
        self.device = None
        self.cleanup_failures = []
        self.raw_hashes = {}
        self.final_checks = []

    def admit(self):
        path = Path('/')
        self._open(path, ancestor=True)
        for component in self.root.parts[1:]:
            path = path / component
            self._open(path, ancestor=path != self.root)
        self.device = os.fstat(self.fds[self.root]).st_dev
        return fd_identity(self.fds[self.root])

    def _open(self, path, *, ancestor=False, directory=True, payload=False):
        if path in self.fds:
            self.check_one(path)
            return self.fds[path]
        parent = None if path == Path('/') else self.fds[path.parent]
        name = '/' if parent is None else path.name
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
        mode = before.st_mode
        require(stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode) and before.st_nlink == 1,
                'unsafe-type-or-hardlink', path)
        require(before.st_uid in ((0, os.getuid()) if ancestor else (os.getuid(),))
                and not mode & (0o022 if ancestor or payload else 0o077), 'unsafe-owner-mode', path)
        if self.device is not None:
            require(before.st_dev == self.device, 'foreign-volume', path)
        fd = os.open(name, READ_FLAGS
                     | (os.O_DIRECTORY if directory else 0), dir_fd=parent)
        self.fds[path] = fd
        self.stamps[path] = stamp(before)
        require(stamp(os.fstat(fd)) == stamp(before), 'binding-changed', path)
        empty_acl(fd, ancestor=ancestor)
        self.paths[path] = ancestor
        return fd

    def directory(self, path):
        if path not in self.fds:
            self.directory(path.parent)
        return self._open(path)

    def names(self, path):
        names = []
        with os.scandir(self.directory(path)) as entries:
            for item in entries:
                self.entries += 1
                require(self.entries <= self.limits['entries'], 'entry-budget', path)
                names.append(item.name)
        self.check_one(path)
        return sorted(names)

    def read(self, path, *, document=True):
        self.directory(path.parent)
        fd = self._open(path, directory=False)
        require(os.fstat(fd).st_size <= self.limits['document'], 'document-budget', path)
        data = bytearray()
        while True:
            remaining = min(self.limits['document']-len(data), self.limits['control_bytes']-self.bytes)
            block = os.pread(fd, min(65536, remaining+1), len(data))
            if not block:
                break
            data.extend(block); self.bytes += len(block)
            require(len(data) <= self.limits['document'], 'document-budget', path)
            require(self.bytes <= self.limits['control_bytes'], 'control-byte-budget', path)
        self.check_one(path)
        self.raw_hashes[path] = sha256(data)
        if not document:
            return bytes(data)
        value = strict_json(data)
        require(type(value) is dict and type(value.get('format')) is int and value['format'] == 1,
                'unknown-format', path)
        return {key: item for key, item in value.items() if key != 'format'}

    def exists(self, path):
        # Absence is scoped to a held, subsequently rechecked directory.
        return path.name in self.names(path.parent)

    def lock(self, path):
        self.directory(path.parent)
        fd = self._open(path, directory=False)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refusal('busy-lock', path) from None
        finally:
            # Never hold a lock as a maintenance reservation.
            fcntl.flock(fd, fcntl.LOCK_UN)
        self.check_one(path)

    def check_one(self, path):
        parent = None if path == Path('/') else self.fds[path.parent]
        info = os.stat('/' if parent is None else path.name, dir_fd=parent, follow_symlinks=False)
        # Ancestor directory size/times can change due to unrelated siblings.
        current, saved = stamp(info), self.stamps[path]
        held = stamp(os.fstat(self.fds[path]))
        indexes = range(5) if self.paths.get(path, False) else range(9)
        if not all(current[i] == saved[i] == held[i] for i in indexes):
            error = Refusal('binding-changed', path)
            error.expected_stamp, error.observed_stamp, error.held_stamp = saved, current, held
            error.compared_indexes = list(indexes)
            raise error

    def finish(self):
        failures = []; primary = None; handled = None
        try:
            for check in self.final_checks:
                try:
                    check()
                except (OSError, ValueError) as error:
                    failures.append(dict(code='exit-hosting-recheck-failed', detail=str(error)))
            for path in self.fds:
                try:
                    self.check_one(path); empty_acl(self.fds[path], ancestor=self.paths.get(path, False))
                except (OSError, Refusal) as error:
                    if handled is None: handled = error
                    failures.append(dict(code='exit-recheck-failed', path=str(path), detail=str(error),
                                         cause=diagnostic(error, path)))
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                close_owned(self.fds, primary, failures=self.cleanup_failures, code=None)
            except BaseException as error:
                if handled is not None: error.primary_error = handled
                self.cleanup_failures.extend(failures)
                error.cleanup_failures = list(self.cleanup_failures)
                raise
            if primary is not None:
                self.cleanup_failures.extend(failures)
                primary.cleanup_failures = list(self.cleanup_failures)
        return [*failures, *self.cleanup_failures]

def diagnostic(error, path):
    result = dict(code=getattr(error, 'code', type(error).__name__),
                  path=getattr(error, 'path', None) or str(path), detail=str(error))
    if getattr(error, 'cleanup_failures', None):
        result['cleanup_failures'] = error.cleanup_failures
    for key in ('expected_stamp', 'observed_stamp', 'held_stamp', 'compared_indexes', 'observations'):
        if hasattr(error, key): result[key] = getattr(error, key)
    return result


def pending(a, path, record, runtime):
    """Observe native-create intent; no continuation and no runtime substitution."""
    workspace = path.stem
    stage = ownership(a, record, workspace)
    require(set(record) <= PRODUCER | PROTOCOL2 | {'installation'}, 'unknown-journal-schema', path)
    row = dict(path=str(path), operation='native-create', status='pending', blocking=True,
               workspace=workspace, transaction=record['transaction'], backend='native-image',
               ownership='store-created', next_action='exact-original-runtime-recovery')
    if record.get('protocol') in (2, 3):
        spec = a.read(stage / 'create-spec.json')
        schema(spec)
        require(digest(spec) == record.get('spec_digest') and spec['protocol'] == record['protocol'],
                'request-digest', path)
        require(a.read(stage / 'native-create') == marker(record), 'marker-journal-disagreement', stage)
        require(all(spec[k] == record[k] for k in ('workspace', 'transaction', 'seed', 'stage', 'stage_identity', 'object')),
                'request-owner', path)
        require(fd_identity(a.directory(stage)) == spec['stage_identity'], 'stage-substitution', stage)
        for child, expected in (('input', spec['input_identity']), ('owned', spec['object'])):
            require(fd_identity(a.directory(stage / child)) == expected, 'directory-substitution', stage / child)
        bindings = [('.lock', spec['store_lock']), ('locks/seed-'+spec['seed'], spec['seed_lock']),
                    ('locks/use-'+workspace, spec['lease']['file']), ('locks/workspace-'+workspace, spec['workspace_lock'])]
        for relative, expected in bindings:
            a.lock(a.root / relative)
            require(fd_identity(a.fds[a.root / relative]) == expected, 'lock-substitution', relative)
        require(os.pread(a.fds[a.root / ('locks/use-'+workspace)], 66, 0)
                == (spec['lease']['generation']+'\n').encode(), 'lease-generation')
        row.update(protocol=spec['protocol'], phase=record.get('phase'), request_digest=digest(spec),
                   runtime=spec['runtime'], profile=spec['profile'], host=spec['host'],
                   runtime_matches=spec['runtime'] == runtime,
                   configuration_matches=spec['profile'] == 'production'
                       and spec['host'] == str(HOST))
        row['next_action'] = 'exact-original-runtime-recovery' if row['runtime_matches'] and row['configuration_matches'] else 'retain-original-runtime-binding'
    else:
        row.update(protocol=record.get('protocol'), next_action='unsupported-legacy-retain')
    if 'helpers' in record or 'child_pending' in record:
        try:
            check_helpers(record, {'verify-package', 'discover'})
            row['helper_activity'] = 'terminal-retained'
        except Refusal:
            row['helper_activity'] = 'unresolved'
    else:
        row['helper_activity'] = 'unobserved'
    row['actors'] = record.get('actors', [])
    # Writer actor validation/OS descendant attribution is intentionally not granted here.
    if row['actors']:
        row['actor_activity'] = 'requires-exact-actor-and-OS-attribution'
    return row

def observed_lifecycle(a, path, metadata, payload, *, validators=None, target=None):
    state = a.read(a.root/'lifecycle'/(path.name+'.json'))
    required = {'id', 'generation', 'status', 'enrolled', 'object', 'payload'}
    require(set(state) - {'native_idle'} in (required, required | {'closed_at'})
            and state.get('id') == path.name and type(state.get('enrolled')) is bool
            and state.get('status') in ('open', 'closed')
            and state.get('object') == fd_identity(a.directory(path))
            and state.get('payload') == fd_identity(a.fds[payload]), 'lifecycle-schema', path)
    identifier(state.get('generation'), 32)
    require(('closed_at' in state) == (state['status'] == 'closed'), 'lifecycle-schema', path)
    if state['status'] == 'closed':
        require(type(state['closed_at']) in (int, float) and 0 < state['closed_at'] <= time.time(),
                'lifecycle-schema', path)
    if 'native_idle' in state:
        idle = state['native_idle']
        require(metadata.get('backend') == 'native-image' and validators is not None and target is not None
                and has_fields(idle, {'generation', 'target', 'anchor', 'observed_at', 'guard'})
                and idle['generation'] == state['generation']
                and validators.binding._same_evidence(idle['target'], target)
                and type(idle['observed_at']) in (int, float) and 0 < idle['observed_at'] <= time.time()
                and validators.recovery._valid_anchor(idle['anchor'])
                and validators.native._consumed(idle['guard'], target, idle['anchor']),
                'native-idle-schema', path)
    return state


def observed_activation(a, directory, helper, validators):
    value = helper['activation']
    encoded = validators.activation.encode(value)
    path = directory/('activation-'+value['nonce'])
    names = set(a.names(path))
    require({'gate', 'lease', 'request'} <= names and names <= {'gate', 'lease', 'request', 'claim'}
            and (helper.get('outcome') != 'success' or 'claim' in names), 'activation-layout', path)
    for name in ('gate', 'lease', 'claim'):
        if name in names:
            a._open(path/name, directory=False)
            require(os.fstat(a.fds[path/name]).st_size == 0, 'activation-control-content', path/name)
    def idle():
        a.lock(path/'gate'); a.lock(path/'lease')
    idle(); a.final_checks.append(idle)
    require(a.read(path/'request', document=False) == encoded, 'activation-request-binding', path)
    return path.name


def observed_native(a, path, metadata, validators):
    binding, reconcile, scan = validators.binding, validators.reconcile, validators.scan
    names = set(a.names(path))
    required = {'meta.json', 'native-create.json', 'native-install.json', 'native-binding.json', 'image.sfs', 'volume'}
    require(required <= names and names <= required | {'native-operations', 'native-mount.json', 'native-reconciliations'},
            'native-object-layout', path)
    require(metadata.get('id') == path.name and metadata.get('state') == 'installed'
            and metadata.get('ownership') == 'store-created', 'native-object-schema', path)
    require(a.names(path/'volume') == [], 'native-volume-not-empty', path)
    image = path/'image.sfs'; a._open(image, directory=False)
    fingerprint, proof = binding.evidence(a, path, metadata)
    record = a.read(path/'native-binding.json')
    binding.validate(record, metadata, fingerprint)
    target = binding.historical_target(path, metadata)
    require(metadata['native_image']['parent'] == fd_identity(a.directory(path.parent))
            and target['parent'] == fd_identity(a.directory(path))
            and target['file'] == fd_identity(a.fds[image])
            and record['admitted_target'] == target
            and record['publication_file_id'] == os.fstat(a.fds[path/'native-binding.json']).st_ino,
            'native-physical-binding', path)
    def hosting():
        rows = []
        for member in (path.parent, path, image):
            a.check_one(member)
            row = scan.hosting_identity(a.fds[member])
            a.check_one(member)
            require(has_fields(row, {'volume_uuid', 'file_id'})
                    and type(row['file_id']) is int and row['file_id'] > 0
                    and row['file_id'] == os.fstat(a.fds[member]).st_ino
                    and type(row['volume_uuid']) is str
                    and re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', row['volume_uuid'])
                    and row['volume_uuid'] != '00000000-0000-0000-0000-000000000000', 'native-hosting-identity', member)
            rows.append(row)
        require(len({row['volume_uuid'] for row in rows}) == 1
                and record['stable'] == dict(volume_uuid=rows[0]['volume_uuid'], collection=rows[0]['file_id'],
                                             object=rows[1]['file_id'], file=rows[2]['file_id']),
                'native-hosting-binding', path)
    hosting(); a.final_checks.append(hosting)
    records = {}
    if 'native-operations' in names:
        for name in a.names(path/'native-operations'):
            identifier(name, 32)
            directory = path/'native-operations'/name
            records[name] = a.read(directory/'record.json')
            helpers = records[name].get('helpers')
            require(type(helpers) is list, 'native-operation-helpers', directory)
            expected = {'record.json'}
            for index, helper in enumerate(helpers):
                label = helper.get('label')
                require(label in ('verify-package', 'discover', 'mount', 'unmount'), 'native-operation-helper', directory)
                child = directory/(str(index).zfill(2)+'-'+label); expected.add(child.name)
                require(a.names(child) == ['stderr', 'stdout'], 'native-operation-output', child)
                for stream in ('stdout', 'stderr'):
                    require(helper.get(stream) == str(child/stream), 'native-operation-output-binding', child)
                    a._open(child/stream, directory=False)
                if 'activation' in helper:
                    activation = observed_activation(a, directory, helper, validators)
                    require(activation not in expected, 'activation-reused', directory)
                    expected.add(activation)
            require(set(a.names(directory)) == expected, 'native-operation-layout', directory)
            require(records[name].get('operation') not in ('native-retire', 'native-return'), 'native-moved-history', directory)
    reconciliation = None
    if record['schema'] == 2:
        reconciliation = reconcile.read_basis(a, path, metadata, record['basis'])
        require(set(a.names(path/'native-reconciliations')) == {record['basis']['reconciliation']+'.json'},
                'native-reconciliation-layout', path)
    else:
        require('native-reconciliations' not in names, 'native-unbound-reconciliation', path)
    marker = a.read(path/'native-mount.json') if 'native-mount.json' in names else None
    binding.archive_anchor(records, path, metadata, marker, proof, reconciliation=reconciliation)
    observed_lifecycle(a, path, metadata, image, validators=validators, target=target)
    return dict(path=str(path), status='recognized-offline-native', blocking=False,
                identity=fd_identity(a.directory(path)), payload_identity=fd_identity(a.fds[image]),
                control_hashes={str(p.relative_to(a.root)): value for p, value in a.raw_hashes.items()
                                if p.is_relative_to(path)})


def observed_object(a, path, collection, validators, *, require_locks=False):
    identifier(path.name, 64 if collection == 'seeds' else 32)
    if require_locks:
        prefixes = ('seed-',) if collection == 'seeds' else ('use-', 'workspace-')
        for prefix in prefixes:
            a.lock(a.root/'locks'/(prefix+path.name))
    names = set(a.names(path)); metadata = a.read(path/'meta.json')
    require(metadata.get('id') == path.name, 'object-id', path)
    if metadata.get('backend') == 'native-image':
        require(collection == 'workspaces', 'native-object-kind', path)
        return observed_native(a, path, metadata, validators)
    backend = metadata.get('backend', 'folder')
    require(backend in ('folder', 'image') and type(metadata.get('commit')) is str
            and re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', metadata['commit'])
            and type(metadata.get('created')) in (int, float) and metadata['created'] > 0, 'object-schema', path)
    if collection == 'seeds':
        keys = {'source', 'commit', 'origin', 'key', 'command', 'system', 'release', 'machine'}
        expected = keys | {'id', 'created'} | ({'backend', 'capacity_gib'} if backend == 'image' else set())
        require(set(metadata) == expected and all(type(metadata[k]) is str for k in keys - {'command'})
                and type(metadata['command']) is list and all(type(v) is str for v in metadata['command']), 'seed-schema', path)
        spec = {k: v for k, v in metadata.items() if k not in ('id', 'created')}
        require(sha256(json.dumps(dict(format=1, **spec), sort_keys=True).encode()) == path.name,
                'seed-digest', path)
    else:
        expected = {'id', 'seed', 'name', 'branch', 'commit', 'created'} | ({'backend', 'capacity_gib'} if backend == 'image' else set())
        require(set(metadata) == expected and metadata['branch'] == branch_name(metadata['name'], path.name),
                'workspace-schema', path)
        identifier(metadata['seed'], 64)
    if backend == 'folder':
        require(names == {'meta.json', 'repo'}, 'folder-object-layout', path)
        payload = path/'repo'; a._open(payload, payload=True)
    else:
        require(validators.attachments().get('detached') is True, 'image-attached-or-ambiguous', path)
        require(type(metadata.get('capacity_gib')) is int and 1 <= metadata['capacity_gib'] <= 65536, 'image-capacity', path)
        expected = {'meta.json', 'workspace.sparseimage'} | ({'volume', 'ready.json'} if collection == 'workspaces' else set())
        require(names == expected, 'image-object-layout', path)
        payload = path/'workspace.sparseimage'; a._open(payload, directory=False)
        if collection == 'workspaces':
            require(a.names(path/'volume') == [] and a.read(path/'ready.json') == {'id': path.name}, 'image-not-offline-ready', path)
    if collection == 'workspaces': observed_lifecycle(a, path, metadata, payload)
    return dict(path=str(path), status='recognized-offline-'+backend, blocking=False,
                identity=fd_identity(a.directory(path)), payload_identity=fd_identity(a.fds[payload]))


def observe_entry(a, path, entries, runtime, validators, load_validators, stage_versions):
    collection, name = path.parent.name, path.name
    if collection == 'locks':
        require(re.fullmatch(r'(seed-[0-9a-f]{64}|(?:use|workspace)-[0-9a-f]{32}|retention)', name),
                'unknown-lock', path)
        a.lock(path)
        return dict(path=str(path), status='idle-at-observation', blocking=False)
    if collection == 'journals':
        if re.fullmatch(r'\.[0-9a-f]{32}\.json\.[0-9a-f]{32}', name):
            a.read(path, document=False)
            return dict(path=str(path), status='retained-publication-remnant',
                         authoritative=False, blocking=True,
                         next_action='retain-unclassified-publication-evidence')
        record = a.read(path)
        require(record.get('operation') == 'native-create', 'unsupported-journal-operation', path)
        return pending(a, path, record, runtime)
    if validators is not None and collection in ('seeds', 'workspaces'):
        return observed_object(a, path, collection, validators, require_locks=load_validators is not None)
    if (collection == 'staging' and validators is not None and (stage_versions or load_validators)
          and re.fullmatch('native-create-[0-9a-f]{32}', name)):
        versions = stage_versions or validators.creation_versions
        workspace = validators.binding.validate_creation_stage(
            a, path, entries, runtime, *versions())
        stage = dict(path=str(path), status='recognized-completed-create', blocking=False,
                     workspace=workspace, identity=fd_identity(a.directory(path)))
        if stage_versions:
            owner = a.root/'workspaces'/identifier(workspace, 32)
            stage.update(owner_identity=fd_identity(a.fds[owner]),
                         payload_identity=fd_identity(a.fds[owner/'image.sfs']),
                         control_hashes={str(p.relative_to(a.root)): a.raw_hashes[p] for p in
                             (owner/'meta.json', owner/'native-create.json', owner/'native-install.json',
                              path/'native-create', path/'create-spec.json')})
        return stage
    if validators is not None and collection == 'lifecycle':
        require(re.fullmatch('[0-9a-f]{32}\\.json', name)
                and a.exists(a.root/'workspaces'/path.stem), 'orphan-lifecycle', path)
        # The workspace branch validates the complete state against its held payload.
        a.read(path)
        return dict(path=str(path), status='workspace-lifecycle', blocking=False)
    info = os.stat(name, dir_fd=a.directory(path.parent), follow_symlinks=False)
    # Do not descend into ordinary user payload or opaque image bytes.
    if stat.S_ISDIR(info.st_mode):
        a.directory(path)
    elif name.endswith('.json'):
        a.read(path)
    else:
        require(False, 'unsupported-opaque-entry', path)
    return dict(path=str(path), identity=pair(info), status='retained-unqualified',
                 blocking=True, next_action='retain-and-qualify-schema')


def root_input(item):
    return has_fields(item, {'literal','reason'}) and item['reason'] in ('default','environment','explicit')


def observe_root(item, limits, runtime, validators=None, load_validators=None, stage_versions=None):
    row = dict(input=item, complete=True, blockers=[], entries=[], coverage=[], omitted=[])
    a = None
    primary = None; handled = None

    def omit(error, path, suffix=''):
        nonlocal handled
        if handled is None: handled = error
        row['blockers'].append(diagnostic(error, path))
        row['complete'] = False
        row['omitted'].append(str(path)+suffix)

    try:
        require(root_input(item), 'invalid-root-input')
        a = Existing(item['literal'], limits)
        identity = a.admit(); row['physical_identity'] = identity
        names = a.names(a.root)
        required = set(COLLECTIONS) | {'.lock', 'store.json'}
        for name in sorted(required - set(names)):
            row['blockers'].append(dict(code='required-missing', path=str(a.root/name)))
            row['complete'] = False
        for name in sorted(set(names)-required-{'cleanup.json'}):
            row['blockers'].append(dict(code='unknown-top-level', path=str(a.root/name)))
        a.lock(a.root/'.lock')
        require(a.read(a.root/'store.json') == {'application':'stallionfs'}, 'invalid-store')
        row['coverage'].extend(['store.json', '.lock'])
        if 'cleanup.json' in names:
            policy = a.read(a.root/'cleanup.json')
            require(set(policy) <= {'enabled', 'cursor'} and type(policy.get('enabled')) is bool
                    and (policy.get('cursor') is None or re.fullmatch('[0-9a-f]{32}', str(policy['cursor']))), 'cleanup-schema')
            row['cleanup'] = policy
        row['coverage'].append('cleanup.json' if 'cleanup.json' in names else 'cleanup.json:absent')
        for collection in COLLECTIONS:
            parent = a.root/collection
            try:
                children = a.names(parent); row['coverage'].append(collection)
                if children and load_validators and not row['blockers'] and collection in ('seeds', 'workspaces'):
                    validators = load_validators()
                for name in children:
                    path = parent/name
                    try:
                        entry = observe_entry(a, path, row['entries'], runtime, validators, load_validators, stage_versions)
                        row['entries'].append(entry)
                        if entry['blocking']:
                            row['blockers'].append(dict(code='pending-or-unqualified', path=str(path)))
                    except (OSError, ValueError, KeyError, IndexError, AttributeError, TypeError, RecursionError,
                            validators.error if validators is not None else Refusal) as error:
                        omit(error, path)
            except (OSError, ValueError, TypeError, KeyError, ImportError, RecursionError) as error:
                omit(error, parent, '/*')
    except FileNotFoundError as error:
        if handled is None: handled = error
        # Missing final default only: all physical parents have already been admitted.
        if item['reason'] == 'default' and a.root not in a.fds and a.root.parent in a.fds:
            row.update(status='absent-default', complete=True)
        else:
            omit(error, a.root, '/**')
    except (OSError, ValueError, TypeError, RecursionError) as error:
        omit(error, a.root if a else item, '/**')
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            failures = a.finish() if a else []
        except BaseException as error:
            if primary is None:
                if handled is not None: error.primary_error = handled
                error.observation_blockers = list(row['blockers'])
                raise
            primary.cleanup_failures = [*cleanup_log(primary), *cleanup_log(error)]
            failures = []
        if failures:
            if primary is not None:
                primary.cleanup_failures = [*cleanup_log(primary), *failures]
            row['blockers'].extend(failures); row['complete'] = False
    return row

def observe(request, *, limits=None, validators=None, load_validators=None, stage_versions=None):
    request = copy.deepcopy(request)
    limits = {**LIMITS, **(limits or {})}
    started = time.time_ns()
    roots = request.get('roots')
    root_items = roots if type(roots) is list else []
    report = dict(schema=1, scope='one-user-declared-roots-cooperative-offline-snapshot',
                  user=os.getuid(), platform=sys.platform, operation=request['operation'],
                  old=request.get('old'), candidate=request.get('candidate'), archives=request.get('archives'),
                  runtime=request.get('runtime'), declared_roots=roots, root_contract=request.get('root_contract'),
                  request_binding=digest(request), declaration_complete=True,
                  observer_sha256=sha256(Path(__file__).read_bytes()),
                  started_ns=started, roots=[], blockers=[], limits=limits,
                  public_upgrade_support=[], activity=request.get('activity'),
                  maintenance_clearance=False)
    try:
        require(type(roots) is list and bool(roots), 'empty-or-invalid-root-request')
        contract = request.get('root_contract')
        require(has_fields(contract, {'default','environment'})
                and type(contract['default']) is str and bool(contract['default'])
                and (contract['environment'] is None or type(contract['environment']) is str
                     and bool(contract['environment'])), 'invalid-root-contract')
        require(all(root_input(item) and type(item['literal']) is str for item in roots), 'invalid-root-input')
        defaults = [item['literal'] for item in roots if item['reason'] == 'default']
        environments = [item['literal'] for item in roots if item['reason'] == 'environment']
        require(defaults == [contract['default']], 'default-root-not-accounted')
        require(environments == ([] if contract['environment'] is None else [contract['environment']]),
                'environment-root-not-accounted')
    except Refusal as error:
        report['declaration_complete'] = False
        report['blockers'].append(diagnostic(error, 'declared-root-request'))
    if len(root_items) > limits['roots']:
        report['blockers'].append(dict(code='request-root-budget', omitted=roots))
    else:
        if not report['declaration_complete']:
            load_validators = stage_versions = None
        seen = {}
        for item in root_items:
            row = observe_root(item, limits, request.get('runtime'), validators, load_validators, stage_versions)
            identity = tuple(row.get('physical_identity', []))
            if identity and not row['blockers']:
                if identity in seen:
                    row['duplicate_of'] = seen[identity]
                else:
                    seen[identity] = item['literal']
            report['roots'].append(row)
    activity = request.get('activity')
    if type(activity) is not dict or activity.get('cooperative_downtime') is not True:
        report['blockers'].append(dict(code='cooperative-downtime-unconfirmed'))
    elif any(activity.get(key) != [] for key in ('mounts', 'helpers', 'descendants', 'uncertainties')):
        report['blockers'].append(dict(code='activity-busy-or-unresolved', observations=activity))
    report['complete'] = report['declaration_complete'] and len(report['roots']) == len(root_items) and all(row['complete'] for row in report['roots'])
    blocked = not report['complete'] or report['blockers'] or any(row['blockers'] for row in report['roots'])
    report['status'] = 'blocked' if blocked else 'no-known-blockers-at-observation'
    report['exit_code'] = 1 if blocked else 0
    report['cleanup_failures'] = [failure for row in report['roots'] for blocker in row['blockers']
                                  for failure in ([blocker] if blocker.get('code') == 'close-failed'
                                                  else blocker.get('cleanup_failures', []))]
    report['cleanup_complete'] = not bool(report['cleanup_failures'])
    record_tool_cleanup(report)
    report['finished_ns'] = time.time_ns()
    # Retain findings in the caller's report. Refuse output instead of emitting truncated success.
    if len(json.dumps(report, sort_keys=True).encode()) > limits['output']:
        report['blockers'].append(dict(code='output-budget', omitted='serialization; full findings retained in memory'))
        report.update(status='blocked', exit_code=1, complete=False, output_refused=True)
    return report

def serialize(report):
    require(not report.get('output_refused'), 'output-budget')
    data = json.dumps(report, sort_keys=True, allow_nan=False).encode()
    require(len(data) <= report['limits']['output'], 'output-budget')
    return data

REPORT_CONTEXT = ('operation', 'root_contract', 'runtime', 'old', 'candidate', 'archives')


def complete_roots(report, required):
    return (report.get('declared_roots') == required and report.get('declaration_complete') is True
            and report.get('complete') is True and report.get('exit_code') == 0 and report.get('blockers') == [])


def complete_root(row, item):
    return (type(row) is dict and row.get('input') == item and row.get('complete') is True
            and row.get('blockers') == [] and row.get('omitted') == []
            and (row.get('physical_identity') or row.get('status') == 'absent-default'))


def restore_coverage(state, retained_request):
    """Check report consistency against the independently retained original request."""
    if type(retained_request) is not dict or state.get('complete') is False or state.get('requested_roots_unavailable') is True:
        return False
    try:
        binding = digest(retained_request)
    except (ValueError, TypeError, RecursionError):
        return False
    report = state.get('observation')
    required = retained_request.get('roots')
    runtime, old = retained_request.get('runtime'), retained_request.get('old')
    evidence = state.get('root_access')
    if (type(report) is not dict or type(required) is not list or not required
            or state.get('required_roots') != required
            or type(evidence) is not list or len(evidence) != len(required)
            or not complete_roots(report, required) or report.get('status') != 'no-known-blockers-at-observation'
            or state.get('request_binding') != binding or report.get('request_binding') != binding
            or not runtime or not old
            or state.get('old_runtime') != runtime or state.get('old_identity') != old):
        return False
    if any(report.get(key) != retained_request.get(key) for key in (*REPORT_CONTEXT, 'activity')):
        return False
    rows = report.get('roots')
    if type(rows) is not list or len(rows) != len(required):
        return False
    for item, row, access in zip(required, rows, evidence):
        if (not complete_root(row, item) or type(access) is not dict
                or access.get('input') != item or access.get('candidate_access') != 'provably-none'
                or access.get('request_binding') != binding
                or access.get('old_runtime') != runtime or access.get('old_identity') != old
                or 'physical_identity' not in access
                or access.get('physical_identity') != row.get('physical_identity')):
            return False
    return True

def recovery_policy(state, retained_request):
    if state.get('old_pending') and state.get('candidate_access') != 'provably-none':
        return 'stop-mixed-runtime-preserve-all'
    if state.get('candidate_access') != 'provably-none':
        return 'same-candidate-repair-only-after-downtime' if state.get('downtime') is True else 'stop-activity'
    if not restore_coverage(state, retained_request):
        return 'stop-incomplete-required-root-evidence'
    if state.get('missing_or_broken'):
        if not (state.get('missing_app_route_qualified') is True and state.get('downtime') is True
                and state.get('last_exact_version_known') is True):
            return 'stop-missing-app-uncertainty'
        return 'restore-exact-same-version-then-observe'
    return 'old-samepath-restore-eligible-for-qualified-manual-procedure' if state.get('downtime') is True else 'stop-activity'

def inspect_link(path, expected):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return 'no-link'
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid() or os.readlink(path) != str(expected):
        return 'foreign-entry-preserve'
    return 'owned-link' if os.path.lexists(expected) else 'owned-dangling'

def runtime_contract(actual, expected):
    require(actual == expected, 'runtime-contract-mismatch')
    require(actual['flags'] == ['-I', '-B', '-S'], 'runtime-flags')
    require(actual['executable'] == PYTHON_RUNTIME+'/bin/python3.13',
            'runtime-path')
    return True

# Retained request parsers; recognition does not qualify an installed upgrade pair.
KEYS = {'operation', 'workspace', 'transaction', 'seed', 'stage', 'stage_identity', 'candidate', 'object', 'final'}

PRODUCER = KEYS | {'creation_attempted', 'outcome', 'native_image', 'result', 'helpers', 'child_pending', 'discovery'}

PROTOCOL2 = {'protocol', 'spec_digest', 'phase', 'actors', 'replacement', 'disposal', 'completion_file'}

BUDGET_KEYS = {'raw_cells', 'metadata_read_bytes', 'metadata_hash_bytes', 'checks', 'auxiliary_bytes', 'auxiliary_io_bytes'}

def ownership(a, record, workspace):
    require(type(record) is dict and KEYS <= record.keys() and (record['operation'] == 'native-create'), 'invalid-owner')
    identifier(workspace, 32)
    identifier(record['transaction'], 32)
    identifier(record['seed'], 64)
    require(record['workspace'] == workspace, 'workspace-mismatch')
    stage = Path(record['stage'])
    require(stage.parent == a.root / 'staging' and stage.name not in ('', '.', '..') and (str(stage) == record['stage']) and (record['candidate'] == str(stage / 'owned')) and (record['final'] == str(a.root / 'workspaces' / workspace)), 'invalid-location')
    for key in ('stage_identity', 'object'):
        require(valid_identity(record[key]), 'invalid-identity')
    return stage

def settings(profile, host):
    host = str(host or HOST)
    path = Path(host)
    require(profile in PROFILES and '\x00' not in host and path.is_absolute() and (path.name == 'StallionFS') and (path.parent.name == 'MacOS') and ('..' not in path.parts), 'invalid-settings')
    return (profile, host)

PROTOCOL = 3

METHOD = 'git-exact-checkout-v3'

LEGACY_METHOD = 'git-exact-checkout-v2'

DEFAULT_BUDGET = {'policy': 'finite-traversal-v2-derived', 'header_sha256': '9e4d18292efc23bda796609d9c4a0e695fca921d859562096eac6440fcad868c', 'implementation_sha256': 'a9d2934ba3b2b21f184dc67148892d9fbc9e52f62a670d624218dec2b46460a1'}

FIELDS = {'protocol', 'workspace', 'transaction', 'seed', 'seed_identity', 'commit', 'name', 'branch', 'capacity_gib', 'jobs', 'budget', 'install', 'profile', 'host', 'stage', 'stage_identity', 'input_identity', 'object', 'store_lock', 'seed_lock', 'lease', 'workspace_lock', 'method', 'runtime', 'parent'}

def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return sha256(canonical_json(value))

def branch_name(name, workspace):
    identifier(workspace, 32)
    require(isinstance(name, str) and (not name or re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name)), 'invalid-name')
    require('..' not in name and '@{' not in name, 'invalid-branch-name')
    return f"stallionfs/{(name + '-' if name else '')}{workspace}"

def generation(parent, workspace, transaction):
    parent_digest = parent['spec_digest'] if parent else None
    return sha256(b'sfs replacement lease v1\x00' + canonical_json([parent_digest, workspace, transaction]))

def marker(record):
    return {**{key: record[key] for key in KEYS}, 'protocol': record['protocol'], 'spec_digest': record['spec_digest']}

def schema(spec):
    require(has_fields(spec, FIELDS) and (type(spec['protocol']) is int) and (spec['protocol'] in (2, PROTOCOL)) and (spec['method'] == (LEGACY_METHOD if spec['protocol'] == 2 else METHOD)), 'request-schema')
    for key, length in (('workspace', 32), ('transaction', 32), ('seed', 64)):
        identifier(spec[key], length)
    require(type(spec['commit']) is str and re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', spec['commit']) and (spec['branch'] == branch_name(spec['name'], spec['workspace'])) and (type(spec['capacity_gib']) is int) and (1 <= spec['capacity_gib'] <= 65536) and (type(spec['jobs']) is int) and (1 <= spec['jobs'] <= 4) and (type(spec['install']) is bool), 'request-values')
    settings(spec['profile'], spec['host'])
    for key in ('seed_identity', 'stage_identity', 'input_identity', 'object', 'store_lock', 'seed_lock', 'workspace_lock'):
        require(valid_identity(spec[key]), 'request-identity')
    lease = spec['lease']
    require(has_fields(lease, {'file', 'generation'}) and valid_identity(lease['file']) and (type(lease['generation']) is str) and re.fullmatch('[0-9a-f]{64}', lease['generation']), 'request-lease')
    parent = spec['parent']
    if parent is not None:
        require(has_fields(parent, {'workspace', 'transaction', 'spec_digest'}), 'request-parent')
        identifier(parent['workspace'], 32)
        identifier(parent['transaction'], 32)
        identifier(parent['spec_digest'], 64)
    require(lease['generation'] == generation(parent, spec['workspace'], spec['transaction']), 'request-generation')
    budget = spec['budget']
    if budget != DEFAULT_BUDGET:
        require(has_fields(budget, {'explicit'}) and (type(budget['explicit']) is dict) and (set(budget['explicit']) == BUDGET_KEYS) and all((type(n) is int and 0 < n < 1 << 64 for n in budget['explicit'].values())), 'request-budget')
    contract = LEGACY_GIT_CONTRACT if spec['protocol'] == 2 else GIT_CONTRACT
    validate_store_runtime(spec['runtime'], contract, 'request-runtime')


def validate_store_runtime(runtime, contract, error):
    hashes = {'input_inventory_sha256', 'payload_sha256', 'descriptor_sha256',
              'executable_sha256', 'source_build_id'}
    require(type(runtime) is dict and set(runtime) == set(contract) | hashes | {'publisher', 'payload_entries'}
            and all(runtime[key] == value for key, value in contract.items())
            and runtime['publisher'] == PUBLISHER_TEAM and type(runtime['payload_entries']) is int
            and 0 < runtime['payload_entries'] <= 4096, error)
    for key in hashes:
        identifier(runtime[key], 64)


PROFILES = {'production': {'type': 'stallionfs', 'bundle': 'com.alvinhhh.stallionfs.module'}, 'private-sfsro27': {'type': 'sfsro27', 'bundle': 'com.alvinhhh.stallionfs.module'}}

def check_helpers(record, allowed):
    """Validate retained terminal receipts; never signal or reap a saved PID."""

    error = 'unresolved-helper-lifetime'
    require(record.get('child_pending') is False and isinstance(record.get('helpers'), list), error)
    for item in record['helpers']:
        require(isinstance(item, dict) and isinstance(item.get('label'), str) and item['label'] in allowed
                and item.get('child_pending') is False and {'pid', 'returncode', 'reaped'} <= item.keys()
                and type(item['reaped']) is bool and isinstance(item.get('argv'), list) and item['argv']
                and all(isinstance(arg, str) for arg in item['argv'])
                and all(isinstance(item.get(k), str) for k in ('stdout', 'stderr')), error)
        outcome, pid, status = item.get('outcome'), item['pid'], item['returncode']
        if outcome == 'not-launched':
            require(pid is None and status is None and not item['reaped'], error)
        else:
            require(outcome in ('success', 'error', 'unknown') and item['reaped']
                    and type(pid) is int and pid > 0 and type(status) is int
                    and (outcome != 'success' or status == 0) and (outcome != 'error' or status != 0), error)
        if record.get('protocol') in (2, 3):
            require(not {'collector_error', 'stream_close_errors', 'receipt_error'}.intersection(item), error)
            if outcome != 'not-launched':
                require(outcome in ('success', 'error') and item.get('streams_eof') is True
                        and item.get('streams_durable') is True and type(item.get('output_bytes')) is int
                        and 0 <= item['output_bytes'] <= 2 * 1024 * 1024
                        and not {'interrupted', 'stop_errors'}.intersection(item), error)

LEGACY_GIT_CONTRACT = {'schema': 1, 'contract': 'native-create-git-v2', 'source_sha256': '26c56c296b38c0695b26fa95f475f1d01704d2d38e73465ca30b0b2f5dc789d3', 'build_config_sha256': 'f33556ec8016cf7a0340e01e732f4e13c50cf2df97b561d952734275f0996f5d', 'input_inventory_sha256': '4e2ee05194ed0e8779e1123452647ceaee43ae2382ef96fa1bf2d3343f0cfd37', 'payload_format': 'git-tree-v1'}

GIT_CONTRACT = {'schema': 1, 'contract': 'native-create-git-v3', 'source_sha256': LEGACY_GIT_CONTRACT['source_sha256'], 'source_distribution_sha256': 'ed174876799b682ab7f21f02559407f76f04f3ef073a9bea9d72ec800aa3fd46', 'build_config_sha256': LEGACY_GIT_CONTRACT['build_config_sha256'], 'combined_patch_sha256': '951f39fdd898ebaf3b075e148d4a7685c9f81069d17068d07adaf6aa8f9568ef', 'notice_patch_sha256': '13867c0f3bd16a38b022664d0bfb5c2dd2458a97417d363b121bbefe55afec0f', 'curl_archive_sha256': '4d1709a3c7338cf99feee139ebf73321c6a9e2225a0a2f2f5843e7a401d6c8cb', 'curl_header_manifest_sha256': 'f6aba83faccf2554b40308815bc2f1359cdf9f7ebe8dec87cae90f19fbac9228', 'alias_source_sha256': '2f277d0e5d8e525f725cf6dc3542b369274f5880f18d1b1ea06ab316a4aa4527', 'payload_format': 'git-tree-v1'}

PUBLISHER_TEAM = '4CQS5J4848'
APP = '/Applications/StallionFS.app'
HOST = Path(APP)/'Contents/MacOS/StallionFS'

RESOURCE_LIMIT = 32768
OBSERVER_LIMIT = 128 * 1024
RESOURCE_ROLES = {'observer': 'Contents/Resources/Maintenance/observer.py',
                  'native': 'Contents/Resources/Maintenance/stallionfs-maintenance',
                  'compatibility': 'Contents/Resources/Maintenance/compatibility.json'}
PYTHON_RUNTIME = APP+'/Contents/Resources/Runtime/CPython'
RUNTIME_CONTRACT = {'implementation': 'cpython', 'python_version': '3.13.18',
                    'soabi': 'cpython-313-darwin', 'architecture': 'arm64',
                    'cache_tag': 'cpython-313', 'abiflags': '', 'gil': True,
                    'flags': ['-I', '-B', '-S'],
                    'executable': PYTHON_RUNTIME+'/bin/python3.13',
                    'initial_paths': [
                        PYTHON_RUNTIME+'/lib/python313.zip',
                        PYTHON_RUNTIME+'/lib/python3.13',
                        PYTHON_RUNTIME+'/lib/python3.13/lib-dynload'],
                    'site_packages': APP+'/Contents/Resources/Runtime/CLI/lib/python3.13/site-packages'}
PARSER_CONTRACT = {'store_format': 1, 'request_protocols': [2, 3],
                   'request_methods': [LEGACY_METHOD, METHOD],
                   'git_contracts': ['native-create-git-v2', 'native-create-git-v3']}


def valid_version(value):
    return type(value) is str and len(value) <= 32 and re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,2}', value)


def compatibility_build(value):
    require(has_fields(value, {
        'bundle_id', 'bundle_version', 'package_version', 'source_build_id'}), 'compatibility-build')
    require(type(value['bundle_id']) is str and re.fullmatch(r'[A-Za-z0-9]+(?:\.[A-Za-z0-9-]+)+', value['bundle_id'])
            and len(value['bundle_id']) <= 255, 'compatibility-bundle-id')
    require(all(valid_version(value[key]) for key in ('bundle_version', 'package_version')), 'compatibility-version')
    identifier(value['source_build_id'], 64)
    return value


def compatibility_contract(value):
    for key, expected in (('runtime_contract', RUNTIME_CONTRACT), ('parser_contract', PARSER_CONTRACT)):
        require(digest(value[key]) == digest(expected), 'compatibility-contract')


def compatibility_tuple(value, schema=1):
    keys = {'predecessor_descriptor_sha256', 'candidate_build', 'runtime_contract',
            'parser_contract', 'observer_sha256'}
    if schema == 2:
        keys.add('predecessor_artifact_id')
    require(has_fields(value, keys), 'compatibility-tuple')
    if schema == 2:
        identifier(value['predecessor_artifact_id'], 64)
    identifier(value['predecessor_descriptor_sha256'], 64)
    identifier(value['observer_sha256'], 64)
    compatibility_build(value['candidate_build'])
    compatibility_contract(value)
    return value


def validate_compatibility(data, observer, expected_build):
    """Compare separately retained bytes and build fields; authenticate nothing."""
    require(type(data) is bytes and 0 < len(data) <= RESOURCE_LIMIT, 'compatibility-size')
    require(type(observer) is bytes and 0 < len(observer) <= OBSERVER_LIMIT, 'compatibility-observer-size')
    compatibility_build(expected_build)
    try:
        value = strict_json(data)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise Refusal('compatibility-json') from error
    require(has_fields(value, {'schema', 'roles', 'build', 'observer',
        'runtime_contract', 'parser_contract', 'public_upgrade_support'})
        and type(value['schema']) is int and value['schema'] in (1, 2), 'compatibility-schema')
    require(value['roles'] == RESOURCE_ROLES, 'compatibility-roles')
    compatibility_build(value['build'])
    require(value['build'] == expected_build, 'compatibility-build-mismatch')
    row = value['observer']
    require(has_fields(row, {'sha256', 'size'}) and type(row['size']) is int
            and row['size'] == len(observer) and row['sha256'] == sha256(observer),
            'compatibility-observer-mismatch')
    compatibility_contract(value)
    support = value['public_upgrade_support']
    require(type(support) is list and len(support) <= 16, 'compatibility-support-limit')
    seen = set()
    for item in support:
        compatibility_tuple(item, value['schema'])
        require(item['candidate_build'] == expected_build and item['observer_sha256'] == row['sha256'],
                'compatibility-tuple-binding')
        binding = digest(item)
        require(binding not in seen, 'compatibility-duplicate-tuple')
        seen.add(binding)
    return value


def compatible_predecessor(data, observer, expected_build, requested_tuple):
    """Exact structural match only; publisher admission must precede execution."""
    value = validate_compatibility(data, observer, expected_build)
    compatibility_tuple(requested_tuple, value['schema'])
    require(requested_tuple in value['public_upgrade_support'], 'unsupported-predecessor')
    return {'structurally_consistent': True, 'authenticated': False}

# Parser reports never grant maintenance authority. Only this entry point
# acquires and retains its own inputs before opening any store.
DESCRIPTOR = 'Contents/Resources/Runtime/runtime.json'
NATIVE_LIMIT = 16 * 1024 * 1024
_UNRESOLVED_TOOLS = []


def record_tool_cleanup(report):
    if _UNRESOLVED_TOOLS:
        report.update(status='blocked', exit_code=1, cleanup_complete=False,
                      owned_helpers_unresolved=[process.pid for process in _UNRESOLVED_TOOLS])


def record_cleanup(result, primary, retention):
    failures = merge_cleanup(result.get('cleanup_failures', []),
                             cleanup_log(primary), cleanup_log(retention))
    if failures:
        result.update(status='blocked', exit_code=1, cleanup_complete=False, cleanup_failures=failures)
    record_tool_cleanup(result)


def json_bytes(value):
    return canonical_json(value) + b'\n'


def retained_read(path, limit=1024*1024, *, private=False, expected_stamp=None, app_member=False):
    """Open every component without following links; bind bytes to the fd."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'invalid-retained-path', path)
    fds = []; bindings = []
    with owned_descriptors({}) as owned:
        current = Path('/')
        for index, name in enumerate(path.parts):
            if index == 0: name = '/'
            else: current /= name
            final = index == len(path.parts)-1
            fd = os.open(name, READ_FLAGS
                         | (0 if final else os.O_DIRECTORY), dir_fd=fds[-1] if fds else None)
            fds.append(fd); owned[str(current)] = fd
            info = os.fstat(fd); bindings.append((name, stamp(info)))
            if app_member and installed_anchor(path, current):
                _applications_anchor(info)
            else:
                require(info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022,
                        'unsafe-retained-owner-mode', current)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 if final else stat.S_ISDIR(info.st_mode),
                    'unsafe-retained-type', current)
            empty_acl(fd, ancestor=not final)
        before = os.fstat(fd)
        require(expected_stamp is None or stamp(before) == expected_stamp,
                'retained-created-binding', path)
        require(not private or before.st_uid == os.getuid() and not before.st_mode & 0o077,
                'unsafe-private-control', path)
        require(before.st_size <= limit, 'retained-byte-limit', path)
        data = os.pread(fd, limit+1, 0)
        require(len(data) == before.st_size and len(data) <= limit and stamp(os.fstat(fd)) == stamp(before),
                'retained-binding-changed', path)
        require(stamp(os.stat(path, follow_symlinks=False)) == stamp(before), 'retained-path-changed', path)
        for index, (name, saved) in enumerate(bindings):
            held = stamp(os.fstat(fds[index]))
            named = stamp(os.stat(name, dir_fd=fds[index-1] if index else None, follow_symlinks=False))
            indexes = range(9) if index == len(bindings)-1 else range(5)
            require(all(held[i] == saved[i] == named[i] for i in indexes), 'retained-ancestor-changed')
            empty_acl(fds[index], ancestor=index != len(bindings)-1)
        return data


def private_json(path, limit):
    return json.loads(retained_read(path, limit, private=True), object_pairs_hook=unique_object)


def check_directories(held, stamps, target, error):
    for path, fd in held.items():
        parent = None if path == Path('/') else held[path.parent]
        named = os.stat('/' if parent is None else path.name, dir_fd=parent, follow_symlinks=False)
        require(stamp(named)[:5] == stamps[path][:5] == stamp(os.fstat(fd))[:5], error, path)
        empty_acl(fd, ancestor=path != target)


class Retention:
    """One existing private external directory; never erase partial controls."""
    def __init__(self, directory):
        self.path = Path(directory)
        self.access = Existing(str(self.path), LIMITS)
        self.cleanup_failures = []
        self.safe_for_failures = False
        try:
            self.access.admit()
            self.fd = self.access.fds[self.path]
            self.identity = fd_identity(self.fd)
            self.check()
        except BaseException as error:
            close_owned(self.access.fds, error, failures=self.cleanup_failures)
            raise

    def check(self):
        check_directories(self.access.fds, self.access.stamps, self.path, 'retention-directory-changed')
        info = os.fstat(self.fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                'retention-directory-mode')

    def write(self, name, data, mode=0o600):
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,63}', name), 'retention-name')
        require(type(data) is bytes and len(data) <= LIMITS['output'], 'retention-byte-limit')
        self.check()
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     mode, dir_fd=self.fd)
        owned = {self.path/name: fd}; primary = None
        try:
            os.fchmod(fd, mode); empty_acl(fd)
            offset = 0
            while offset < len(data):
                count = os.write(fd, data[offset:]); require(count > 0, 'retention-short-write'); offset += count
            os.fsync(fd)
            info = os.fstat(fd)
            require(info.st_uid == os.getuid() and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == mode and info.st_size == len(data), 'retention-write-binding')
            saved = stamp(info)
            os.fsync(self.fd)
            require(retained_read(self.path/name, len(data), private=True, expected_stamp=saved) == data,
                    'retention-readback')
            require(stamp(os.fstat(fd)) == saved == stamp(os.stat(name, dir_fd=self.fd, follow_symlinks=False)),
                    'retention-write-binding', self.path/name)
            self.check()
            return sha256(data)
        except BaseException as error:
            primary = error
            self.cleanup_failures = merge_cleanup(self.cleanup_failures,
                                                  cleanup_log(error))
            raise
        finally:
            close_owned(owned, primary, failures=self.cleanup_failures)

    def close(self):
        primary = None
        try:
            if self.access.fds: self.check()
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                close_owned(self.access.fds, primary, failures=self.cleanup_failures,
                            code='retention-close-uncertainty')
            except BaseException as error:
                error.cleanup_failures = list(self.cleanup_failures)
                raise
            if primary is not None and self.cleanup_failures:
                primary.cleanup_failures = list(self.cleanup_failures)
        if self.cleanup_failures:
            error = Refusal('retention-close-uncertainty')
            error.cleanup_failures = list(self.cleanup_failures)
            raise error


def original_request(operation, explicit, authorization):
    import pwd
    require(operation in ('remove', 'reinstall', 'restore'), 'maintenance-operation')
    home = pwd.getpwuid(os.getuid()).pw_dir
    require(home == authorization['home'] and os.path.isabs(home), 'home-identity-mismatch')
    default = home+'/Library/Application Support/stallionfs'
    ambient = os.environ.get('STALLIONFS_HOME')
    roots = [dict(literal=default, reason='default')]
    if ambient is not None: roots.append(dict(literal=ambient, reason='environment'))
    require(type(explicit) is list and all(type(p) is str for p in explicit), 'explicit-root-list')
    roots.extend(dict(literal=p, reason='explicit') for p in explicit)
    return dict(operation=operation, roots=roots, root_contract=dict(default=default, environment=ambient),
                old=authorization['artifact'], candidate=None, archives=authorization['archive'],
                runtime=authorization['store_runtime'], environment=dict(STALLIONFS_HOME=ambient),
                cooperation=authorization['cooperation'],
                acquisition=dict(uid=os.getuid(), home=home, pid=os.getpid(), acquired_ns=time.time_ns()))


def actual_runtime(expected):
    """Check routing before importing further stdlib modules."""
    require(expected == RUNTIME_CONTRACT, 'unsupported-runtime-expectation')
    require(list(sys.path) == expected['initial_paths'], 'runtime-search-path')
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1
            and sys.flags.no_user_site == 1 and sys.flags.no_site == 1
            and sys.flags.dont_write_bytecode == 1 and sys.flags.safe_path, 'runtime-isolation')
    import sysconfig
    actual = dict(implementation=sys.implementation.name,
        python_version='.'.join(map(str, sys.version_info[:3])), soabi=sysconfig.get_config_var('SOABI'),
        architecture=os.uname().machine, cache_tag=sys.implementation.cache_tag,
        abiflags=sys.abiflags, gil=sysconfig.get_config_var('Py_GIL_DISABLED') in (None,0,'0',''),
        flags=['-I','-B','-S'], executable=sys.executable, initial_paths=list(sys.path),
        site_packages=expected['site_packages'])
    require(actual == expected, 'runtime-contract-mismatch')
    require(not any(name == 'site' or name.startswith('stallionfs') for name in sys.modules),
            'runtime-unexpected-import')
    return actual


UPGRADE_VALIDATOR_SOURCES = ('__init__', 'core', 'lifecycle', '_native', '_native_create_recovery',
    '_native_binding', '_native_interval', '_native_reconcile', '_native_recovery', '_bundle', '_native_activation')
WRITER_SOURCES = ('_native_create_authority', '_native_create_request', '_native_create_retry', '_native_create_git')
VALIDATOR_SOURCES = UPGRADE_VALIDATOR_SOURCES + WRITER_SOURCES
EXTENSION_INFO = 'Contents/Extensions/StallionFS.appex/Contents/Info.plist'


def extension_info(data):
    import plistlib
    from xml.parsers.expat import ExpatError
    try:
        return plistlib.loads(data)
    except (plistlib.InvalidFileException, ExpatError) as error:
        raise Refusal('validator-plist-invalid', EXTENSION_INFO) from error


def predecessor_versions(old, data, expected, path):
    rows = [row for row in old['inventory'] if row['path'] == EXTENSION_INFO]
    require(len(rows) == 1 and rows[0]['type'] == 'file', 'upgrade-extension-inventory')
    require(len(data) == rows[0]['size'] and sha256(data) == rows[0]['sha256'], 'upgrade-extension-digest', path)
    info = extension_info(data)
    version, minimum = info['CFBundleVersion'], info['LSMinimumSystemVersion']
    require(info['CFBundleIdentifier'] == PROFILES['production']['bundle'] and version == expected
            and ('build' not in old or version == old['build']['bundle_version'])
            and valid_version(minimum), 'upgrade-extension-identity', path)
    return version, minimum


@contextlib.contextmanager
def installed_validators(release):
    """Load only the already admitted fixed app's exact package closure.

    Python source is compiled from hash-checked bytes, never a cache. Extension
    origins are exact inventoried files. No package search path is appended.
    """
    import importlib.util
    import importlib.machinery
    root = Path(RUNTIME_CONTRACT['site_packages'])/'stallionfs'
    require(root.is_relative_to(Path(APP)) and not any(n == 'stallionfs' or n.startswith('stallionfs.')
            for n in sys.modules), 'validator-import-origin')
    sources = UPGRADE_VALIDATOR_SOURCES if 'kind' in release else VALIDATOR_SOURCES
    rows = {row['path']: row for row in release['inventory']}

    def creation_versions():
        row = rows[EXTENSION_INFO]
        data = read_app_member(Path(APP), EXTENSION_INFO)
        require(row['type'] == 'file' and sha256(data) == row['sha256'], 'validator-plist-digest', EXTENSION_INFO)
        info = extension_info(data)
        return info['CFBundleVersion'], info['LSMinimumSystemVersion']

    modules = {}
    def admit_module(name):
        candidates = [root/(name+'.py')] if name in VALIDATOR_SOURCES else [root/(name+suffix) for suffix in importlib.machinery.EXTENSION_SUFFIXES]
        candidates = [path for path in candidates if str(path.relative_to(APP)) in rows]
        require(len(candidates) == 1, 'validator-module-missing-or-ambiguous', name)
        path = candidates[0]; row = rows[str(path.relative_to(APP))]
        data = retained_read(path, 128*1024*1024, app_member=True)
        require(row['type'] == 'file' and row['sha256'] == sha256(data), 'validator-module-digest', path)
        fullname = 'stallionfs' if name == '__init__' else 'stallionfs.'+name
        modules[fullname] = (path, data if name in VALIDATOR_SOURCES else None)

    for name in sources + ('_scan', '_image'):
        admit_module(name)

    def admit_writer():
        for name in WRITER_SOURCES:
            admit_module(name)

    class ExactSource:
        def create_module(self, spec): return None
        def exec_module(self, module):
            path, data = modules[module.__name__]
            module.__file__ = str(path)
            if module.__name__ == 'stallionfs': module.__path__ = [str(root)]
            exec(compile(data, str(path), 'exec', dont_inherit=True), module.__dict__)
    class ExactFinder:
        def find_spec(self, fullname, path=None, target=None):
            if fullname != 'stallionfs' and not fullname.startswith('stallionfs.'): return None
            require(fullname in modules, 'validator-import-outside-closure', fullname)
            location, data = modules[fullname]
            if data is None:
                require(sha256(retained_read(location, 128*1024*1024, app_member=True))
                        == rows[str(location.relative_to(APP))]['sha256'], 'validator-extension-changed', location)
                return importlib.util.spec_from_file_location(fullname, location)
            return importlib.util.spec_from_loader(fullname, ExactSource(), origin=str(location), is_package=fullname == 'stallionfs')
    finder = ExactFinder(); sys.meta_path.insert(0, finder)
    try:
        from stallionfs import _native_binding, _native_reconcile, _native_activation, _native_recovery, _native, _scan
        for name, module in list(sys.modules.items()):
            if name == 'stallionfs' or name.startswith('stallionfs.'):
                require(name in modules and Path(module.__file__) == modules[name][0], 'validator-import-origin', name)
        from stallionfs.core import StallionError
        yield types.SimpleNamespace(binding=_native_binding, reconcile=_native_reconcile,
                                    activation=_native_activation, recovery=_native_recovery,
                                    native=_native, scan=_scan, error=StallionError,
                                    creation_versions=creation_versions, admit_writer=admit_writer)
    finally:
        sys.meta_path.remove(finder)
        for name in list(sys.modules):
            if name == 'stallionfs' or name.startswith('stallionfs.'): del sys.modules[name]


def static_signature(path, requirement, retention, label):
    """Only the system verifier runs; timeout never claims helper cleanup."""
    require(type(requirement) is str and requirement.startswith('anchor apple generic and ')
            and '\0' not in requirement and len(requirement) <= 1024, 'publisher-requirement')
    argv = ['/usr/bin/codesign','--verify','--deep','--strict','-R','='+requirement,str(path)]
    _, receipt = retained_inspection(argv, retention, label)
    require(receipt['returncode'] == 0, 'publisher-or-signature-refused', path)
    return receipt


def retained_inspection(argv, retention, label):
    """Bound the existing system inspection subprocess and retain its lifetime evidence."""
    import subprocess
    import select
    require(argv == ['/usr/bin/hdiutil', 'info', '-plist'] or len(argv) == 7
            and argv[:5] == ['/usr/bin/codesign','--verify','--deep','--strict','-R'], 'inspection-command')
    retention.check(); started_ns = time.time_ns()
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, close_fds=True, cwd='/', env={'PATH':'/usr/bin:/bin','LANG':'C'})
    data = bytearray(); eof = False; collector_error = None
    try:
        deadline = time.monotonic()+30
        os.set_blocking(process.stdout.fileno(), False)
        while time.monotonic() < deadline and len(data) <= 2*1024*1024:
            if select.select([process.stdout], [], [], min(.05, max(0, deadline-time.monotonic())))[0]:
                block = os.read(process.stdout.fileno(), min(65536, 2*1024*1024+1-len(data)))
                if not block: eof = True
                else: data.extend(block)
            if eof and process.poll() is not None: break
    except BaseException as error:
        collector_error = dict(kind=type(error).__name__, detail=str(error))
    try: status = process.poll()
    except BaseException as error:
        status = None
        collector_error = dict(kind=type(error).__name__, detail=str(error))
    complete = not collector_error and eof and status is not None and len(data) <= 2*1024*1024
    if complete:
        try: process.stdout.close()
        except (OSError,ValueError) as error:
            complete = False; collector_error = dict(kind=type(error).__name__,detail=str(error))
    receipt = dict(argv=argv, pid=process.pid, returncode=status, reaped=status is not None,
                   streams_eof=eof, complete=bool(complete), output_sha256=sha256(data),
                   output_bytes=len(data), cleanup_complete=bool(complete),collector_error=collector_error,
                   started_ns=started_ns, finished_ns=time.time_ns())
    if not complete: _UNRESOLVED_TOOLS.append(process)
    output_error = None
    try: retention.write(label+'.output', bytes(data))
    except (OSError,ValueError) as error:
        output_error = diagnostic(error,'signature-output')
        receipt.update(complete=False,cleanup_complete=False,output_retention_error=output_error)
        if process not in _UNRESOLVED_TOOLS: _UNRESOLVED_TOOLS.append(process)
    retention.write(label+'.json', json_bytes(receipt))
    require(complete and not output_error, 'signature-helper-lifetime-or-output-unresolved',
            'owned-verifier-pid:'+str(process.pid))
    retention.check()
    return bytes(data), receipt


def attachment_inventory(data, receipt, request):
    import plistlib
    require(type(receipt) is dict and receipt.get('argv') == ['/usr/bin/hdiutil','info','-plist']
            and all(receipt.get(key) is True for key in ('complete', 'cleanup_complete', 'reaped', 'streams_eof'))
            and receipt.get('returncode') == 0 and receipt.get('collector_error') is None
            and type(receipt.get('started_ns')) is int and type(receipt.get('finished_ns')) is int
            and request['acquisition']['acquired_ns'] <= receipt['started_ns'] <= receipt['finished_ns']
            and receipt.get('output_bytes') == len(data) and len(data) <= 2*1024*1024
            and receipt.get('output_sha256') == sha256(data), 'image-inventory-capture')
    value = plistlib.loads(data)
    require(type(value) is dict and type(value.get('images')) is list, 'image-inventory-schema')
    for row in value['images']:
        require(type(row) is dict and type(row.get('image-path')) is str
                and row['image-path'].startswith('/') and '\0' not in row['image-path']
                and type(row.get('system-entities')) is list and row['system-entities'], 'image-inventory-schema')
    # Do not follow a reported path to guess whether an alias is another image.
    # A nonempty inventory remains a blocker, including attached/unmounted images.
    return dict(detached=value['images'] == [], receipt_sha256=retained_digest(receipt),
                output_sha256=receipt['output_sha256'], started_ns=receipt['started_ns'], finished_ns=receipt['finished_ns'],
                request_sha256=retained_digest(request), boot_id=request['cooperation']['boot_id'])


def acquire_attachments(retention, request):
    data, receipt = retained_inspection(['/usr/bin/hdiutil','info','-plist'], retention, 'image-attachments')
    result = attachment_inventory(data, receipt, request)
    retention.write('image-attachment-assessment.json', json_bytes(result))
    return result


def authorization_data(data, expected_sha256):
    require(sha256(data) == identifier(expected_sha256, 64), 'authorization-digest')
    return json.loads(data, object_pairs_hook=unique_object)


def validate_authorization(data, expected_sha256, expected_publisher):
    value = authorization_data(data, expected_sha256)
    require(has_fields(value, {'schema','artifact','archive','home','runtime','roles',
            'publisher','inventory','last_installed','executable_history','store_history','store_runtime','cooperation'}),
            'authorization-schema')
    require(type(value['schema']) is int and value['schema'] == 1, 'authorization-schema')
    require(value['publisher'] == expected_publisher and expected_publisher == PUBLISHER_TEAM,
            'independent-publisher-mismatch')
    require(value['roles'] == RESOURCE_ROLES and value['runtime'] == RUNTIME_CONTRACT, 'authorization-contract')
    runtime = value['store_runtime']
    validate_store_runtime(runtime, GIT_CONTRACT, 'authorization-store-runtime')
    require(has_fields(value['artifact'], {'id','descriptor_sha256',
            'observer_sha256','native_sha256','compatibility_sha256'}), 'artifact-schema')
    for item in value['artifact'].values(): identifier(item, 64)
    require(runtime['descriptor_sha256'] == value['artifact']['descriptor_sha256'], 'authorization-store-descriptor')
    require(has_fields(value['archive'], {'path','sha256'}), 'archive-schema')
    identifier(value['archive']['sha256'], 64)
    require(type(value['inventory']) is list and bool(value['inventory']), 'authorization-inventory')
    cooperation = value['cooperation']
    require(has_fields(cooperation, {'scope','users','confirmed_ns','boot_id'})
            and cooperation['scope'] in ('single-user-controlled','all-possible-users-cooperative')
            and type(cooperation['users']) is list and os.getuid() in cooperation['users']
            and all(type(uid) is int and uid >= 0 for uid in cooperation['users'])
            and type(cooperation['confirmed_ns']) is int
            and type(cooperation['boot_id']) is str and cooperation['boot_id'], 'shared-app-cooperation')
    return value


FIXED_SIGNERS = {'.': 'com.alvinhhh.stallionfs',
                 'Contents/Extensions/StallionFS.appex': 'com.alvinhhh.stallionfs.module',
                 RESOURCE_ROLES['native']: 'com.alvinhhh.stallionfs.maintenance'}


def team_requirement(publisher):
    return 'anchor apple generic and certificate leaf[subject.OU] = "'+publisher+'"'


def publisher_requirement(identifier_value, publisher):
    require(re.fullmatch(r'[A-Za-z0-9.-]{1,255}', identifier_value) and re.fullmatch(r'[A-Z0-9]{10}',publisher),
            'publisher-identity')
    return ('anchor apple generic and identifier "'+identifier_value
            +'" and certificate leaf[subject.OU] = "'+publisher+'"')


def native_activity(native, completion, request, *, leaf_path, collector_pid):
    """Known activity and unattributable live identities prevent withdrawal."""
    require(type(completion) is dict and all(completion.get(key) is True for key in
            ('complete', 'reaped', 'streams_eof', 'output_durable', 'output_readback',
             'directory_bound', 'output_bound', 'cleanup_complete'))
            and completion.get('returncode') == 0 and completion.get('outcome') == 'success'
            and completion.get('io_error') is False and completion.get('close_errors') is False,
            'native-completion-unresolved')
    require(type(native) is dict and type(native.get('schema')) is int and native.get('schema') == 1 and native.get('scope') == 'global-kernel-snapshot'
            and native.get('complete') is True and native.get('uncertainties') == []
            and type(native.get('boot_id')) is str and native['boot_id'], 'native-incomplete')
    require(native['boot_id'] == request['cooperation']['boot_id'], 'cooperation-reconfirmation-after-reboot-required')
    require(native['started_ns'] >= request['acquisition']['acquired_ns']
            and native['finished_ns'] >= native['started_ns'], 'native-stale-observation')
    for key in ('mounts','processes','sessions'): require(type(native.get(key)) is list, 'native-schema')
    known = {os.getpid(): sys.executable, collector_pid: str(leaf_path),
             completion.get('worker_pid'): str(leaf_path)}
    processes = native['processes']; by_pid = {}
    require(bool(processes), 'native-process-enumeration-empty')
    for row in processes:
        require(type(row) is dict and all(type(row.get(key)) is int for key in
                ('pid', 'ppid', 'uid', 'start_sec', 'start_usec')) and row['pid'] not in by_pid
                and row.get('stable') is True and 0 <= row['start_usec'] < 1000000
                and (row.get('path') is None or type(row.get('path')) is str), 'native-process-identity')
        by_pid[row['pid']] = row
    helpers = []; unknown = []
    for row in processes:
        path = row.get('path')
        if row['pid'] == 0 and row.get('kernel') is True: continue
        if not path or row.get('path_errno') not in (0, None): unknown.append(row); continue
        if row['pid'] in known and path == known[row['pid']]: continue
        if path == APP or path.startswith(APP+'/') or 'stallionfs' in path.lower() or Path(path).name == 'sfs': helpers.append(row)
    relevant = {row['pid'] for row in helpers}; descendants = []
    while True:
        added = [r for r in processes if r.get('ppid') in relevant and r['pid'] not in relevant]
        if not added: break
        descendants.extend(added); relevant.update(r['pid'] for r in added)
    mounts = []
    for row in native['mounts']:
        require(type(row) is dict and all(type(row.get(k)) is str for k in ('source','target','type')), 'native-mount-schema')
        if row['type'] in ('stallionfs','sfsro27') or 'stallionfs' in (row['source']+' '+row['target']).lower(): mounts.append(row)
        elif row['type'].lower() in ('fskit','fskitfs'): unknown.append(dict(unknown_mount=row))
    sessions = native['sessions']
    import pwd
    for row in sessions:
        require(type(row) is dict and type(row.get('user')) is str, 'native-session-schema')
        try: uid = pwd.getpwnam(row['user']).pw_uid
        except KeyError: uid = None
        if uid is None or uid != row.get('uid') or uid not in request['cooperation']['users']:
            unknown.append(dict(uncovered_session=row))
        elif uid != os.getuid() and request['cooperation']['scope'] != 'all-possible-users-cooperative':
            unknown.append(dict(other_session=row))
    return dict(cooperative_downtime=True, mounts=mounts, helpers=helpers, descendants=descendants,
                uncertainties=unknown, boot_id=native['boot_id'], native_sha256=digest(native),
                completion_sha256=digest(completion), observed_ns=native['finished_ns'], scope=request['cooperation']['scope'])


def software_plan(authorization, activity, app_state, *, request_retained, leaf_available, installed_id=None):
    """Executable availability and STORE permission are separate."""
    require(app_state in ('absent','partial','intact-wrong','intact-exact'), 'app-state')
    blockers = []; artifact = authorization['artifact']
    if installed_id is not None and installed_id != artifact['id']:
        blockers.append('installed-artifact-inventory-mismatch')
        app_state = 'intact-wrong'
    if authorization.get('last_installed') != artifact['id']: blockers.append('last-installed-artifact-unknown-or-different')
    if authorization.get('executable_history') != [artifact['id']]: blockers.append('newer-or-unknown-executable-history')
    if not leaf_available: blockers.append('recover-leaf-from-statically-admitted-exact-archive')
    if (type(activity) is not dict or activity.get('cooperative_downtime') is not True
            or any(activity.get(k) != [] for k in ('mounts','helpers','descendants','uncertainties'))):
        blockers.append('fresh-native-downtime-required')
    history = authorization.get('store_history')
    store_blockers = [] if history == {'runtime': artifact['id'], 'mutation': 'known-same-artifact'} else ['unknown-or-mixed-store-history']
    if not request_retained: store_blockers.append('original-root-request-unavailable-preserve-scope')
    return dict(schema=1, app_state=app_state, software_only_eligible=not blockers, software_blockers=blockers,
        next_action=('verify-installed-exact-then-observe' if app_state == 'intact-exact' else
                     'finder-restore-exact-artifact-at-fixed-path') if not blockers else 'stop-preserve-all',
        store_access_eligible=False, store_blockers=store_blockers,
        pending_requests='retain-exact-runtime-binding-until-separate-qualified-recovery',
        command_link='inspect-separately-after-static-app-admission', enablement='verify-separately-before-store-use',
        qualification='installed-fixed-path-interruption-restart-and-persistence-trials-required')


def installed_anchor(path, current):
    return current == Path('/Applications') and path.is_relative_to('/Applications/StallionFS.app')


def _applications_anchor(info):
    try:
        import grp
        admin = grp.getgrnam('admin')
    except (ImportError, KeyError, OSError):
        raise Refusal('physical-directory-admin-group') from None
    group = getattr(admin, 'gr_gid', None)
    require(getattr(admin, 'gr_name', None) == 'admin' and type(group) is int
            and 0 <= group < 2**32, 'physical-directory-admin-group')
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == group
            and stat.S_IMODE(info.st_mode) in (0o755, 0o775), 'physical-directory-owner-mode')


def physical_directory(path):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'invalid-physical-directory')
    bindings = {}
    with owned_descriptors({}) as held:
        current = Path('/')
        for index, name in enumerate(path.parts):
            if index: current /= name
            fd = os.open('/' if index == 0 else name,
                READ_FLAGS | os.O_DIRECTORY,
                dir_fd=next(reversed(held.values())) if held else None)
            held[current] = fd
            info = os.fstat(fd); bindings[current] = stamp(info)
            if installed_anchor(path, current):
                _applications_anchor(info)
            else:
                require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0,os.getuid())
                        and not info.st_mode & 0o022, 'physical-directory-owner-mode')
            empty_acl(fd,ancestor=current != path)
        check_directories(held, bindings, path, 'physical-directory-changed')
        ancestors = {key: held.pop(key) for key in list(held) if key != path}
        close_owned(ancestors)
        return held.pop(path)


def app_inventory(app):
    """Inspect fixed paths without traversing symlinks or importing app code."""
    app = Path(app); rows = []; total = 0
    root = physical_directory(app)
    with owned_descriptors({app: root}):
        initial = os.fstat(root)
        require(initial.st_uid in (0, os.getuid()) and not initial.st_mode & 0o022, 'app-owner-mode')
        empty_acl(root)
        def visit(fd, prefix):
            nonlocal total
            before = os.fstat(fd); empty_acl(fd)
            for name in sorted(os.listdir(fd)):
                require(len(rows) < 65536, 'app-entry-limit')
                relative = prefix+name
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                require(info.st_uid in (0, os.getuid()) and (stat.S_ISLNK(info.st_mode) or not info.st_mode & 0o7022), 'app-member-owner-mode', relative)
                row = dict(path=relative, mode=oct(stat.S_IMODE(info.st_mode)))
                if stat.S_ISLNK(info.st_mode):
                    link = os.readlink(name, dir_fd=fd)
                    require(link and not link.startswith('/') and '\\' not in link and '\0' not in link,
                            'app-link-target', relative)
                    row.update(type='symlink', size=len(os.fsencode(link)), link=link)
                else:
                    require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                            'app-member-type', relative)
                    child = os.open(name, READ_FLAGS
                                    | (os.O_DIRECTORY if stat.S_ISDIR(info.st_mode) else 0), dir_fd=fd)
                    with owned_descriptors({relative: child}):
                        require(stamp(os.fstat(child)) == stamp(info), 'app-member-binding', relative)
                        empty_acl(child)
                        if stat.S_ISDIR(info.st_mode):
                            row.update(type='dir', size=0); visit(child, relative+'/')
                        else:
                            total += info.st_size
                            require(info.st_size <= 128*1024*1024 and total <= 512*1024*1024, 'app-file-limit', relative)
                            hasher = hashlib.sha256(); offset = 0
                            while offset < info.st_size:
                                block = os.pread(child, min(65536,info.st_size-offset), offset)
                                require(block, 'app-short-read', relative); hasher.update(block); offset += len(block)
                            row.update(type='file', size=info.st_size, sha256=hasher.hexdigest())
                        require(stamp(os.fstat(child)) == stamp(info), 'app-member-changed', relative)
                require(stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp(info), 'app-path-changed', relative)
                rows.append(row)
            after = os.fstat(fd)
            if stamp(after) != stamp(before):
                error = Refusal('app-directory-changed', prefix)
                error.expected_stamp, error.observed_stamp = stamp(before), stamp(after)
                raise error
        visit(root, '')
        require(stamp(os.stat(app, follow_symlinks=False)) == stamp(initial), 'app-root-changed')
        table = {r['path']:r for r in rows}
        for row in rows:
            if row['type'] != 'symlink': continue
            pending = row['path'].split('/'); resolved = []; expansions = 0
            while pending:
                part = pending.pop(0)
                if part in ('','.'): continue
                if part == '..':
                    require(resolved, 'app-link-escape'); resolved.pop(); continue
                name = '/'.join([*resolved,part]); require(name in table, 'app-link-missing')
                target = table[name]
                if target['type'] == 'symlink':
                    expansions += 1; require(expansions <= 64, 'app-link-cycle')
                    pending = target['link'].split('/')+pending
                else:
                    require(not pending or target['type'] == 'dir', 'app-link-nondirectory'); resolved.append(part)
        return sorted(rows, key=lambda row:row['path'])


def acquire_native(retention, leaf, authorization, request):
    import subprocess
    expected = authorization['artifact']['native_sha256']
    data = retained_read(leaf, 8*1024*1024, private=True)
    require(sha256(data) == expected, 'external-leaf-digest')
    static_signature(leaf, publisher_requirement(FIXED_SIGNERS[RESOURCE_ROLES['native']], authorization['publisher']),
                     retention, 'external-leaf-signature')
    require(retained_read(leaf, len(data), private=True) == data, 'external-leaf-changed')
    retention.check()
    os.mkdir('native', 0o700, dir_fd=retention.fd)
    directory = retention.path/'native'
    process = subprocess.Popen([str(leaf),'retain',str(directory)], stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
        env={'PATH':'/usr/bin:/bin','LANG':'C'})
    try:
        status = process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        _UNRESOLVED_TOOLS.append(process)
        retention.write('native-launch.json', json_bytes(dict(pid=process.pid, reaped=False, complete=False)))
        raise Refusal('native-controller-lifetime-unresolved') from None
    retention.write('native-launch.json', json_bytes(dict(pid=process.pid, reaped=True, returncode=status)))
    receipt = directory/'native-completion.json'
    completion = private_json(receipt, 32768)
    try:
        native_bytes = retained_read(directory/'native.json', NATIVE_LIMIT, private=True)
        require(completion.get('output_bytes') == len(native_bytes)
                and completion.get('output_sha256') == sha256(native_bytes), 'native-retained-output-binding')
        native = json.loads(native_bytes, object_pairs_hook=unique_object)
        require(status == 0, 'native-controller-refused')
        require(sha256(retained_read(leaf,len(data),private=True)) == expected, 'external-leaf-changed')
        return native_activity(native, completion, request, leaf_path=leaf, collector_pid=process.pid)
    except BaseException as error:
        if type(completion) is dict and completion.get('cleanup_complete') is not True:
            error.cleanup_failures = [*cleanup_log(error), dict(code='native-cleanup-incomplete', path=str(receipt))]
        raise


def validate_upgrade_authorization(data, expected_sha256, expected_publisher):
    """The independent digest admits both releases, the controller and current history."""
    value = authorization_data(data, expected_sha256)
    require(has_fields(value, {'schema', 'kind', 'old', 'candidate',
            'controller', 'runtime_artifact_id', 'home', 'cooperation', 'history'}) and type(value['schema']) is int
            and value['schema'] == 2 and value['kind'] == 'upgrade-session', 'upgrade-authorization-schema')
    require(type(value['home']) is str and os.path.isabs(value['home']), 'upgrade-home')
    for role in ('old', 'candidate'):
        release = value[role]
        fields = {'schema', 'kind', 'publisher', 'artifact',
            'archive', 'inventory', 'roles', 'runtime', 'store_runtime', 'build',
            'public_upgrade_support', 'signing_roles'}
        require(type(release) is dict and (set(release) == fields
            or role == 'old' and set(release) == fields - {'build'}) and type(release['schema']) is int
            and release['schema'] == 1 and release['kind'] == 'final-maintenance-artifact-bindings',
            'upgrade-release-schema')
        if 'build' in release:
            compatibility_build(release['build'])
            require(release['build']['bundle_id'] == 'com.alvinhhh.stallionfs', 'upgrade-bundle-id')
        authority = upgrade_authority(value, role)
        raw = json_bytes(authority)
        validate_authorization(raw, sha256(raw), expected_publisher)
        require(release['artifact']['id'] == digest(release['inventory']), 'upgrade-artifact-inventory')
        if 'build' in release:
            require(release['build']['source_build_id'] == release['store_runtime']['source_build_id'],
                    'upgrade-source-build')
        require(type(release['archive']['path']) is str and os.path.isabs(release['archive']['path']),
                'upgrade-archive-path')
        require(type(release['signing_roles']) is list and bool(release['signing_roles']), 'upgrade-signing-roles')
        require(type(release['public_upgrade_support']) is list, 'upgrade-support')
    old, candidate = value['old']['artifact'], value['candidate']['artifact']
    require(old['id'] != candidate['id'], 'upgrade-identical-artifacts')
    require(value['runtime_artifact_id'] in (old['id'], candidate['id']), 'upgrade-runtime-artifact')
    require(value['controller'] == {'artifact_id': candidate['id'],
            'observer_sha256': candidate['observer_sha256']}, 'upgrade-controller')
    history = value['history']
    require(has_fields(history, {'request_sha256', 'previous_step_sha256', 'last_installed',
            'candidate_access', 'continuous_downtime'}) and history['candidate_access'] in ('none', 'possible', 'unknown')
            and type(history['continuous_downtime']) is bool
            and history['last_installed'] in (None, old['id'], candidate['id']), 'upgrade-history')
    for key in ('request_sha256', 'previous_step_sha256'):
        if history[key] is not None: identifier(history[key], 64)
    return value


def upgrade_authority(session, role):
    release = session[role]
    keys = ('artifact', 'archive', 'inventory', 'roles', 'runtime', 'publisher', 'store_runtime')
    return dict({key: release[key] for key in keys}, schema=1, home=session['home'],
        cooperation=session['cooperation'], last_installed=release['artifact']['id'],
        executable_history=[release['artifact']['id']],
        store_history={'runtime': release['artifact']['id'], 'mutation': 'known-same-artifact'})


def upgrade_binding(session):
    return {key: session[key] for key in ('old', 'candidate', 'controller', 'home')}


def upgrade_request(explicit, session):
    request = original_request('reinstall', explicit, upgrade_authority(session, 'old'))
    request.update(operation='upgrade', candidate=session['candidate']['artifact'],
                   archives={role: session[role]['archive'] for role in ('old', 'candidate')},
                   authority=upgrade_binding(session))
    return request


def output_scope(retention, request, candidate=None):
    """Only path metadata is read before the original denominator is retained."""
    import unicodedata
    def normalized(path):
        path = os.fspath(path)
        if path.startswith('~/'): path = request['acquisition']['home']+path[1:]
        parts = tuple(unicodedata.normalize('NFC', p).casefold()
                      for p in Path(os.path.abspath(os.path.normpath(path))).parts)
        return ('/', *parts[4:]) if parts[:4] == ('/', 'system', 'volumes', 'data') else parts
    def overlap(a, b): return a[:len(b)] == b or b[:len(a)] == a
    stores = [row['literal'] for row in request['roots']]
    artifacts = [APP]
    upgrading = candidate is not None
    require(upgrading == (request['operation'] == 'upgrade'), 'upgrade-candidate-scope')
    if upgrading:
        artifacts.extend([candidate, *[request['archives'][role]['path'] for role in ('old', 'candidate')]])
    output = normalized(retention.path)
    require(all(not overlap(output, normalized(p)) for p in [*stores, *artifacts]), 'retention-overlaps-app-or-store')
    if upgrading:
        require(all(not overlap(normalized(a), normalized(s)) for a in artifacts for s in stores),
                'upgrade-artifact-overlaps-store')
        require(all(not overlap(normalized(archive), normalized(app))
                    for archive in artifacts[2:] for app in artifacts[:2]), 'upgrade-archive-must-be-external')
    ancestors = {tuple(fd_identity(fd)) for fd in retention.access.fds.values()}
    identities = {}
    for literal in [*stores, *artifacts]:
        path = Path(literal).expanduser().absolute()
        rows = []
        for index, member in enumerate([path, *path.parents]):
            try: identity = tuple(pair(os.stat(member)))
            except OSError as error:
                if error.errno in (errno.ENOENT, errno.ENOTDIR): continue
                raise Refusal('retention-scope-metadata-unavailable', member) from error
            require(identity != tuple(retention.identity) and not (index == 0 and identity in ancestors),
                    'retention-physical-overlap-app-or-store', member)
            if upgrading: rows.append((index, identity))
        if upgrading: identities[literal] = rows
    if upgrading:
        for artifact in artifacts:
            for store in stores:
                a, s = identities[artifact], identities[store]
                require(not any(index == 0 and identity in [item[1] for item in s] for index, identity in a)
                        and not any(index == 0 and identity in [item[1] for item in a] for index, identity in s),
                        'upgrade-artifact-physical-overlap-store')
    retention.safe_for_failures = True


def read_app_member(app, name, limit=1024*1024):
    return retained_read(app/name, limit, app_member=app == Path(APP))


def admitted_role(app, artifact, role, error, limit=8*1024*1024):
    name = DESCRIPTOR if role == 'descriptor' else RESOURCE_ROLES[role]
    data = read_app_member(app, name, limit)
    require(sha256(data) == artifact[role+'_sha256'], error, name)
    return data


def admit_upgrade_app(path, release, retention, label, *, allow_legacy_build=False, same_artifact=False):
    """Authenticate the entire app without executing any of its code."""
    import plistlib
    app = Path(path)
    if same_artifact:
        require(app == Path(APP) and release.get('schema') == 1 and 'kind' not in release, 'installed-authority')
    before = app_inventory(app)
    require(before == release['inventory'], 'upgrade-app-inventory', app)
    expected = {name: '='+publisher_requirement(identity, release['publisher'])
                for name, identity in FIXED_SIGNERS.items()}
    magic = {bytes.fromhex(value) for value in
             ('cffaedfe', 'cefaedfe', 'feedfacf', 'feedface', 'cafebabe', 'bebafeca', 'cafebabf', 'bfbafeca')}
    generic = '='+team_requirement(release['publisher'])
    for row in before:
        if row['type'] == 'file':
            data = read_app_member(app, row['path'], 128*1024*1024)
            require(sha256(data) == row['sha256'], 'upgrade-app-changed', row['path'])
            if data[:4] in magic:
                expected.setdefault(row['path'], generic)
    # Schema 1 pins the inventory and publisher. Verify every derived signing role.
    if not same_artifact:
        supplied = release['signing_roles']
        require(all(has_fields(row, {'path', 'requirement'}) for row in supplied)
                and len(supplied) == len(expected)
                and {row['path']: row['requirement'] for row in supplied} == expected, 'upgrade-signing-roles')
    for index, (name, requirement) in enumerate(sorted(expected.items())):
        static_signature(app/name, requirement[1:], retention, label+'-signature-'+str(index))
    artifact = release['artifact']
    def role(name, limit=8*1024*1024):
        return admitted_role(app, artifact, name, 'upgrade-role-digest', limit)
    role('native')
    metadata = json.loads(role('descriptor', 1024*1024), object_pairs_hook=unique_object)
    try:
        info = plistlib.loads(read_app_member(app, 'Contents/Info.plist'))
    except plistlib.InvalidFileException as error:
        raise Refusal('upgrade-app-build') from error
    build = dict(bundle_id=info['CFBundleIdentifier'], bundle_version=info['CFBundleVersion'],
                 package_version=metadata['package_version'], source_build_id=metadata['source_build_id'])
    compatibility_build(build)
    require(build['bundle_id'] == 'com.alvinhhh.stallionfs'
            and metadata['bundle_version'] == build['bundle_version']
            and build['source_build_id'] == release['store_runtime']['source_build_id'], 'upgrade-app-build')
    require(build == release.get('build') or (allow_legacy_build or same_artifact) and 'build' not in release, 'upgrade-app-build')
    store_runtime = release['store_runtime']
    require(metadata.get('schema') == 2 and metadata.get('git') == {key: store_runtime[key]
            for key in set(GIT_CONTRACT) | {'input_inventory_sha256', 'payload_entries', 'payload_sha256'}}
            and sha256(read_app_member(app, 'Contents/Resources/Runtime/Git/bin/git', 128*1024*1024))
                == store_runtime['executable_sha256'], 'upgrade-app-store-runtime')
    observer = role('observer', OBSERVER_LIMIT)
    data = role('compatibility', RESOURCE_LIMIT)
    compatibility = validate_compatibility(data, observer, build)
    if not same_artifact:
        require(compatibility['public_upgrade_support'] == release['public_upgrade_support'], 'upgrade-declaration-binding')
    require(app_inventory(app) == before, 'upgrade-app-changed')
    retention.write(label+'-build.json', json_bytes(dict(artifact_id=release['artifact']['id'], build=build)))
    return data, observer, compatibility


def upgrade_pair(session, data, observer):
    candidate, old = session['candidate'], session['old']
    value = validate_compatibility(data, observer, candidate['build'])
    require(value['schema'] == 2, 'upgrade-exact-pair-schema-required')
    requested = dict(predecessor_artifact_id=old['artifact']['id'],
        predecessor_descriptor_sha256=old['artifact']['descriptor_sha256'],
        candidate_build=candidate['build'], runtime_contract=RUNTIME_CONTRACT,
        parser_contract=PARSER_CONTRACT, observer_sha256=candidate['artifact']['observer_sha256'])
    compatible_predecessor(data, observer, candidate['build'], requested)


def upgrade_installed_state(session, errors=None):
    try:
        rows = app_inventory(APP)
    except FileNotFoundError:
        # A missing descendant is a partial app, not an absent target.
        return 'partial' if os.path.lexists(APP) else 'absent'
    except (OSError, Refusal) as error:
        if errors is not None: errors.append(diagnostic(error, APP))
        return 'unresolved'
    for role in ('old', 'candidate'):
        if rows == session[role]['inventory']: return role
    return 'foreign'


def retained_digest(value):
    return sha256(json_bytes(value))


UPGRADE_PHASES = ('prepare', 'publish', 'verify', 'resume', 'rollback')
PREPARED = 'prepared-request-publication'
PUBLISH = 'finder-preserve-predecessor-and-install-exact-candidate'
KEEP_OLD = 'keep-exact-predecessor'
REPAIR = 'finder-repair-exact-candidate-at-fixed-path'
SOFTWARE_ONLY = 'verify-exact-candidate-software-only'
VERIFY = 'verify-settings-discovery-and-command-link'


def repair_action(installed, access):
    if installed == 'candidate':
        return SOFTWARE_ONLY if access == 'unknown' else VERIFY
    return KEEP_OLD if access == 'none' else REPAIR


def valid_step(row):
    phase, access, installed = row['phase'], row['candidate_access'], row['installed_state']
    manual = {'prepare': PREPARED, 'publish': PUBLISH, 'rollback': KEEP_OLD}
    if phase in manual:
        return (installed == 'old' and access == ('possible' if phase == 'publish' else 'none')
                and row['next_action'] == manual[phase])
    allowed = installed == 'candidate' and access != 'none' or installed == 'old' and phase == 'resume'
    return allowed and row['next_action'] == repair_action(installed, access)


def upgrade_steps(retention, request):
    names = sorted(name for name in os.listdir(retention.fd) if name.startswith('step-'))
    require(len(names) <= 64, 'upgrade-step-limit')
    binding = previous = retained_digest(request); steps = []
    for index, name in enumerate(names):
        require(name == 'step-%04d.json' % index, 'upgrade-step-sequence')
        row = private_json(retention.path/name, 65536)
        require(has_fields(row, {'schema', 'request_sha256', 'previous_sha256',
                'phase', 'candidate_access', 'installed_state', 'attempt', 'next_action', 'baseline_sha256'})
                and type(row['schema']) is int and row['schema'] == 1
                and row['request_sha256'] == binding and row['previous_sha256'] == previous
                and row['phase'] in UPGRADE_PHASES
                and row['candidate_access'] in ('none', 'possible', 'unknown')
                and type(row['attempt']) is str and re.fullmatch(r'attempt-[0-9a-f]{32}', row['attempt']),
                'upgrade-step-binding')
        require((index == 0) == (row['phase'] == 'prepare'), 'upgrade-missing-prepare')
        require(valid_step(row), 'upgrade-step-binding')
        identifier(row['baseline_sha256'], 64)
        require(not steps or row['baseline_sha256'] == steps[0]['baseline_sha256'], 'upgrade-baseline-changed')
        if any(item['candidate_access'] != 'none' for item in steps):
            require(row['candidate_access'] != 'none' and row['phase'] != 'publish', 'upgrade-exposure-regression')
        previous = retained_digest(row); steps.append(row)
    return steps


def upgrade_unclosed_attempts(retention, steps):
    """Only a committed step closes an attempt."""
    names = {name for name in os.listdir(retention.fd) if name.startswith('attempt-')}
    require(len(names) <= 128, 'upgrade-attempt-limit')
    referenced = [row['attempt'] for row in steps]
    require(len(set(referenced)) == len(referenced) and set(referenced) <= names, 'upgrade-attempt-reference')
    for name in names:
        require(re.fullmatch(r'attempt-[0-9a-f]{32}', name), 'upgrade-attempt-name')
        info = os.stat(name, dir_fd=retention.fd, follow_symlinks=False)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o700, 'upgrade-attempt-binding')
    return sorted(names - set(referenced))


def completed_stages(row):
    return [entry for entry in row['entries'] if entry['status'] == 'recognized-completed-create']


def upgrade_root_coverage(report, request, baseline=None):
    require(report.get('request_binding') == retained_digest(request) and complete_roots(report, request['roots'])
            and report.get('cleanup_complete') is True
            and len(report.get('roots', [])) == len(request['roots']), 'upgrade-root-coverage')
    require(all(report.get(key) == request.get(key) for key in REPORT_CONTEXT), 'upgrade-report-context')
    for index, (item, row) in enumerate(zip(request['roots'], report['roots'])):
        require(complete_root(row, item), 'upgrade-root-blocked')
        if baseline is not None:
            old = baseline['roots'][index]
            require(row.get('physical_identity') == old.get('physical_identity')
                    and row.get('status') == old.get('status'), 'upgrade-root-identity-changed')
            require(completed_stages(row) == completed_stages(old), 'upgrade-stage-set-changed')


def upgrade_recovery(session, installed, steps, *, runtime_available, unclosed_attempts=(), original_window=True):
    """Software repair selection never grants store access or infers absent exposure."""
    history = session['history']
    exposure = 'unknown'
    if (history['candidate_access'] == 'none' and history['continuous_downtime'] is True
            and history['last_installed'] == session['old']['artifact']['id'] and original_window):
        exposure = 'none'
    if (any(row['candidate_access'] != 'none' for row in steps) or installed == 'candidate'
            or history['last_installed'] == session['candidate']['artifact']['id']):
        exposure = 'possible'
    if unclosed_attempts or history['last_installed'] is None or history['candidate_access'] == 'unknown':
        exposure = 'unknown'
    if installed in ('foreign', 'unresolved'):
        action = 'stop-preserve-all'
    elif not runtime_available:
        action = 'native-static-exact-candidate-repair-only'
    else:
        action = repair_action(installed, exposure)
    return dict(candidate_access=exposure, next_action=action, store_access_eligible=False)


def staged_publication(steps):
    published = seen_candidate = False
    for row in steps:
        if row['candidate_access'] == 'unknown':
            return False
        if row['installed_state'] == 'candidate':
            seen_candidate = True
        elif seen_candidate:
            return False
        elif row['phase'] == 'publish':
            published = row['candidate_access'] == 'possible'
    return published


def upgrade_acquisition(phase, explicit, candidate_path, session, retention):
    import uuid
    require(phase in UPGRADE_PHASES, 'upgrade-phase')
    old, candidate, history = session['old'], session['candidate'], session['history']
    try:
        fcntl.flock(retention.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Refusal('upgrade-transaction-busy', retention.path) from None
    current = upgrade_request(explicit, session)
    output_scope(retention, current, candidate_path)
    retention.safe_for_failures = phase == 'prepare'
    if phase == 'prepare':
        require(not os.listdir(retention.fd), 'retention-not-empty')
        require(history == dict(request_sha256=None, previous_step_sha256=None,
            last_installed=old['artifact']['id'], candidate_access='none', continuous_downtime=True),
            'upgrade-prepare-history')
        request = current
        retention.write('request.json', json_bytes(request))
        retention.write('authorization.json', json_bytes(session))
        steps = []; baseline = None; unclosed_attempts = []
    else:
        request = private_json(retention.path/'request.json', LIMITS['output'])
        require(history['request_sha256'] == retained_digest(request), 'upgrade-original-request-binding')
        require(request.get('authority') == upgrade_binding(session), 'upgrade-authority-changed')
        output_scope(retention, request, candidate_path)
        require(all(current[key] == request[key] for key in ('roots', 'root_contract', 'environment')), 'upgrade-current-root-scope-changed')
        steps = upgrade_steps(retention, request)
        require(bool(steps), 'upgrade-prepare-incomplete')
        require(history['previous_step_sha256'] == retained_digest(steps[-1]), 'upgrade-journal-history-binding')
        baseline = private_json(retention.path/'baseline.json', LIMITS['output'])
        upgrade_root_coverage(baseline, request)
        require(retained_digest(baseline) == steps[0]['baseline_sha256'], 'upgrade-baseline-binding')
        unclosed_attempts = upgrade_unclosed_attempts(retention, steps)
    binding = retained_digest(request)
    require(len(steps) < 64, 'upgrade-step-limit')
    attempt_name = 'attempt-'+uuid.uuid4().hex
    os.mkdir(attempt_name, 0o700, dir_fd=retention.fd); os.fsync(retention.fd)
    attempt = Retention(retention.path/attempt_name)
    primary = None
    try:
        attempt.safe_for_failures = True
        attempt.write('authorization.json', json_bytes(session))
        require(sha256(retained_read(Path(__file__), OBSERVER_LIMIT, private=True))
                == session['controller']['observer_sha256'], 'upgrade-external-controller-digest')
        for role in ('old', 'candidate'):
            archive = session[role]['archive']
            require(sha256(retained_read(archive['path'], 512*1024*1024, private=True))
                    == archive['sha256'], 'upgrade-archive-digest')
        data, observer, _ = admit_upgrade_app(candidate_path, candidate, attempt, 'candidate')
        upgrade_pair(session, data, observer)
        installed_errors = []
        installed = upgrade_installed_state(session, installed_errors)
        if installed not in ('old', 'candidate'):
            error = Refusal('upgrade-fixed-runtime-unavailable-use-native-static-recovery')
            error.observations = dict(installed_state=installed, errors=installed_errors)
            raise error
        release = session[installed]
        require(session['runtime_artifact_id'] == release['artifact']['id'], 'upgrade-installed-runtime-pairing')
        if phase == 'prepare': require(installed == 'old', 'upgrade-predecessor-not-installed')
        if phase == 'publish': require(installed == 'old', 'upgrade-publication-already-exposed-or-uncertain')
        if phase == 'verify': require(installed == 'candidate', 'upgrade-candidate-not-installed')
        _, _, fixed = admit_upgrade_app(APP, release, attempt, 'installed', allow_legacy_build=installed == 'old')
        actual_runtime(release['runtime'])
        leaf_data = read_app_member(Path(candidate_path), RESOURCE_ROLES['native'], 8*1024*1024)
        attempt.write('stallionfs-maintenance', leaf_data, 0o700)
        fresh = copy.deepcopy(request)
        fresh['cooperation'] = session['cooperation']; fresh['acquisition']['acquired_ns'] = time.time_ns()
        activity = acquire_native(attempt, attempt.path/'stallionfs-maintenance',
                                  upgrade_authority(session, 'candidate'), fresh)
        attempt.write('activity.json', json_bytes(activity))
        observed = copy.deepcopy(request); observed['activity'] = activity
        with collection_validators(release, attempt, fresh) as validators:
            predecessor = None
            def stage_versions():
                nonlocal predecessor
                if predecessor is None:
                    name = 'predecessor-extension.plist'
                    path = retention.path/steps[0]['attempt']/name if steps else Path(APP)/EXTENSION_INFO
                    data = retained_read(path, RESOURCE_LIMIT, private=bool(steps), app_member=not steps)
                    expected = fixed['build']['bundle_version'] if installed == 'old' else baseline['predecessor_bundle_version']
                    versions = predecessor_versions(old, data, expected, path)
                    if not steps:
                        attempt.write(name, data)
                    validators.admit_writer()
                    predecessor = versions
                return predecessor

            report = observe(observed, validators=validators, stage_versions=stage_versions)
            if predecessor:
                report['predecessor_bundle_version'] = predecessor[0]
        report['request_binding'] = binding
        attempt.write('observation.json', serialize(report))
        try:
            upgrade_root_coverage(report, request, baseline)
        except Refusal as error:
            error.observations = {key: report.get(key) for key in
                ('status', 'complete', 'declaration_complete', 'blockers', 'cleanup_complete')}
            error.observations['roots'] = [{key: row.get(key) for key in
                ('input', 'status', 'complete', 'physical_identity', 'blockers', 'omitted')}
                for row in report.get('roots', [])]
            raise
        same_window = (session['cooperation'] == request['cooperation']
                       and history['continuous_downtime'] is True)
        policy = upgrade_recovery(session, installed, steps, runtime_available=True,
                                  unclosed_attempts=unclosed_attempts, original_window=same_window)
        exposure = policy['candidate_access']
        action = policy['next_action']
        require(action != 'stop-preserve-all', 'upgrade-history-unresolved')
        if phase == 'prepare':
            action = PREPARED; exposure = 'none'
        elif predecessor and phase in ('verify', 'resume') and installed == 'candidate':
            certain = (staged_publication(steps) and same_window and not unclosed_attempts
                       and history['candidate_access'] == 'possible'
                       and history['last_installed'] == candidate['artifact']['id'])
            if not certain:
                require(phase == 'resume', 'upgrade-stage-history')
                action, exposure = SOFTWARE_ONLY, 'unknown'
        elif phase in ('publish', 'rollback'):
            require(installed == 'old' and exposure == 'none' and same_window
                    and history['last_installed'] == old['artifact']['id'],
                    'upgrade-predecessor-rollback-refused' if phase == 'rollback' else 'upgrade-publication-already-exposed-or-uncertain')
            if phase == 'publish':
                action, exposure = PUBLISH, 'possible'
            else:
                action = KEEP_OLD
        elif predecessor and (not same_window or history['last_installed'] != old['artifact']['id']
                              or history['candidate_access'] != exposure):
            action, exposure = REPAIR, 'unknown'
        final_errors = []
        final_state = upgrade_installed_state(session, final_errors)
        if final_state != installed:
            error = Refusal('upgrade-installed-state-changed')
            error.observations = dict(expected_state=installed, observed_state=final_state, errors=final_errors)
            raise error
        require(app_inventory(candidate_path) == candidate['inventory'], 'upgrade-candidate-changed')
        if phase == 'prepare': retention.write('baseline.json', json_bytes(report))
        step = dict(schema=1, request_sha256=binding,
            previous_sha256=retained_digest(steps[-1]) if steps else binding, phase=phase,
            candidate_access=exposure, installed_state=installed, attempt=attempt_name, next_action=action,
            baseline_sha256=retained_digest(report if phase == 'prepare' else baseline))
        # Commit exposure before handoff.
        attempt.close()
        retention.write('step-%04d.json' % len(steps), json_bytes(step))
        return dict(status='manual-step-ready', exit_code=0, request_sha256=binding, step_sha256=retained_digest(step),
                    candidate_access=exposure, next_action=action, store_access_eligible=False,
                    maintenance_clearance=False, retained=str(retention.path), cleanup_complete=True)
    except BaseException as error:
        primary = error
        raise
    finally:
        try: attempt.close()
        except BaseException as error:
            if primary is None: raise
            primary.cleanup_failures = merge_cleanup(cleanup_log(primary), cleanup_log(error))


@contextlib.contextmanager
def collection_validators(release, retention, request):
    with installed_validators(release) as validators:
        attempted = False
        snapshot = None
        def attachments():
            nonlocal attempted, snapshot
            if not attempted:
                attempted = True
                snapshot = acquire_attachments(retention, request)
            require(snapshot is not None, 'image-inventory-unavailable')
            return snapshot
        if validators is not None:
            validators.attachments = attachments
        yield validators


def observe_same_artifact(request, release, retention):
    with contextlib.ExitStack() as stack:
        attempted = False
        validators = None
        def load():
            nonlocal attempted, validators
            if not attempted:
                attempted = True
                admit_upgrade_app(APP, release, retention, 'installed', same_artifact=True)
                validators = stack.enter_context(collection_validators(release, retention, request))
            return validators
        return observe(request, load_validators=load)


def acquisition(operation, explicit, authorization, retention):
    """Installed-runtime entry: static admission precedes stores; all effects are external."""
    request = original_request(operation, explicit, authorization)
    output_scope(retention, request)
    retention.write('request.json', json_bytes(request))
    retention.write('authorization.json', json_bytes(authorization))
    require(len(request['roots']) <= LIMITS['roots'], 'request-root-budget')
    artifact = authorization['artifact']
    require(sha256(retained_read(Path(__file__), OBSERVER_LIMIT, private=True))
            == artifact['observer_sha256'], 'external-observer-digest')
    runtime = actual_runtime(authorization['runtime'])
    before = app_inventory(APP)
    installed_id = digest(before)
    require(before == authorization['inventory'] and installed_id == digest(authorization['inventory']),
            'installed-inventory-mismatch')
    app = Path(APP)
    publisher = authorization['publisher']
    for name, identity in FIXED_SIGNERS.items():
        label = 'app-signature' if name == '.' else 'role-'+str(len(os.listdir(retention.fd)))
        static_signature(app/name, publisher_requirement(identity, publisher), retention, label)
    static_signature(app/'Contents/Resources/Runtime/CPython/bin/python3.13', team_requirement(publisher),
                     retention, 'role-'+str(len(os.listdir(retention.fd))))
    for name in ('descriptor', 'observer', 'compatibility'):
        admitted_role(app, artifact, name, 'installed-role-digest')
    leaf_data = admitted_role(app, artifact, 'native', 'installed-role-digest')
    retention.write('stallionfs-maintenance', leaf_data, 0o700)
    activity = acquire_native(retention, retention.path/'stallionfs-maintenance', authorization, request)
    request['activity'] = activity
    retention.write('activity.json', json_bytes(activity))
    plan = software_plan(authorization, activity, 'intact-exact', request_retained=True,
                         leaf_available=True, installed_id=installed_id)
    if not _UNRESOLVED_TOOLS and plan.get('software_only_eligible') is True and plan['store_blockers'] == []:
        report = observe_same_artifact(request, authorization, retention)
    else:
        report = observe(request)
    retention.cleanup_failures.extend(report.get('cleanup_failures', []))
    if _UNRESOLVED_TOOLS:
        record_tool_cleanup(report)
        plan['software_blockers'].append('owned-helper-cleanup-unresolved')
        plan.update(software_only_eligible=False, next_action='stop-preserve-all')
    blockers = plan['software_blockers'] + plan['store_blockers']
    if blockers:
        report['blockers'].extend(dict(code=code) for code in blockers)
        report.update(status='blocked', exit_code=1)
    report.update(acquired_runtime=runtime, original_request_sha256=sha256(
        retained_read(retention.path/'request.json', LIMITS['output'], private=True)),
        native_evidence='native/native.json', maintenance_clearance=False,
        software_plan=plan)
    require(app_inventory(APP) == before, 'installed-app-changed-during-observation')
    retention.write('observation.json', serialize(report))
    return report


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Observe maintenance state')
    parser.add_argument('operation', choices=('remove','reinstall','restore','upgrade'))
    parser.add_argument('--phase', choices=UPGRADE_PHASES)
    parser.add_argument('--candidate-app', help='Statically admitted candidate; never launched for admission')
    parser.add_argument('--root', action='append', default=[])
    parser.add_argument('--authorization', required=True)
    parser.add_argument('--authorization-sha256', required=True)
    parser.add_argument('--publisher', required=True)
    parser.add_argument('--retain', required=True, help='Existing private external 0700 directory')
    args = parser.parse_args(argv)
    if args.operation == 'upgrade':
        if args.phase is None or args.candidate_app is None:
            parser.error('upgrade requires --phase and --candidate-app')
    elif args.phase is not None or args.candidate_app is not None:
        parser.error('--phase and --candidate-app require upgrade')
    retention = None; primary = None; pending = False; result = {}
    try:
        validator = validate_upgrade_authorization if args.operation == 'upgrade' else validate_authorization
        authority = validator(retained_read(args.authorization,4*1024*1024,private=True),
                              args.authorization_sha256,args.publisher)
        retention = Retention(args.retain)
        if args.operation == 'upgrade':
            result = upgrade_acquisition(args.phase,args.root,args.candidate_app,authority,retention)
        else:
            require(not list(os.listdir(retention.fd)), 'retention-not-empty')
            report = acquisition(args.operation,args.root,authority,retention)
            result = dict(status=report['status'],exit_code=report['exit_code'],
                      maintenance_clearance=False,retained=str(retention.path),
                      cleanup_complete=report.get('cleanup_complete', True),
                      cleanup_failures=report.get('cleanup_failures', []))
    except (OSError,ValueError,KeyError,TypeError) as error:
        primary = error
        result = dict(status='blocked',exit_code=1,maintenance_clearance=False,error=diagnostic(error,'maintenance'))
        record_cleanup(result, primary, retention)
        if retention is not None and retention.safe_for_failures:
            try: retention.write('failure.json',json_bytes(result))
            except (OSError,ValueError) as failure:
                result['failure_retention_error'] = diagnostic(failure, 'failure.json')
            except BaseException as failure:
                failure.primary_error = primary
                primary = failure; pending = True
                raise
    except BaseException as error:
        primary = error; pending = True
        raise
    finally:
        if retention is not None:
            try: retention.close()
            except BaseException as error:
                if not isinstance(error, (OSError, ValueError)) and not pending:
                    if primary is not None: error.primary_error = primary
                    error.cleanup_failures = merge_cleanup(cleanup_log(error),
                        result.get('cleanup_failures', []), cleanup_log(primary), cleanup_log(retention))
                    raise
                if primary is not None:
                    primary.cleanup_failures = merge_cleanup(cleanup_log(primary), cleanup_log(error))
                result.update(status='blocked', exit_code=1, maintenance_clearance=False)
                if 'error' not in result: result['error'] = diagnostic(error, 'retention-close')
                else: result['retention_close_error'] = diagnostic(error, 'retention-close')
                result['cleanup_complete'] = False
    record_cleanup(result, primary, retention)
    result.setdefault('cleanup_complete', True)
    if result.get('exit_code') != 0:
        result.pop('next_action', None)
    print(json.dumps(result,sort_keys=True))
    return result['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
