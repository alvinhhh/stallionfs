"""Assemble a fresh unsigned FSKit app from the two explicit build products."""
import argparse
import ast
import base64
import csv
from contextlib import nullcontext
import copy
import io
import importlib.util
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import stat
import subprocess
import tarfile
import tempfile
import unicodedata
import uuid
import zipfile


PACKAGE_VERSION = '0.7.0'


def read_executable(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111:
            raise ValueError('Input must be a regular executable: ' + str(path))
        if not 0 < before.st_size <= 64 * 1024 * 1024:
            raise ValueError('Executable exceeds package size limit')
        data = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
        stable = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_size',
                  'st_mtime_ns', 'st_ctime_ns')
        if len(data) != before.st_size or any(getattr(before, name) != getattr(after, name)
                                             for name in stable):
            raise ValueError('Executable changed while reading')
        return data


def write_new(path, data, mode):
    with path.open('xb') as stream:
        if stream.write(data) != len(data):
            raise OSError('Short package write')
    path.chmod(mode)
    if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(data).digest():
        raise OSError('Package copy mismatch')


PROFILE_SYMBOLS = {'_stallionfs_factory_read_only_v1': 'read-only',
                   '_stallionfs_factory_contextual_writes_v1': 'contextual-writes'}
PROFILE_OUTPUT_LIMIT = 1024 * 1024
PROFILE_PREVIEW_LIMIT = 160


def _tool_output(argv, directory):
    # Keep tool output off pipes and bound the accepted complete response.
    with tempfile.TemporaryFile(dir=directory) as output:
        # Only lipo's stdout is an architecture inventory.
        split_lipo = argv[:2] == ['/usr/bin/lipo', '-archs']
        errors = tempfile.TemporaryFile(dir=directory) if split_lipo else nullcontext(output)
        with errors as stderr:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=stderr, timeout=30, check=False)
            output.seek(0)
            data = output.read(PROFILE_OUTPUT_LIMIT + 1)
            diagnostics = b''
            if split_lipo:
                stderr.seek(0)
                diagnostics = stderr.read(max(PROFILE_PREVIEW_LIMIT, PROFILE_OUTPUT_LIMIT + 1 - len(data)))
    oversized = len(data) + len(diagnostics) > PROFILE_OUTPUT_LIMIT
    if result.returncode != 0 or oversized:
        if split_lipo:
            limit_note = ', exceeded output limit' if oversized else ''
            raise ValueError(f'lipo -archs failed (exit {result.returncode}{limit_note}). '
                             f'Stdout starts {data[:PROFILE_PREVIEW_LIMIT]!r}. '
                             f'Stderr starts {diagnostics[:PROFILE_PREVIEW_LIMIT]!r}.')
        raise ValueError('Artifact inspection failed or exceeded its output limit')
    try:
        return data.decode('utf-8', errors='strict')
    except UnicodeError as error:
        if split_lipo:
            raise ValueError(f'Invalid lipo -archs stdout encoding. '
                             f'Stdout starts {data[:PROFILE_PREVIEW_LIMIT]!r}.') from error
        raise ValueError('Invalid artifact inspection output') from error


def _architectures(executable, directory, *, member=None):
    subject = (executable.name if member is None else member)[:PROFILE_PREVIEW_LIMIT]
    try:
        stdout = _tool_output(['/usr/bin/lipo', '-archs', str(executable)], directory)
    except ValueError as error:
        raise ValueError(f'Could not inspect architecture for {subject!a}. {error}') from error
    architectures = stdout.split()
    if (not architectures or len(architectures) != len(set(architectures))
            or any(arch not in ('arm64', 'arm64e', 'x86_64') for arch in architectures)):
        raise ValueError(f'Missing or unsupported executable architecture inventory for {subject!a}. '
                         f'Stdout starts {stdout[:PROFILE_PREVIEW_LIMIT]!a}.')
    return architectures


def _factory_profile(executable, extension, architectures, directory, requested):
    policies = []
    for architecture in architectures:
        symbols = _tool_output(['/usr/bin/nm', '-arch', architecture, '-g', '-U', '-j',
                                str(executable)], directory).splitlines()
        markers = [symbol for symbol in symbols if symbol in PROFILE_SYMBOLS]
        if len(markers) != 1:
            raise ValueError('Missing, stripped or contradictory compiled factory profile')
        policies.append(PROFILE_SYMBOLS[markers[0]])
    if len(set(policies)) != 1:
        raise ValueError('Executable architectures disagree on factory policy')
    policy = policies[0]
    if requested is not None and requested != policy:
        raise ValueError('Requested access policy differs from compiled factory')
    return {'schema': 1, 'policy': policy, 'architectures': architectures,
            'pre_sign_sha256': hashlib.sha256(extension).hexdigest()}


def compiled_factory_profile(extension, requested=None):
    """Inspect exact input bytes without execution; preserve the factory schema.

    Signing may change executable bytes later. This pre-sign digest identifies
    build input only; the eventual bundle signature seals code and declaration.
    """
    with tempfile.TemporaryDirectory(prefix='stallionfs-package-') as temporary:
        directory = Path(temporary)
        executable = directory / 'extension'
        write_new(executable, extension, 0o700)
        result = _factory_profile(executable, extension, _architectures(executable, directory),
                                  directory, requested)
        if read_executable(executable) != extension:
            raise ValueError('Executable changed during compiled factory inspection')
        return result


def _version(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,2}', value):
        raise ValueError('OS versions must contain one to three numeric components')
    parts = tuple(int(part) for part in value.split('.'))
    return parts + (0,) * (3 - len(parts))


def _deployment_target(text, architecture):
    # otool emits numbered load-command blocks. Nested linker "version" is not minos.
    blocks = re.split(r'^Load command [0-9]+\s*$', text, flags=re.MULTILINE)[1:]
    commands = []
    for block in blocks:
        names = re.findall(r'^\s*cmd(?:[ \t]+([^\n]*?))?[ \t]*$', block, flags=re.MULTILINE)
        if any((name.split() or [''])[0] in ('LC_BUILD_VERSION', 'LC_VERSION_MIN_MACOSX',
                        'LC_VERSION_MIN_IPHONEOS', 'LC_VERSION_MIN_TVOS',
                        'LC_VERSION_MIN_WATCHOS') for name in names):
            if names != ['LC_BUILD_VERSION']:
                raise ValueError('Unsupported or ambiguous deployment load command')
            commands.append(block)
    if len(commands) != 1:
        raise ValueError('Expected one LC_BUILD_VERSION deployment load command per slice')
    fields = {}
    for field in ('platform', 'minos', 'sdk'):
        values = re.findall(r'^[ \t]*' + field + r'(?:[ \t]+([^\n]*?))?[ \t]*$', commands[0], flags=re.MULTILINE)
        if len(values) != 1:
            raise ValueError('Missing or duplicate deployment field: ' + field)
        fields[field] = values[0]
    if fields['platform'] != '1':
        raise ValueError('Executable slice must target macOS platform 1')
    if _version(fields['sdk']) < _version(fields['minos']):
        raise ValueError('Executable SDK is below its deployment minimum')
    return {'architecture': architecture, 'platform': 'macos',
            'minimum_os': fields['minos'], 'sdk': fields['sdk']}


def inspect_package_artifacts(host, extension, host_floor, module_floor, requested=None, *, runtime_native=None):
    """Check matching inventories and each slice against its containing plist floor."""
    floors = (_version(host_floor), _version(module_floor))
    if floors[0] < floors[1]:
        raise ValueError('Host declared minimum is below the module declared minimum')
    with tempfile.TemporaryDirectory(prefix='stallionfs-package-') as temporary:
        directory = Path(temporary)
        paths = (directory / 'host', directory / 'extension')
        inputs = list(zip(paths, (host, extension)))
        for path, data in inputs:
            write_new(path, data, 0o700)
        inventories = [_architectures(path, directory) for path in paths]
        if set(inventories[0]) != set(inventories[1]):
            raise ValueError('Host and module architecture inventories differ')
        if runtime_native is not None and 'arm64' not in inventories[0]:
            raise ValueError('Bundled runtime requires arm64 host and module slices')
        factory = _factory_profile(paths[1], extension, inventories[1], directory, requested)
        targets = []
        for path, architectures, floor in zip(paths, inventories, floors):
            slices = []
            for architecture in sorted(architectures):
                target = _deployment_target(_tool_output(
                    ['/usr/bin/otool', '-arch', architecture, '-l', str(path)], directory), architecture)
                if _version(target['minimum_os']) > floor:
                    raise ValueError('Executable deployment minimum exceeds its declared plist minimum')
                slices.append(target)
            targets.append(slices)
        if runtime_native is not None:
            maintenance = directory / 'maintenance'
            write_new(maintenance, runtime_native, 0o700)
            if 'arm64' not in _architectures(maintenance, directory):
                raise ValueError('Bundled runtime requires an arm64 maintenance slice')
            target = _deployment_target(_tool_output(
                ['/usr/bin/otool', '-arch', 'arm64', '-l', str(maintenance)], directory), 'arm64')
            if _version(target['minimum_os']) > floors[0]:
                raise ValueError('Maintenance deployment minimum exceeds the app minimum')
            inputs.append((maintenance, runtime_native))
        for path, data in inputs:
            if read_executable(path) != data:
                raise ValueError('Executable changed during package inspection')
        return factory, targets


def _load_templates(hosted_sources=None):
    templates = Path(__file__).resolve().parents[1] / 'filesystem/fskit'
    if hosted_sources is not None:
        return [plistlib.loads(_runtime_read(templates / name, hosted_sources[name]))
                for name in ('Host.Info.plist', 'Module.Info.plist')]
    return [plistlib.loads((templates / name).read_bytes())
            for name in ('Host.Info.plist', 'Module.Info.plist')]


def _manifest_location(path, output):
    if path is None:
        return None
    if path.suffix != '.json' or path.parent.resolve(strict=True) != output.parent:
        raise ValueError('Manifest must be a fresh .json sibling of the output app')
    location = output.parent / path.name
    if os.path.lexists(location):
        raise ValueError('Manifest must not already exist')
    return location


def _reserve_manifest(location):
    parent = os.open(location.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        descriptor = os.open(location.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=parent)
    except BaseException:
        os.close(parent)
        raise
    return parent, descriptor


def _manifest_identity(parent, descriptor, name):
    opened = os.fstat(descriptor)
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
            or stat.S_IMODE(opened.st_mode) != 0o600
            or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
        raise OSError('Reserved manifest was replaced, unlinked or is not a private single-link file')


def _write_manifest(parent, descriptor, location, value):
    _manifest_identity(parent, descriptor, location.name)
    data = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode('utf-8')
    if os.write(descriptor, data) != len(data):
        raise OSError('Short manifest write')
    os.fsync(descriptor)
    os.lseek(descriptor, 0, os.SEEK_SET)
    if os.read(descriptor, len(data) + 1) != data:
        raise OSError('Manifest copy mismatch')
    _manifest_identity(parent, descriptor, location.name)


def _candidate_manifest(args, values, targets, factory, files, output):
    hashes = []
    for path, data, _ in files:
        staged = path.read_bytes()
        if staged != data:
            raise OSError('Package copy mismatch before manifest')
        hashes.append({'path': str(path.relative_to(output)),
                       'sha256': hashlib.sha256(staged).hexdigest()})
    artifacts = []
    for value, slices, executable in zip(values, targets, (files[2], files[3])):
        artifacts.append({'bundle_id': value['CFBundleIdentifier'],
                          'declared_minimum_os': value['LSMinimumSystemVersion'],
                          'pre_sign_input_sha256': hashlib.sha256(executable[1]).hexdigest(),
                          'slices': slices})
    return {'schema': 1, 'kind': 'fskit-unsigned-assembly-candidate',
            'assembly': 'no-signing-performed', 'package_profile': args.profile,
            'bundle_version': args.bundle_version,
            'filesystem_short_name': values[1]['EXAppExtensionAttributes']['FSShortName'],
            'controller_protocol': values[0]['StallionFSControllerProtocol'],
            'factory_policy': factory['policy'], 'architectures': sorted(factory['architectures']),
            'host': artifacts[0], 'module': artifacts[1],
            'pre_sign_package_files': hashes}


RUNTIME_NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC
RUNTIME_MAX_FILES, RUNTIME_MAX_FILE, RUNTIME_MAX_TOTAL = 5000, 128 * 1024**2, 512 * 1024**2
HOSTED_PROVENANCE_MAX_BYTES = 1024**2
HOSTED_COMPONENT_PATHS = (
    'StallionFS.app/Contents/MacOS/StallionFS',
    'StallionFS.app/Contents/Extensions/StallionFS.appex/Contents/MacOS/StallionFS',
    'StallionFS.app/Contents/Resources/Maintenance/stallionfs-maintenance',
    f'stallionfs-{PACKAGE_VERSION}-cp313-cp313-macosx_15_0_arm64.whl',
)
HOSTED_SOURCE_FILES = ('Host.Info.plist', 'Module.Info.plist', 'maintenance_native.c',
                       'maintenance_observer.py', 'stallionfs-python.sh')


def _runtime_require(ok, message):
    if not ok:
        raise ValueError(message)


def _runtime_sha(data):
    return hashlib.sha256(data).hexdigest()


def _runtime_relative(name):
    _runtime_require(isinstance(name, str) and 0 < len(name) < 1024 and '\x00' not in name and '\\' not in name,
            'Invalid relative pathname')
    path = PurePosixPath(name)
    _runtime_require(not path.is_absolute() and path.as_posix() == name and '..' not in path.parts and name != '.',
            'Unsafe relative pathname: ' + name)
    return name


def _runtime_directory(path):
    path = Path(path)
    _runtime_require(path.is_absolute() and '..' not in path.parts, 'Absolute ordinary directory required')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | RUNTIME_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | RUNTIME_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
        _runtime_require(os.fstat(fd).st_uid == os.getuid(), 'Directory ownership changed')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _runtime_subdir(root, name, create=False, mode=0o755):
    fd = os.dup(root)
    try:
        for part in _runtime_relative(name).split('/'):
            made = False
            if create:
                try:
                    os.mkdir(part, mode, dir_fd=fd)
                    made = True
                except FileExistsError:
                    pass
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | RUNTIME_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
            _runtime_require(os.fstat(fd).st_uid == os.getuid(), 'Subdirectory ownership changed')
            if made:
                os.fchmod(fd, mode)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _runtime_identity(info):
    return tuple(getattr(info, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def _runtime_read_at(root, name, *, max_bytes=RUNTIME_MAX_FILE, size_message=None):
    parts = _runtime_relative(name).split('/')
    parent = _runtime_subdir(root, '/'.join(parts[:-1])) if len(parts) > 1 else os.dup(root)
    try:
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | RUNTIME_NOFOLLOW, dir_fd=parent)
        try:
            before = os.fstat(fd)
            input_error = 'Nonordinary, hardlinked or oversized input'
            _runtime_require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, input_error)
            _runtime_require(before.st_size <= max_bytes, size_message or input_error)
            _runtime_require(before.st_uid == os.getuid() and not stat.S_IMODE(before.st_mode) & 0o7022,
                             'Unsafe input ownership or permissions')
            with os.fdopen(os.dup(fd), 'rb') as stream:
                data = stream.read(before.st_size + 1)
            _runtime_require(len(data) == before.st_size and _runtime_identity(before) == _runtime_identity(os.fstat(fd))
                    and _runtime_identity(before) == _runtime_identity(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)),
                    'Input changed during read')
            return data
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _runtime_read(path, expected=None, *, max_bytes=RUNTIME_MAX_FILE, size_message=None):
    path = Path(path)
    parent = _runtime_directory(path.parent)
    try:
        data = _runtime_read_at(parent, path.name, max_bytes=max_bytes, size_message=size_message)
    finally:
        os.close(parent)
    _runtime_require(expected is None or _runtime_sha(data) == expected, 'Input digest mismatch: ' + str(path))
    return data


def _runtime_write_at(root, name, data, mode=0o644):
    parts = _runtime_relative(name).split('/')
    parent = _runtime_subdir(root, '/'.join(parts[:-1]), True) if len(parts) > 1 else os.dup(root)
    try:
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | RUNTIME_NOFOLLOW, mode, dir_fd=parent)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(os.dup(fd), 'wb') as stream:
                _runtime_require(stream.write(data) == len(data), 'Short copy write')
                stream.flush()
            _runtime_require(os.fstat(fd).st_nlink == 1, 'Output hardlink substitution')
        finally:
            os.close(fd)
        _runtime_require(_runtime_read_at(root, name) == data, 'Copy readback mismatch')
    finally:
        os.close(parent)


def _runtime_validate_links(rows):
    table = {r['path']: r for r in rows}
    def resolve(name):
        pending, resolved, seen, expansions = _runtime_relative(name).split('/'), [], set(), 0
        while pending:
            part = pending.pop(0)
            if part in ('', '.'):
                continue
            if part == '..':
                _runtime_require(resolved, 'Link escapes tree root')
                resolved.pop()
                continue
            prefix = '/'.join([*resolved, part])
            _runtime_require(prefix in table, 'Missing link target')
            row = table[prefix]
            if row['type'] == 'symlink':
                state = (prefix, tuple(pending), tuple(resolved))
                expansions += 1
                _runtime_require(state not in seen and expansions <= 64 and not row['link'].startswith('/') and '\\' not in row['link']
                        and '\x00' not in row['link'], 'Escaping/cyclic link')
                seen.add(state)
                _runtime_require(0 < len(row['link']) < 1024, 'Link text limit')
                pending = row['link'].split('/') + pending
            else:
                _runtime_require(not pending or row['type'] == 'dir', 'Nondirectory link ancestor')
                resolved.append(part)
    for row in rows:
        if row['type'] == 'symlink':
            resolve(row['path'])


def _runtime_inventory(root, descriptor=None):
    fd = _runtime_directory(root) if descriptor is None else os.dup(descriptor)
    rows, folded, total = [], set(), 0
    def walk(current, prefix=''):
        nonlocal total
        for name in sorted(os.listdir(current)):
            path = _runtime_relative(prefix + name)
            key = unicodedata.normalize('NFC', path).casefold()
            _runtime_require(key not in folded and len(rows) < RUNTIME_MAX_FILES, 'Duplicate/colliding or excessive tree members')
            folded.add(key)
            info = os.stat(name, dir_fd=current, follow_symlinks=False)
            mode = stat.S_IMODE(info.st_mode)
            _runtime_require(info.st_uid == os.getuid(), 'Input member ownership differs')
            _runtime_require(stat.S_ISLNK(info.st_mode) or not mode & 0o7022, 'Unsafe input mode')
            row = {'path': path, 'mode': oct(mode)}
            if stat.S_ISDIR(info.st_mode):
                row.update(type='dir', size=0)
                rows.append(row)
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | RUNTIME_NOFOLLOW, dir_fd=current)
                try:
                    _runtime_require(_runtime_identity(info) == _runtime_identity(os.fstat(child)), 'Directory substituted')
                    walk(child, path + '/')
                finally:
                    os.close(child)
            elif stat.S_ISREG(info.st_mode):
                data = _runtime_read_at(fd, path)
                total += len(data)
                _runtime_require(total <= RUNTIME_MAX_TOTAL, 'Tree byte limit')
                row.update(type='file', size=len(data), sha256=_runtime_sha(data))
                rows.append(row)
            elif stat.S_ISLNK(info.st_mode):
                text = os.readlink(name, dir_fd=current)
                _runtime_require(0 < len(text) < 1024, 'Link text limit')
                row.update(type='symlink', size=len(os.fsencode(text)), link=text)
                rows.append(row)
            else:
                raise ValueError('Special input member')
        _runtime_require(len(rows) <= RUNTIME_MAX_FILES, 'Tree count limit')
    try:
        walk(fd)
        _runtime_validate_links(rows)
        return sorted(rows, key=lambda row: row['path'])
    finally:
        os.close(fd)


def _runtime_copy_tree(source, rows, target, prefix):
    _runtime_require(_runtime_inventory(source) == sorted(rows, key=lambda r: r['path']), 'Input tree mismatch')
    fd = _runtime_directory(source)
    placed = []
    try:
        for row in rows:
            path = _runtime_relative(prefix + '/' + row['path'])
            if row['type'] == 'dir':
                child = _runtime_subdir(target, path, True)
                os.close(child)
                placed.append(dict(row, path=path, mode='0o755'))
            elif row['type'] == 'file':
                data = _runtime_read_at(fd, row['path'])
                _runtime_require(_runtime_sha(data) == row['sha256'], 'Input file changed')
                _runtime_write_at(target, path, data, 0o755 if int(row['mode'], 8) & 0o111 else 0o644)
                placed.append(dict(row, path=path, mode=oct(0o755 if int(row['mode'], 8) & 0o111 else 0o644)))
        for row in rows:
            if row['type'] == 'symlink':
                parts = (prefix + '/' + row['path']).split('/')
                parent = _runtime_subdir(target, '/'.join(parts[:-1]), True)
                try:
                    os.symlink(row['link'], parts[-1], dir_fd=parent)
                    mode = stat.S_IMODE(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False).st_mode)
                    placed.append(dict(row, path=prefix + '/' + row['path'], mode=oct(mode)))
                finally:
                    os.close(parent)
        _runtime_require(_runtime_inventory(source) == sorted(rows, key=lambda r: r['path']), 'Input changed after copy')
        return placed
    finally:
        os.close(fd)


def _runtime_wheel_members(data, metadata):
    files, folded, total = {}, set(), 0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        _runtime_require(len(archive.infolist()) <= RUNTIME_MAX_FILES, 'Wheel count limit')
        for item in archive.infolist():
            path = _runtime_relative(item.filename)
            key = unicodedata.normalize('NFC', path).casefold()
            _runtime_require(key not in folded and not item.is_dir(), 'Duplicate/colliding or directory wheel member')
            folded.add(key)
            mode = item.external_attr >> 16
            # ZIP permission bits are metadata; fresh destination modes are fixed below.
            _runtime_require(stat.S_IFMT(mode) in (0, stat.S_IFREG) and not mode & 0o7000
                    and not item.external_attr & 0x18, 'Unsafe wheel member')
            total += item.file_size
            _runtime_require(item.file_size <= RUNTIME_MAX_FILE and total <= RUNTIME_MAX_TOTAL, 'Wheel byte limit')
            files[path] = archive.read(item)
            _runtime_require(len(files[path]) == item.file_size, 'Wheel member size mismatch')
    distributions = [name[:-len('/METADATA')] for name in files if name.endswith('.dist-info/METADATA')]
    _runtime_require(len(distributions) == 1, 'Exactly one wheel distribution required')
    dist = distributions[0]
    tag = metadata['python_tag']
    config = metadata['python_config_vars']
    _runtime_require(metadata['target_triple'] == 'aarch64-apple-darwin' and config['Py_GIL_DISABLED'] == '0'
            and config['Py_DEBUG'] == '0', 'Unsupported Python build')
    wheel = files[dist + '/WHEEL'].decode()
    tags = [line[5:] for line in wheel.splitlines() if line.startswith('Tag: ')]
    _runtime_require(len(tags) == 1 and tags[0] == tag + '-' + tag + '-macosx_15_0_arm64', 'Pinned wheel ABI/tag mismatch')
    _runtime_require(b'Name: stallionfs\n' in files[dist + '/METADATA'] and ('Version: ' + PACKAGE_VERSION + '\n').encode() in files[dist + '/METADATA'], 'Wheel _runtime_identity mismatch')
    _runtime_require(b'stallionfs-python = stallionfs.__main__:main' in files[dist + '/entry_points.txt'], 'Wheel entry point mismatch')
    record_path = dist + '/RECORD'
    record = list(csv.reader(io.StringIO(files[record_path].decode())))
    _runtime_require(len(record) == len(files), 'Incomplete RECORD')
    seen = set()
    for row in record:
        _runtime_require(len(row) == 3 and row[0] in files and row[0] not in seen, 'Invalid/duplicate RECORD member')
        seen.add(row[0])
        expected = 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(files[row[0]]).digest()).rstrip(b'=').decode()
        _runtime_require(row[1:] == (['', ''] if row[0] == record_path else [expected, str(len(files[row[0]]))]), 'RECORD hash/size mismatch')
    scripts = dist[:-len('.dist-info')] + '.data/scripts/'
    _runtime_require({scripts + 'sfs', scripts + 'stallionfs'} <= files.keys(), 'Wheel native launchers missing')
    _runtime_require(all(not name.startswith(dist[:-len('.dist-info')] + '.data/') or name in (scripts + 'sfs', scripts + 'stallionfs') for name in files), 'Unsupported wheel data mapping')
    _runtime_require(all(name.startswith('stallionfs/') or name.startswith(dist + '/')
                         or name in (scripts + 'sfs', scripts + 'stallionfs') for name in files),
                     'Unsupported wheel import root')
    extensions = ['stallionfs/' + name + config['EXT_SUFFIX'] for name in ('_scan', '_image')]
    _runtime_require(set(extensions) <= files.keys(), 'Matching native extension suffixes missing')
    return files, scripts, extensions, tags[0]



def _remember_pin(pins, path, digest):
    _runtime_require(pins.setdefault(path, digest) == digest, 'Conflicting input pin')


def _runtime_pinned(item, pins, *, max_bytes=None):
    _runtime_require(isinstance(item, dict) and set(item) == {'path', 'sha256'}
                     and isinstance(item['path'], str) and Path(item['path']).is_absolute()
                     and isinstance(item['sha256'], str) and re.fullmatch('[0-9a-f]{64}', item['sha256']),
                     'Expected an absolute pinned input')
    if max_bytes is None:
        data = _runtime_read(item['path'], item['sha256'])
    else:
        data = _runtime_read(item['path'], item['sha256'], max_bytes=max_bytes)
    _remember_pin(pins, item['path'], item['sha256'])
    return data


def _unique_json_object(entries):
    value = dict(entries)
    _runtime_require(len(value) == len(entries), 'Duplicate JSON key in hosted assembly input')
    return value


def _hosted_components(declaration, component_bytes):
    revision_keys = ('source_commit', 'source_tree')
    _runtime_require(type(declaration) is dict and set(declaration) == {*revision_keys, 'provenance'}
                     and all(type(declaration[key]) is str and re.fullmatch('[0-9a-f]{40}', declaration[key])
                             for key in revision_keys), 'Invalid hosted component source selection')
    # Only the retained, digest-checked receipt determines the assembly claim.
    provenance = _runtime_pinned(declaration['provenance'], {}, max_bytes=HOSTED_PROVENANCE_MAX_BYTES)
    producer = json.loads(provenance, object_pairs_hook=_unique_json_object)
    _runtime_require(type(producer) is dict and producer.get('kind') == 'fskit-unsigned-hosted-components'
                     and type(producer.get('schema')) is int and producer['schema'] == 1,
                     'Unsupported hosted component provenance')
    _runtime_require(all(producer.get(key) == declaration[key] for key in revision_keys),
                     'Hosted component source commit or tree differs')
    files = producer.get('files')
    _runtime_require(type(files) is dict
                     and [name for name in files if name.casefold().endswith('.whl')] == [HOSTED_COMPONENT_PATHS[-1]],
                     'Hosted provenance must name one matching wheel')
    matched = {}
    for name, data in zip(HOSTED_COMPONENT_PATHS, component_bytes, strict=True):
        row = files.get(name)
        actual = {'sha256': _runtime_sha(data), 'size': len(data)}
        _runtime_require(type(row) is dict and type(row.get('size')) is int and row == actual,
                         'Hosted component differs: ' + name)
        matched[name] = actual
    hashes = producer.get('source_sha256')
    _runtime_require(type(hashes) is dict, 'Hosted component source hashes are missing')
    sources = {name: hashes.get('filesystem/fskit/' + name) for name in HOSTED_SOURCE_FILES}
    _runtime_require(all(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest)
                         for digest in sources.values()), 'Hosted assembly source hashes are incomplete')
    return {**{key: declaration[key] for key in revision_keys},
            'provenance_sha256': _runtime_sha(provenance), 'files': matched}, sources


def _runtime_mapping(item, pins):
    _runtime_require(isinstance(item, dict) and set(item) == {'path', 'sha256', 'destination'},
                     'Invalid license or source mapping')
    name = _runtime_relative(item['destination'])
    data = _runtime_pinned({key: item[key] for key in ('path', 'sha256')}, pins)
    return name, data


def _runtime_expected_resources(setup_bytes):
    _runtime_require(len(setup_bytes) <= 65536, 'Setup resource declaration exceeds its limit')
    values = {}
    for statement in ast.parse(setup_bytes).body:
        if not isinstance(statement, ast.Assign):
            continue
        targets = [target.id for target in statement.targets if isinstance(target, ast.Name)
                   and target.id in ('BENCHMARK_MODULES', 'BENCHMARK_FIXTURES')]
        if targets:
            _runtime_require(len(statement.targets) == len(targets) == 1 and targets[0] not in values,
                             'Ambiguous benchmark resource declaration')
            value = ast.literal_eval(statement.value)
            _runtime_require(isinstance(value, tuple) and value and all(isinstance(name, str)
                             and _runtime_relative(name) == name and '/' not in name for name in value)
                             and len(value) == len(set(value)), 'Invalid benchmark resource declaration')
            values[targets[0]] = value
    _runtime_require(set(values) == {'BENCHMARK_MODULES', 'BENCHMARK_FIXTURES'}, 'Missing benchmark resource declaration')
    return {**{name: 'tests/perf/' + name for name in values['BENCHMARK_MODULES']},
            **{'fixture/' + name: 'tests/perf/fixture/' + name for name in values['BENCHMARK_FIXTURES']}}


def _runtime_source_wheel(data, metadata, pins):
    files, scripts, extensions, tag = _runtime_wheel_members(data, metadata)
    provenance = json.loads(files['stallionfs/_benchmark_runtime/manifest.json'])
    _runtime_require(provenance.get('kind') == 'build-source provenance'
                     and isinstance(provenance.get('build_source_sha256'), dict), 'Wheel source provenance is missing')
    source = Path(__file__).resolve().parents[1]
    build_sources = provenance['build_source_sha256']
    source_names = {'setup.py', 'pyproject.toml', *(path.relative_to(source).as_posix()
                    for path in (source / 'stallionfs').iterdir()
                    if path.is_file() and path.suffix in ('.py', '.c', '.h'))}
    source_names.update({'tools/build_git_runtime.py', 'tools/_git_capture.py',
        *('tools/git-inputs/' + name for name in ('combined.patch', 'notices.patch', 'config.mak', 'header-manifest.json', 'alias.c'))})
    _runtime_require(set(build_sources) == source_names, 'Wheel lacks the current bundled source')
    for name, digest in build_sources.items():
        _runtime_relative(name)
        _runtime_require(isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest), 'Invalid wheel source digest')
        data = _runtime_pinned({'path': str(source / name), 'sha256': digest}, pins)
        if name.startswith('stallionfs/') and name.endswith('.py'):
            _runtime_require(name in files, 'Wheel package source is missing: ' + name)
        if name in files:
            _runtime_require(files[name] == data, 'Wheel source differs: ' + name)
    resources = _runtime_expected_resources(_runtime_read(source / 'setup.py', build_sources['setup.py']))
    _runtime_require(isinstance(provenance.get('resources'), dict) and set(provenance['resources']) == set(resources),
                     'Wheel benchmark resource set differs')
    resource_members = {'stallionfs/_benchmark_runtime/' + name for name in resources}
    resource_members.add('stallionfs/_benchmark_runtime/manifest.json')
    allowed_package = {name for name in build_sources if name.startswith('stallionfs/')} | set(extensions) | resource_members
    package_git = _runtime_package_git(files)
    allowed_package |= package_git
    _runtime_require({name for name in files if name.startswith('stallionfs/')} <= allowed_package,
                     'Wheel contains unlisted package members')
    for name, input_name in resources.items():
        member = 'stallionfs/_benchmark_runtime/' + name
        _runtime_require(member in files, 'Wheel benchmark resource is missing: ' + name)
        data = _runtime_pinned({'path': str(source / input_name), 'sha256': provenance['resources'][name]}, pins)
        _runtime_require(files[member] == data, 'Wheel benchmark resource differs: ' + name)
    # The app uses its separately qualified companion, never the wheel runtime.
    source_assets = {name[len('stallionfs/_git/'):]: files[name] for name in package_git
                     if name[len('stallionfs/_git/'):].startswith('sources/')
                     or name[len('stallionfs/_git/'):] in ('COPYING', 'CURL-COPYING', 'SOURCES.txt')}
    return ({name: data for name, data in files.items() if name not in package_git},
            scripts, extensions, tag, build_sources, source_assets)


def _runtime_git_sources(sources, licenses, contract, build_sources, wheel_assets):
    """Keep the complete offline-rebuild tree beside the separate companion."""
    values = dict(sources)
    fixed = {'sources/git-source.tar.xz': 'source_distribution_sha256', 'sources/combined.patch': 'combined_patch_sha256',
             'sources/notices.patch': 'notice_patch_sha256', 'sources/config.mak': 'build_config_sha256',
             'sources/header-manifest.json': 'curl_header_manifest_sha256', 'sources/alias.c': 'alias_source_sha256'}
    for name, key in fixed.items():
        _runtime_require('Git/' + name in values and _runtime_sha(values['Git/' + name]) == contract[key],
                         'Git source/build contract differs')
    headers = json.loads(values['Git/sources/header-manifest.json'])
    _runtime_require(type(headers) is list and len(headers) == 11, 'Git header inputs are incomplete')
    expected = {'Git/' + name for name in fixed} | {'Git/COPYING', 'Git/CURL-COPYING', 'Git/SOURCES.txt',
                                                     'Git/sources/build-scripts.tar.xz'}
    for row in headers:
        _runtime_require(type(row) is dict and set(row) == {'archive_member', 'file', 'sha256', 'bytes'}
                         and type(row['file']) is str and re.fullmatch(r'baseline/include/curl/[A-Za-z0-9_-]+\.h', row['file'])
                         and type(row['bytes']) is int and 0 < row['bytes'] <= 1024 * 1024,
                         'Git header inputs are incomplete')
        name = 'Git/sources/' + row['file']
        _runtime_require(name not in expected and name in values and len(values[name]) == row['bytes']
                         and _runtime_sha(values[name]) == row['sha256'], 'Git header input differs')
        expected.add(name)
    _runtime_require(len(sources) == len(expected) and set(values) == expected,
                     'Git corresponding source set differs')
    license_values = dict(licenses)
    _runtime_require(all(name in license_values and license_values[name] == values[name]
                         for name in ('Git/COPYING', 'Git/CURL-COPYING')),
                     'Git and curl license inputs are required')
    required = {'tools/build_git_runtime.py', 'tools/_git_capture.py', 'stallionfs/_git_sources.py', 'stallionfs/_bundle.py'}
    required |= {'tools/git-inputs/' + Path(name).name for name in fixed if not name.endswith('git-source.tar.xz')}
    with tarfile.open(fileobj=io.BytesIO(values['Git/sources/build-scripts.tar.xz']), mode='r:xz') as archive:
        members = archive.getmembers()
        _runtime_require(len(members) == len(required) and {m.name for m in members} == required
                         and all(m.isfile() and m.size <= 1024 * 1024 for m in members),
                         'Git build scripts are incomplete')
        for name in required:
            data = archive.extractfile(name).read()
            if name.startswith('tools/git-inputs/'):
                expected_data = values['Git/sources/' + Path(name).name]
                _runtime_require(data == expected_data, 'Git archived build input differs')
            else:
                _runtime_require(_runtime_sha(data) == build_sources[name], 'Git archived build script differs')
    if wheel_assets:
        _runtime_require(values == {'Git/' + name: data for name, data in wheel_assets.items()},
                         'Git corresponding source differs from the verified wheel')


def _runtime_package_git(files):
    prefix = 'stallionfs/_git/'
    members = {name for name in files if name.startswith(prefix)}
    if not members:
        return set()
    manifest = prefix + 'manifest.json'
    _runtime_require(manifest in members and len(files[manifest]) <= 1024 * 1024, 'Package Git manifest is missing or oversized')
    value = json.loads(files[manifest])
    bundle = _runtime_bundle()
    source = {key: bundle.GIT_CONTRACT[key] for key in bundle.GIT_SOURCE_KEYS}
    _runtime_require(type(value) is dict and set(value) == {'schema', 'kind', 'source', 'build', 'files'}
                     and type(value['schema']) is int and value['schema'] == 1
                     and value['kind'] == 'package-git-runtime' and value['source'] == source
                     and type(value['build']) is dict
                     and type(value['files']) is list and 0 < len(value['files']) <= 4096,
                     'Unsupported package Git manifest')
    seen = set()
    for row in value['files']:
        _runtime_require(type(row) is dict and set(row) == {'path', 'mode', 'size', 'sha256'}, 'Invalid package Git row')
        name = prefix + _runtime_relative(row['path'])
        _runtime_require(name != manifest and name in members and name not in seen
                         and row['mode'] in ('0o644', '0o755') and type(row['size']) is int
                         and row['size'] == len(files[name]) and row['sha256'] == _runtime_sha(files[name]),
                         'Package Git payload differs')
        seen.add(name)
    _runtime_require(seen | {manifest} == members
                     and {prefix + name for name in ('bin/git', 'libexec/git-core/git', 'share/git-core/templates/description', 'COPYING')}
                     <= seen, 'Package Git namespace is incomplete')
    return members


def _inspect_runtime_wheel(files, scripts, extensions, directory):
    observations = []
    for index, name in enumerate([scripts + 'sfs', scripts + 'stallionfs', *extensions]):
        executable = directory / ('wheel-' + str(index))
        write_new(executable, files[name], 0o700)
        _runtime_require(_architectures(executable, directory, member=name) == ['arm64'],
                         f'Wheel must be arm64 for {name[:PROFILE_PREVIEW_LIMIT]!a}')
        target = _deployment_target(_tool_output(['/usr/bin/otool', '-arch', 'arm64', '-l', str(executable)], directory), 'arm64')
        _runtime_require(_version(target['minimum_os']) <= _version('27.0'), 'Wheel exceeds the app minimum')
        if name in extensions:
            symbols = _tool_output(['/usr/bin/nm', '-arch', 'arm64', '-g', '-U', '-j', str(executable)], directory)
            _runtime_require('_PyInit_' + Path(name).name.split('.')[0] in symbols.splitlines(), 'Wheel initializer differs')
        _runtime_require(read_executable(executable) == files[name], 'Wheel changed during inspection')
        observations.append({'member': name, 'sha256': _runtime_sha(files[name]), 'target': target})
    return observations


def _runtime_admit_git(git, pins, *, architecture):
    """Admit the exact qualified native input independently of app Python ABI."""
    _runtime_require(type(architecture) is str and architecture in ('arm64', 'x86_64'),
                     'Git build architecture differs')
    _runtime_require(isinstance(git, dict) and set(git) == {'root', 'inventory', 'qualification'},
                     'Invalid private Git input')
    git_rows = json.loads(_runtime_pinned(git['inventory'], pins))
    qualification = json.loads(_runtime_pinned(git['qualification'], pins))
    _runtime_require(isinstance(qualification, dict) and type(qualification.get('schema')) is int
                     and qualification['schema'] == 1
                     and qualification.get('inventory_sha256') == git['inventory']['sha256']
                     and qualification.get('static_closure_accepted') is True
                     and qualification.get('local_correctness_passed') is True,
                     'Private Git qualification is incomplete')
    bundle = _runtime_bundle()
    git_contract = dict(bundle.GIT_CONTRACT, input_inventory_sha256=git['inventory']['sha256'])
    bundle.git_contract(git_contract, architecture=architecture)
    native_create = qualification.get('native_create')
    _runtime_require(isinstance(native_create, dict) and type(native_create.get('schema')) is int
                     and native_create == git_contract, 'Private Git create contract is missing or unsupported')
    _runtime_require(_runtime_inventory(git['root']) == git_rows, 'Private Git inventory differs')
    _runtime_require({'bin/git', 'libexec/git-core', 'share/git-core/templates'}
                     <= {row['path'] for row in git_rows}, 'Private Git support is incomplete')
    return {'root': Path(git['root']), 'inventory': git_rows,
            'contract': git_contract, 'qualification': qualification}


def _maintenance_source(expected=None):
    # Load only the fixed repository source, from the bytes retained for staging.
    path = Path(__file__).resolve().parents[1] / 'filesystem/fskit/maintenance_observer.py'
    limit = 128 * 1024
    size_message = 'Maintenance observer exceeds its limit'
    data = _runtime_read(path, expected, max_bytes=limit, size_message=size_message)
    _runtime_require(0 < len(data) <= limit, size_message)
    namespace = {'__file__': str(path), '__name__': 'maintenance_observer_resource'}
    exec(compile(data, str(path), 'exec'), namespace)
    return path, data, namespace


def create_compatibility(observer, build, predecessors=None, *, maintenance):
    """Describe unsigned build inputs; final descriptor identity remains external."""
    require = maintenance['require']
    require(type(observer) is bytes and 0 < len(observer) <= maintenance['OBSERVER_LIMIT'],
            'compatibility-observer-size')
    maintenance['compatibility_build'](build)
    support = []
    if predecessors is not None:
        require(type(predecessors) is list and len(predecessors) <= 16, 'compatibility-support-limit')
        for row in predecessors:
            require(type(row) is dict and set(row) == {'predecessor_artifact_id',
                    'predecessor_descriptor_sha256'}, 'compatibility-predecessor')
            support.append(dict(row, candidate_build=copy.deepcopy(build),
                runtime_contract=copy.deepcopy(maintenance['RUNTIME_CONTRACT']),
                parser_contract=copy.deepcopy(maintenance['PARSER_CONTRACT']),
                observer_sha256=_runtime_sha(observer)))
    value = {'schema': 1 if predecessors is None else 2, 'roles': dict(maintenance['RESOURCE_ROLES']),
             'build': copy.deepcopy(build),
             'observer': {'sha256': _runtime_sha(observer), 'size': len(observer)},
             'runtime_contract': copy.deepcopy(maintenance['RUNTIME_CONTRACT']),
             'parser_contract': copy.deepcopy(maintenance['PARSER_CONTRACT']),
             'public_upgrade_support': support}
    data = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
    maintenance['validate_compatibility'](data, observer, build)
    return data


def _prepare_runtime(path, output, native_path, host, extension):
    parent = _runtime_directory(output.parent)
    try:
        _runtime_require(stat.S_IMODE(os.fstat(parent).st_mode) == 0o700, 'Runtime output parent must be private 0700')
    finally:
        os.close(parent)
    descriptor_data = _runtime_read(path, max_bytes=65536)
    value = json.loads(descriptor_data)
    hosted = isinstance(value, dict) and 'hosted_components' in value
    if hosted:
        value = json.loads(descriptor_data, object_pairs_hook=_unique_json_object)
    _runtime_require(isinstance(value, dict) and set(value) == {
        'schema', 'python_descriptor', 'git', 'wheel', 'licenses', 'sources'} | ({'hosted_components'} if hosted else set())
        and type(value['schema']) is int and value['schema'] == 1, 'Unsupported runtime input descriptor')
    pins = {str(path): _runtime_sha(descriptor_data)}
    native = read_executable(native_path)
    wheel = _runtime_pinned(value['wheel'], pins)
    binding, hosted_sources = (None, None)
    if hosted:
        binding, hosted_sources = _hosted_components(value['hosted_components'], (host, extension, native, wheel))
    observer_path, observer, maintenance = (_maintenance_source(hosted_sources['maintenance_observer.py'])
                                            if hosted else _maintenance_source())
    source = Path(__file__).resolve().parents[1] / 'filesystem/fskit'
    native_source = source / 'maintenance_native.c'
    helper = source / 'stallionfs-python.sh'
    native_source_data = _runtime_read(native_source, hosted_sources['maintenance_native.c'] if hosted else None)
    helper_data = _runtime_read(helper, hosted_sources['stallionfs-python.sh'] if hosted else None)
    for input_path, data in ((observer_path, observer), (native_path, native),
                             (native_source, native_source_data), (helper, helper_data)):
        _remember_pin(pins, str(input_path), _runtime_sha(data))
    python = json.loads(_runtime_pinned(value['python_descriptor'], pins))
    _runtime_require(python['python_exe'] == 'bin/python3.13', 'Unsupported runtime interpreter path')
    checked = {}
    for name in ('python_archive', 'full_archive', 'python_inventory', 'metadata', 'static_receipt', 'license_records'):
        path_key = 'metadata_file' if name == 'metadata' else name
        checked[name] = _runtime_pinned({'path': python[path_key], 'sha256': python[name + '_sha256']}, pins)
    metadata = json.loads(checked['metadata'])
    config = metadata['python_config_vars']
    _runtime_require(metadata['python_version'] == '3.13.18' and metadata['python_tag'] == 'cp313'
                     and config['SOABI'] == 'cpython-313-darwin'
                     and config['EXT_SUFFIX'] == '.cpython-313-darwin.so', 'Unsupported runtime Python ABI')
    python_rows = json.loads(checked['python_inventory'])
    _runtime_require(_runtime_inventory(python['python_root']) == python_rows, 'Python inventory differs')
    _runtime_require({'bin/python3.13', 'lib/python3.13', 'lib/python3.13/lib-dynload',
                      'lib/python3.13/encodings/__init__.py'} <= {row['path'] for row in python_rows},
                     'Python runtime support is incomplete')
    git = value['git']
    admitted_git = _runtime_admit_git(git, pins, architecture='arm64')
    git_rows = admitted_git['inventory']
    git_contract = admitted_git['contract']
    files, scripts, extensions, tag, build_sources, wheel_assets = _runtime_source_wheel(wheel, metadata, pins)
    licenses = []
    python_licenses = json.loads(checked['license_records'])['licenses']
    _runtime_require(isinstance(python_licenses, list) and python_licenses, 'Python license records are required')
    for row in python_licenses:
        data = _runtime_pinned({'path': str(Path(python['license_root']).parent / row['path']),
                                'sha256': row['sha256']}, pins)
        _runtime_require(len(data) == row['size'], 'Python license size differs')
        licenses.append(('CPython/' + Path(row['path']).name, data))
    _runtime_require(isinstance(value['licenses'], list) and isinstance(value['sources'], list),
                     'License/source mapping must be explicit')
    licenses += [_runtime_mapping(item, pins) for item in value['licenses']]
    sources = [_runtime_mapping(item, pins) for item in value['sources']]
    _runtime_require(git_contract['input_inventory_sha256'] == git['inventory']['sha256'], 'Git source/build contract differs')
    _runtime_git_sources(sources, licenses, git_contract, build_sources, wheel_assets)
    for mappings in (licenses, sources):
        names = [unicodedata.normalize('NFC', name).casefold() for name, _ in mappings]
        _runtime_require(len(names) == len(set(names)), 'Duplicate license/source destination')
    sidecar = output.with_name(output.name + '.sources')
    _runtime_require(not os.path.lexists(sidecar), 'Source sidecar must be fresh')
    roots = [Path(python['python_root']), Path(git['root'])]
    for root in roots:
        _runtime_require(root.is_absolute() and root.resolve(strict=True) == root
                         and not output.is_relative_to(root) and not root.is_relative_to(output)
                         and not sidecar.is_relative_to(root) and not root.is_relative_to(sidecar),
                         'Runtime input/output overlap or alias')
    _runtime_require(all(not Path(name).is_relative_to(output) and not Path(name).is_relative_to(sidecar)
                         for name in pins), 'Pinned file overlaps output')
    # Retain the existing inspection-tool contract; no supplied executable is launched.
    with tempfile.TemporaryDirectory(prefix='stallionfs-wheel-', dir=output.parent) as temporary:
        directory = Path(temporary)
        observations = _inspect_runtime_wheel(files, scripts, extensions, directory)
    return {'observer': observer, 'native': native, 'maintenance': maintenance, 'helper': helper_data,
            'hosted_components': binding, 'hosted_sources': hosted_sources,
            'pins': pins, 'python': python, 'python_rows': python_rows, 'git': git, 'git_rows': git_rows,
            'files': files, 'scripts': scripts, 'licenses': licenses, 'sources': sources, 'git_contract': dict(git_contract),
            'sidecar': sidecar, 'wheel_tag': tag, 'wheel_observations': observations,
            'source_build_id': _runtime_sha(json.dumps(build_sources, sort_keys=True, separators=(',', ':')).encode())}


def _runtime_file_row(name, data, mode=0o644):
    return {'path': name, 'type': 'file', 'size': len(data), 'sha256': _runtime_sha(data), 'mode': oct(mode)}


def _runtime_verify_layout(actual, expected):
    table = {}
    for row in expected:
        _runtime_require(row['path'] not in table, 'Duplicate destination mapping')
        table[row['path']] = row
    for name in list(table):
        for parent in PurePosixPath(name).parents:
            if str(parent) != '.':
                row = {'path': str(parent), 'type': 'dir', 'size': 0, 'mode': '0o755'}
                _runtime_require(str(parent) not in table or table[str(parent)] == row, 'Conflicting destination parent')
                table[str(parent)] = row
    _runtime_require(actual == sorted(table.values(), key=lambda row: row['path']), 'Final runtime mapping changed')


def _stage_runtime(output, prepared, bundle_version, bundle_id):
    parent = _runtime_directory(output.parent)
    app = _runtime_subdir(parent, output.name)
    original = _runtime_identity(os.fstat(app))
    try:
        for name in ('Contents', 'Contents/MacOS', 'Contents/Extensions', 'Contents/Extensions/StallionFS.appex',
                     'Contents/Extensions/StallionFS.appex/Contents', 'Contents/Extensions/StallionFS.appex/Contents/MacOS'):
            fd = _runtime_subdir(app, name)
            os.fchmod(fd, 0o755)
            os.close(fd)
        expected = _runtime_inventory(output, app)
        expected += _runtime_copy_tree(prepared['python']['python_root'], prepared['python_rows'], app, 'Contents/Resources/Runtime/CPython')
        expected += _runtime_copy_tree(prepared['git']['root'], prepared['git_rows'], app, 'Contents/Resources/Runtime/Git')
        site = 'Contents/Resources/Runtime/CLI/lib/python3.13/site-packages/'
        for name, data in prepared['files'].items():
            script = name.startswith(prepared['scripts'])
            target = 'Contents/Resources/Runtime/CLI/bin/' + name[len(prepared['scripts']):] if script else site + name
            _runtime_write_at(app, target, data, 0o755 if script else 0o644)
            expected.append(_runtime_file_row(target, data, 0o755 if script else 0o644))
        helper = prepared['helper']
        _runtime_write_at(app, 'Contents/Resources/Runtime/CLI/bin/stallionfs-python', helper, 0o755)
        expected.append(_runtime_file_row('Contents/Resources/Runtime/CLI/bin/stallionfs-python', helper, 0o755))
        paths = {'python': 'Contents/Resources/Runtime/CPython/bin/python3.13',
                 'site_packages': site.rstrip('/'), 'helper': 'Contents/Resources/Runtime/CLI/bin/stallionfs-python',
                 'git': 'Contents/Resources/Runtime/Git/bin/git',
                 'git_exec_path': 'Contents/Resources/Runtime/Git/libexec/git-core',
                 'git_template_dir': 'Contents/Resources/Runtime/Git/share/git-core/templates'}
        payload = _runtime_bundle().git_payload(output / 'Contents/Resources/Runtime/Git')
        git_contract = {**prepared['git_contract'], 'payload_entries': payload['entries'], 'payload_sha256': payload['sha256']}
        descriptor = {'schema': 2, 'git': git_contract, 'python_version': '3.13.18', 'soabi': 'cpython-313-darwin',
                      'package_version': PACKAGE_VERSION, 'source_build_id': prepared['source_build_id'],
                      'bundle_version': bundle_version, 'paths': paths}
        descriptor_data = (json.dumps(descriptor, sort_keys=True, indent=2) + '\n').encode()
        _runtime_write_at(app, 'Contents/Resources/Runtime/runtime.json', descriptor_data)
        expected.append(_runtime_file_row('Contents/Resources/Runtime/runtime.json', descriptor_data))
        maintenance = prepared['maintenance']
        build = {'bundle_id': bundle_id, 'bundle_version': bundle_version,
                 'package_version': PACKAGE_VERSION, 'source_build_id': prepared['source_build_id']}
        observer = prepared['observer']
        predecessors = prepared.get('upgrade_predecessors')
        compatibility = create_compatibility(observer, build, predecessors, maintenance=maintenance)
        roles = dict(maintenance['RESOURCE_ROLES'])
        for role, data in (('observer', observer), ('native', prepared['native']), ('compatibility', compatibility)):
            mode = 0o755 if role == 'native' else 0o644
            _runtime_write_at(app, roles[role], data, mode)
            expected.append(_runtime_file_row(roles[role], data, mode))
        for name, data in prepared['licenses']:
            _runtime_write_at(app, 'Contents/Resources/Licenses/' + name, data)
            expected.append(_runtime_file_row('Contents/Resources/Licenses/' + name, data))
        os.mkdir(prepared['sidecar'].name, 0o700, dir_fd=parent)
        sidecar = _runtime_subdir(parent, prepared['sidecar'].name)
        try:
            for name, data in prepared['sources']:
                _runtime_write_at(sidecar, name, data)
            source_rows = _runtime_inventory(prepared['sidecar'], sidecar)
            _runtime_verify_layout(source_rows, [_runtime_file_row(name, data) for name, data in prepared['sources']])
            _runtime_require((os.fstat(sidecar).st_dev, os.fstat(sidecar).st_ino)
                             == (os.stat(prepared['sidecar'].name, dir_fd=parent, follow_symlinks=False).st_dev,
                                 os.stat(prepared['sidecar'].name, dir_fd=parent, follow_symlinks=False).st_ino),
                             'Source sidecar substituted')
        finally:
            os.close(sidecar)
        for path, digest in prepared['pins'].items():
            _runtime_read(path, digest)
        _runtime_require(_runtime_inventory(prepared['python']['python_root']) == prepared['python_rows']
                         and _runtime_inventory(prepared['git']['root']) == prepared['git_rows'], 'Runtime input changed')
        _runtime_require((os.fstat(app).st_dev, os.fstat(app).st_ino) == original[:2]
                         == (os.stat(output.name, dir_fd=parent, follow_symlinks=False).st_dev,
                             os.stat(output.name, dir_fd=parent, follow_symlinks=False).st_ino), 'App directory substituted')
        os.fchmod(app, 0o755)
        rows = _runtime_inventory(output, app)
        _runtime_verify_layout(rows, expected)
        observed = _runtime_read_at(app, roles['observer'])
        resource = _runtime_read_at(app, roles['compatibility'])
        _runtime_require(observed == observer and resource == compatibility, 'Maintenance resource readback differs')
        contract = maintenance['validate_compatibility'](resource, observer, build)
        _runtime_require(contract == maintenance['validate_compatibility'](compatibility, observer, build),
                         'Maintenance declarations changed')
        for role, data in (('observer', observer), ('native', prepared['native']), ('compatibility', compatibility)):
            _runtime_require(_runtime_read_at(app, roles[role]) == data, 'Maintenance role readback differs')
            _runtime_require([row for row in rows if row['path'] == roles[role]]
                             == [_runtime_file_row(roles[role], data, 0o755 if role == 'native' else 0o644)], 'Maintenance inventory role differs')
        result = {'kind': 'self-contained-runtime-payload', 'complete_candidate': False,
                'distribution_signing_performed': False, 'source_build_id': prepared['source_build_id'],
                'wheel_tag': prepared['wheel_tag'], 'wheel_observations': prepared['wheel_observations'],
                'git': git_contract, 'descriptor_sha256': _runtime_sha(descriptor_data),
                'maintenance_roles': roles,
                'input_file_sha256': sorted(prepared['pins'].values()), 'inventory': rows,
                'licenses': [{'path': name, 'sha256': _runtime_sha(data)} for name, data in prepared['licenses']],
                'source_sidecar': {'path': prepared['sidecar'].name, 'inventory': source_rows}}
        if prepared['hosted_components'] is not None:
            result['hosted_components'] = prepared['hosted_components']
        return result
    finally:
        os.close(app)
        os.close(parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True, type=Path)
    parser.add_argument('--extension', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path, help='Fresh .app path; never an installed app')
    parser.add_argument('--manifest-out', type=Path, help='Fresh external sibling .json candidate receipt')
    parser.add_argument('--maintenance-native', type=Path, help='Standalone native maintenance leaf from the matching source build')
    parser.add_argument('--runtime-inputs', type=Path, help='Pinned private runtime, wheel, Git and license/source inputs')
    parser.add_argument('--upgrade-predecessors', type=Path,
                        help='Pre-sign exact predecessor declarations; qualification is a separate release gate')
    parser.add_argument('--profile', choices=('production', 'private-sfsro27'), default='production')
    parser.add_argument('--access-policy', choices=('read-only', 'contextual-writes'),
                        help='Optional assertion; policy is derived from the compiled factory')
    parser.add_argument('--bundle-version', required=True, help='Explicit development bundle version')
    args = parser.parse_args()
    if not re.fullmatch(r'[1-9][0-9]*(?:\.[0-9]+){0,2}', args.bundle_version):
        parser.error('--bundle-version must contain one to three numeric components')
    if args.out.suffix != '.app':
        parser.error('--out must end in .app')
    output = args.out.parent.resolve(strict=True) / args.out.name
    if os.path.lexists(output):
        parser.error('--out must not already exist')
    location = _manifest_location(args.manifest_out, output)
    if args.runtime_inputs is not None and location is None:
        parser.error('--runtime-inputs requires --manifest-out')
    if args.upgrade_predecessors is not None and args.runtime_inputs is None:
        parser.error('--upgrade-predecessors requires --runtime-inputs')
    if args.runtime_inputs is not None and args.maintenance_native is None:
        parser.error('--runtime-inputs requires --maintenance-native')
    host, extension = read_executable(args.host), read_executable(args.extension)
    runtime = native = None
    if args.runtime_inputs is not None:
        runtime = _prepare_runtime(args.runtime_inputs.absolute(), output, args.maintenance_native.absolute(),
                                   host, extension)
    elif args.maintenance_native is not None:
        native = read_executable(args.maintenance_native)
    hosted_sources = runtime['hosted_sources'] if runtime is not None else None
    values = _load_templates(hosted_sources) if hosted_sources is not None else _load_templates()
    factory, targets = inspect_package_artifacts(host, extension,
        values[0].get('LSMinimumSystemVersion'), values[1].get('LSMinimumSystemVersion'), args.access_policy,
        runtime_native=runtime['native'] if runtime is not None else None)
    if args.upgrade_predecessors is not None:
        declarations = _runtime_read(args.upgrade_predecessors.absolute())
        _runtime_require(len(declarations) <= 32768, 'Upgrade declarations exceed their limit')
        runtime['upgrade_predecessors'] = json.loads(declarations,
            object_pairs_hook=runtime['maintenance']['unique_object'])
        create_compatibility(runtime['observer'],
            dict(bundle_id=values[0]['CFBundleIdentifier'], bundle_version=args.bundle_version,
                 package_version=PACKAGE_VERSION, source_build_id=runtime['source_build_id']),
            runtime['upgrade_predecessors'], maintenance=runtime['maintenance'])
        runtime['pins'][str(args.upgrade_predecessors.absolute())] = _runtime_sha(declarations)
    plists = []
    for index, value in enumerate(values):
        if value.get('CFBundleVersion') != '__BUNDLE_VERSION__':
            raise ValueError('Unexpected bundle version template')
        if not isinstance(value.get('CFBundleIdentifier'), str) or not value['CFBundleIdentifier']:
            raise ValueError('Missing bundle identifier template')
        value['CFBundleVersion'] = args.bundle_version
        if index == 0:
            value['StallionFSControllerProtocol'] = 1
        else:
            value['EXAppExtensionAttributes']['FSShortName'] = 'stallionfs' if args.profile == 'production' else 'sfsro27'
            value['StallionFSAccessPolicy'] = factory['policy']
            value['StallionFSCompiledFactory'] = factory
        plists.append(plistlib.dumps(value, sort_keys=True))
    os.umask(0o077)
    reservation = _reserve_manifest(location) if location is not None else None
    try:
        output.mkdir(mode=0o700)
        app = output / 'Contents'
        module = app / 'Extensions/StallionFS.appex/Contents'
        for directory in (app, app / 'MacOS', app / 'Extensions', module.parent, module, module / 'MacOS'):
            directory.mkdir(mode=0o700)
        files = [(app / 'Info.plist', plists[0], 0o644),
                 (module / 'Info.plist', plists[1], 0o644),
                 (app / 'MacOS/StallionFS', host, 0o755),
                 (module / 'MacOS/StallionFS', extension, 0o755)]
        if native is not None and runtime is None:
            maintenance_path = app / 'Resources/Maintenance'
            maintenance_path.mkdir(parents=True, mode=0o755)
            files.append((maintenance_path / 'stallionfs-maintenance', native, 0o755))
        for path, data, mode in files:
            write_new(path, data, mode)
        runtime_manifest = _stage_runtime(output, runtime, args.bundle_version, values[0]['CFBundleIdentifier']) if runtime is not None else None
        if reservation is not None:
            manifest = _candidate_manifest(args, values, targets, factory, files, output)
            if runtime_manifest is not None:
                manifest['runtime'] = runtime_manifest
            _write_manifest(*reservation, location, manifest)
    finally:
        if reservation is not None:
            os.close(reservation[1])
            os.close(reservation[0])
    print('Unsigned package: ' + str(output))


def _runtime_unsealed(root):
    contents = _runtime_subdir(root, 'Contents')
    try:
        try:
            os.stat('_CodeSignature', dir_fd=contents, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise ValueError('Finalize Git before sealing the containing app')
    finally:
        os.close(contents)


def finalize_git_payload(app, *, expected_descriptor_sha256, before_rows, signed_leaf_sha256):
    """Finalize generated runtime metadata after Git signing, before the outer seal.

    The signing controller supplies the trusted assembly rows and descriptor
    hash, and the exact resulting hashes of its verified signature transforms.
    The caller retains exclusive control until the outer seal. This function
    does not sign or establish that those transforms are valid.
    """
    bundle = _runtime_bundle()
    app = Path(app)
    _runtime_require(app.suffix == '.app', 'Ordinary app directory required')
    _runtime_require(isinstance(expected_descriptor_sha256, str)
                     and re.fullmatch('[0-9a-f]{64}', expected_descriptor_sha256), 'Invalid assembled descriptor digest')
    _runtime_require(isinstance(before_rows, list) and all(isinstance(row, dict) and isinstance(row.get('path'), str)
                     for row in before_rows), 'Invalid assembled Git rows')
    names = [_runtime_relative(row['path']) for row in before_rows]
    _runtime_require(names == sorted(set(names)), 'Invalid assembled Git namespace')
    _runtime_require(isinstance(signed_leaf_sha256, dict) and all(
        isinstance(name, str) and _runtime_relative(name) and isinstance(digest, str)
        and re.fullmatch('[0-9a-f]{64}', digest) for name, digest in signed_leaf_sha256.items()),
        'Invalid signed Git leaf mapping')
    root = _runtime_directory(app)
    parent = None
    temporary = '.runtime.json.' + uuid.uuid4().hex
    try:
        root_identity = _runtime_identity(os.fstat(root))
        _runtime_unsealed(root)
        parent = _runtime_subdir(root, 'Contents/Resources/Runtime')
        before = os.stat('runtime.json', dir_fd=parent, follow_symlinks=False)
        data = _runtime_read_at(parent, 'runtime.json')
        _runtime_require(_runtime_sha(data) == expected_descriptor_sha256, 'Assembled descriptor digest differs')
        value = json.loads(data)
        git = value.get('git') if isinstance(value, dict) else None
        _runtime_require(isinstance(value, dict) and type(value.get('schema')) is int and value['schema'] == 2
            and isinstance(git, dict) and set(git) == set(bundle.GIT_CONTRACT) | {'input_inventory_sha256', 'payload_entries', 'payload_sha256'}
            and type(git.get('schema')) is int and all(git.get(key) == expected for key, expected in bundle.GIT_CONTRACT.items()),
            'Unsupported Git provenance')
        bundle.git_contract({key: git[key] for key in set(bundle.GIT_CONTRACT) | {'input_inventory_sha256'}}, architecture='arm64')
        _runtime_require(type(git['payload_entries']) is int and git['payload_entries'] == len(before_rows)
            and git['payload_sha256'] == _runtime_sha(json.dumps(before_rows, sort_keys=True, separators=(',', ':')).encode()),
            'Assembled Git payload differs')
        git_root = app / 'Contents/Resources/Runtime/Git'
        current = _runtime_inventory(git_root)
        old, actual = ({row['path']: row for row in rows} for rows in (before_rows, current))
        _runtime_require(set(old) == set(actual) and set(signed_leaf_sha256) <= set(old), 'Signed Git namespace differs')
        for name, row in actual.items():
            expected = old[name]
            if name in signed_leaf_sha256:
                _runtime_require(expected.get('type') == row['type'] == 'file'
                    and row['sha256'] == signed_leaf_sha256[name], 'Signed Git leaf differs')
                expected = dict(expected, size=row['size'], sha256=row['sha256'])
            _runtime_require(row == expected, 'Unapproved Git payload change')
        payload = bundle.git_payload(git_root)
        _runtime_require(payload['entries'] == len(current) and payload['sha256']
            == _runtime_sha(json.dumps(current, sort_keys=True, separators=(',', ':')).encode()), 'Git payload changed')
        value['git'] = dict(git, payload_entries=payload['entries'], payload_sha256=payload['sha256'])
        updated = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | RUNTIME_NOFOLLOW, 0o644, dir_fd=parent)
        try:
            os.fchmod(fd, 0o644)
            _runtime_require(os.write(fd, updated) == len(updated), 'Runtime descriptor short write')
            os.fsync(fd)
            temporary_identity = _runtime_identity(os.fstat(fd))
        finally:
            os.close(fd)
        _runtime_require(_runtime_read_at(parent, temporary) == updated
            and _runtime_identity(os.stat(temporary, dir_fd=parent, follow_symlinks=False)) == temporary_identity,
            'Runtime temporary descriptor differs')
        _runtime_require(_runtime_identity(os.stat('runtime.json', dir_fd=parent, follow_symlinks=False))
                         == _runtime_identity(before), 'Runtime descriptor substituted')
        _runtime_require(bundle.git_payload(git_root) == payload, 'Git payload changed before finalization')
        _runtime_require(_runtime_identity(os.fstat(root)) == root_identity, 'App directory changed')
        _runtime_unsealed(root)
        os.replace(temporary, 'runtime.json', src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        _runtime_require(_runtime_read_at(parent, 'runtime.json') == updated, 'Runtime descriptor readback differs')
        physical_parent = _runtime_directory(app / 'Contents/Resources/Runtime')
        try:
            _runtime_require(_runtime_identity(os.fstat(physical_parent)) == _runtime_identity(os.fstat(parent)),
                'Runtime directory substituted')
        finally:
            os.close(physical_parent)
        return value['git']
    finally:
        if parent is not None:
            try:
                os.unlink(temporary, dir_fd=parent)
            except FileNotFoundError:
                pass
            finally:
                os.close(parent)
        os.close(root)


def _runtime_bundle():
    source = Path(__file__).resolve().parents[1] / 'stallionfs/_bundle.py'
    spec = importlib.util.spec_from_file_location('_packaging_bundle', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sign_maintenance_leaf(app, *, expected_unsigned_sha256, identity, expected_publisher):
    """Sign the fixed standalone role before the containing app is sealed."""
    _, _, maintenance = _maintenance_source()
    _runtime_require(expected_publisher == maintenance['PUBLISHER_TEAM'], 'Unexpected maintenance publisher')
    _runtime_require(type(identity) is str and identity and not identity.startswith('-'), 'Explicit signing identity required')
    app = Path(app)
    root = _runtime_directory(app)
    try:
        _runtime_unsealed(root)
        name = maintenance['RESOURCE_ROLES']['native']
        data = _runtime_read_at(root, name)
        _runtime_require(_runtime_sha(data) == expected_unsigned_sha256, 'Unsigned maintenance leaf differs')
        _tool_output(['/usr/bin/codesign','--force','--sign',identity,'--identifier',
            'com.alvinhhh.stallionfs.maintenance','--options','runtime','--timestamp',str(app/name)], app.parent)
        requirement = maintenance['publisher_requirement']('com.alvinhhh.stallionfs.maintenance',expected_publisher)
        _tool_output(['/usr/bin/codesign','--verify','--strict','-R','='+requirement,str(app/name)],app.parent)
        signed = _runtime_read_at(root,name)
        return {'path':name,'sha256':_runtime_sha(signed),'size':len(signed),
                'publisher':expected_publisher,'outer_seal_pending':True}
    finally:
        os.close(root)


def verify_maintenance_archive(data, rows, app_name):
    """An exact app-only ZIP; source sidecars are retained separately."""
    expected = {row['path']: row for row in rows}
    seen, members, total, root_seen = set(), set(), 0, False
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        _runtime_require(len(archive.infolist()) <= RUNTIME_MAX_FILES + 1, 'Maintenance ZIP entry limit')
        for member in archive.infolist():
            name = member.filename.rstrip('/')
            _runtime_relative(name)
            _runtime_require(name not in seen and member.flag_bits & 1 == 0, 'Duplicate or encrypted maintenance ZIP member')
            seen.add(name)
            if name == app_name:
                mode = member.external_attr >> 16
                _runtime_require(member.create_system == 3 and member.is_dir() and stat.S_ISDIR(mode)
                    and stat.S_IMODE(mode) == 0o755 and member.file_size == 0 and archive.read(member) == b'',
                    'Maintenance ZIP root type or mode')
                root_seen = True
                continue
            _runtime_require(name.startswith(app_name + '/'), 'Unexpected maintenance ZIP member')
            relative = name[len(app_name)+1:]
            row = expected.get(relative)
            _runtime_require(row is not None, 'Maintenance ZIP member outside signed inventory')
            mode = member.external_attr >> 16
            members.add(relative)
            if member.is_dir():
                _runtime_require(row['type'] == 'dir' and member.create_system == 3 and stat.S_ISDIR(mode)
                    and stat.S_IMODE(mode) == int(row['mode'], 8) and member.file_size == 0
                    and archive.read(member) == b'',
                                 'Maintenance ZIP directory differs')
                continue
            _runtime_require(member.create_system == 3 and row['type'] in ('file','symlink') and member.file_size <= RUNTIME_MAX_FILE,
                             'Maintenance ZIP file type or size')
            total += member.file_size
            _runtime_require(total <= RUNTIME_MAX_TOTAL, 'Maintenance ZIP total byte limit')
            value = archive.read(member)
            _runtime_require(len(value) == row['size'] and stat.S_IMODE(mode) == int(row['mode'],8),
                             'Maintenance ZIP file size or mode differs')
            if row['type'] == 'symlink':
                _runtime_require(stat.S_ISLNK(mode) and value == os.fsencode(row['link']), 'Maintenance ZIP link differs')
            else:
                _runtime_require(stat.S_ISREG(mode) and _runtime_sha(value) == row['sha256'], 'Maintenance ZIP file differs')
    _runtime_require(root_seen and members == set(expected),
                     'Maintenance ZIP is incomplete')


def final_maintenance_bindings(app, archive, *, expected_publisher):
    """External final identities, after Git finalization and every signature.

    The returned mapping must be independently retained/authenticated. It has no
    installed-history, cooperation or STORE authority.
    """
    _, observer, maintenance = _maintenance_source()
    _runtime_require(expected_publisher == maintenance['PUBLISHER_TEAM'], 'Unexpected maintenance publisher')
    app, archive = Path(app), Path(archive)
    root = _runtime_directory(app)
    try:
        _runtime_require(stat.S_IMODE(os.fstat(root).st_mode) == 0o755, 'Final app root mode differs')
        _runtime_require(_runtime_read_at(root,maintenance['RESOURCE_ROLES']['observer']) == observer,
                         'Final observer differs from source')
        _runtime_read_at(root,'Contents/_CodeSignature/CodeResources')
        rows = _runtime_inventory(app,root)
        roles = maintenance['RESOURCE_ROLES']
        fixed = {str(app):'com.alvinhhh.stallionfs',
                 str(app/'Contents/Extensions/StallionFS.appex'):'com.alvinhhh.stallionfs.module',
                 str(app/roles['native']):'com.alvinhhh.stallionfs.maintenance'}
        signing_roles = []
        for path, identifier in fixed.items():
            requirement = maintenance['publisher_requirement'](identifier,expected_publisher)
            _tool_output(['/usr/bin/codesign','--verify','--deep','--strict','-R','='+requirement,path],app.parent)
            signing_roles.append({'path':'.' if Path(path)==app else str(Path(path).relative_to(app)),
                                  'requirement':'='+requirement})
        publisher = 'anchor apple generic and certificate leaf[subject.OU] = "'+expected_publisher+'"'
        magic = {b'\xcf\xfa\xed\xfe',b'\xce\xfa\xed\xfe',b'\xfe\xed\xfa\xcf',b'\xfe\xed\xfa\xce',
                 b'\xca\xfe\xba\xbe',b'\xbe\xba\xfe\xca',b'\xca\xfe\xba\xbf',b'\xbf\xba\xfe\xca'}
        for row in rows:
            if row['type'] != 'file': continue
            data = _runtime_read_at(root,row['path'])
            if data[:4] in magic and str(app/row['path']) not in fixed:
                _tool_output(['/usr/bin/codesign','--verify','--strict','-R','='+publisher,str(app/row['path'])],app.parent)
                signing_roles.append({'path':row['path'],'requirement':'='+publisher})
        hashes = {key:_runtime_sha(_runtime_read_at(root,name)) for key,name in
            (('descriptor_sha256','Contents/Resources/Runtime/runtime.json'),
             ('observer_sha256',roles['observer']),('native_sha256',roles['native']),
             ('compatibility_sha256',roles['compatibility']))}
        _runtime_require(_runtime_inventory(app,root) == rows,'Signed app changed during final binding')
        metadata = json.loads(_runtime_read_at(root,'Contents/Resources/Runtime/runtime.json'))
        info = plistlib.loads(_runtime_read_at(root, 'Contents/Info.plist'))
        build = dict(bundle_id=info['CFBundleIdentifier'], bundle_version=info['CFBundleVersion'],
                     package_version=metadata['package_version'], source_build_id=metadata['source_build_id'])
        _runtime_require(metadata['bundle_version'] == build['bundle_version'], 'Final bundle version differs')
        compatibility = maintenance['validate_compatibility'](
            _runtime_read_at(root, roles['compatibility']), observer, build)
        git = metadata['git']
        _runtime_require(set(git) == set(maintenance['GIT_CONTRACT']) | {'input_inventory_sha256','payload_entries','payload_sha256'}
            and all(git[key] == value for key,value in maintenance['GIT_CONTRACT'].items()), 'Final Git runtime contract differs')
        bundle = _runtime_bundle()
        bundle.git_contract({key:git[key] for key in set(bundle.GIT_CONTRACT)|{'input_inventory_sha256'}},architecture='arm64')
        payload = bundle.git_payload(app/'Contents/Resources/Runtime/Git')
        _runtime_require(payload['entries'] == git['payload_entries'] and payload['sha256'] == git['payload_sha256'],
                         'Final Git payload differs')
        store_runtime = dict(git,descriptor_sha256=hashes['descriptor_sha256'],
            executable_sha256=_runtime_sha(_runtime_read_at(root,'Contents/Resources/Runtime/Git/bin/git')),
            source_build_id=metadata['source_build_id'],publisher=expected_publisher)
        archive_data = _runtime_read(archive)
        verify_maintenance_archive(archive_data, rows, app.name)
        _runtime_require(_runtime_inventory(app,root) == rows,'Signed app changed while reading archive')
        return {'schema':1,'kind':'final-maintenance-artifact-bindings','publisher':expected_publisher,
            'artifact':dict(id=_runtime_sha(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()),**hashes),
            'archive':{'path':archive.name,'sha256':_runtime_sha(archive_data)},'inventory':rows,
            'roles':dict(roles),'runtime':dict(maintenance['RUNTIME_CONTRACT']),'store_runtime':store_runtime,
            'build':build,'public_upgrade_support':compatibility['public_upgrade_support'],'signing_roles':signing_roles}
    finally:
        os.close(root)


if __name__ == '__main__':
    main()
