"""Run matched native command comparisons; preserve losses and failed validation."""
import argparse
import base64
from collections import Counter
import gzip
from datetime import datetime, timezone
import json
import hashlib
from itertools import product
import os
from pathlib import Path
import platform
import random
import re
import shutil
import stat
import subprocess
import sys
import time
import tempfile

import fileops
import native_metrics
import native_correctness
import native_fixtures
import native_report

PROFILES = {**fileops.LARGE_PROFILES, 'huge_2x10gib': {'files': 2, 'bytes': 20 * 1024**3}}

COPY_TOOLS = {
    'cp-clone': ['/bin/cp', '-cRp'],
    'cp': ['/bin/cp', '-Rp'],
    'ditto': ['/usr/bin/ditto', '--rsrc', '--extattr', '--acl'],
    'rsync': ['/usr/bin/rsync', '-a', '--extended-attributes'],
}
SCAN_FIELDS = ('files', 'directories', 'symlinks', 'other', 'logical_bytes', 'skipped_mounts')
ZPOOL = '/usr/sbin/zpool'
SENTINEL_DATA = b'keep outside linked trees\n'


def clone_pool_observation(pool, timeout):
    """Read aggregate counters outside measurement; failures remain observations."""
    fields = ('guid', 'feature@block_cloning', 'bcloneused', 'bclonesaved', 'bcloneratio')
    argv = [ZPOOL, 'get', '-Hp', '-o', 'property,value', ','.join(fields), pool]
    result = {'argv': argv, 'observed_utc': datetime.now(timezone.utc).isoformat(), 'valid': False}
    try:
        command = fileops.command(argv, check=False, timeout=min(timeout, 30))
        result.update(exit_code=command.returncode,
                      stdout_b64=base64.b64encode(command.stdout).decode('ascii'),
                      stderr_b64=base64.b64encode(command.stderr).decode('ascii'))
        guid_rows = [line.split(b'\t') for line in command.stdout.splitlines()
                     if line.split(b'\t', 1)[0] == b'guid']
        if (len(guid_rows) == 1 and len(guid_rows[0]) == 2
                and re.fullmatch(rb'[0-9]+', guid_rows[0][1]) and int(guid_rows[0][1]) > 0):
            result['guid'] = str(int(guid_rows[0][1]))
        if command.returncode or command.stderr:
            return result
        rows = [line.split('\t') for line in command.stdout.decode('ascii').splitlines()]
        if (len(rows) != len(fields) or any(len(row) != 2 for row in rows)
                or {row[0] for row in rows} != set(fields)):
            return result
        values = dict(rows)
        if ('guid' not in result
                or not all(re.fullmatch(r'[0-9]+', values[key]) for key in ('bcloneused', 'bclonesaved'))
                or values['feature@block_cloning'] not in ('enabled', 'active')):
            return result
        result.update(valid=True, feature=values['feature@block_cloning'],
                      bcloneused=int(values['bcloneused']), bclonesaved=int(values['bclonesaved']),
                      bcloneratio=values['bcloneratio'])
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as error:
        result['error'] = f'{type(error).__name__}: {error}'
        if isinstance(error, subprocess.TimeoutExpired):
            for name in ('stdout', 'stderr'):
                raw = getattr(error, name) or b''
                if isinstance(raw, str): raw = raw.encode()
                result[name + '_b64'] = base64.b64encode(raw).decode('ascii')
    return result


def clone_pool_corroboration(before, after):
    """Counter changes corroborate one pool interval, never individual extents."""
    result = {'status': 'inconclusive', 'same_pool_guid': None,
              'full_data_stream_sharing': None,
              'scope': 'First validated clone destination still present; aggregate pool counters only.'}
    if before.get('guid') is not None and after.get('guid') is not None:
        result['same_pool_guid'] = before['guid'] == after['guid']
    if (result['same_pool_guid'] is not True
            or not before.get('valid') or not after.get('valid')):
        return result
    result['delta'] = {key: after[key] - before[key] for key in ('bcloneused', 'bclonesaved')}
    if after['feature'] == 'active' and all(value > 0 for value in result['delta'].values()):
        result['status'] = 'corroborated'
    return result


def compress_scan_stdout(row):
    """Retain exact stdout compactly before checkpointing; return bytes for parsing."""
    raw = base64.b64decode(row.pop('stdout_b64'), validate=True)
    row.pop('stdout', None)
    row.update(stdout_gzip_b64=base64.b64encode(gzip.compress(raw, mtime=0)).decode('ascii'),
               stdout_sha256=hashlib.sha256(raw).hexdigest(), stdout_bytes=len(raw))
    return raw


def parse_scan_output(method, output, root_device):
    """Validate raw numeric output after timing; names never enter the stat protocol."""
    if method == 'stallionfs':
        def unique_fields(pairs):
            result = dict(pairs)
            if len(result) != len(pairs):
                raise ValueError('Duplicate scan counter')
            return result
        counts = json.loads(output, object_pairs_hook=unique_fields)
    elif method == 'find-stat':
        counts = dict.fromkeys(SCAN_FIELDS, 0)
        if output and not output.endswith(b'\n'):
            raise ValueError('Incomplete stat record')
        for line in output.split(b'\n')[:-1]:
            if not re.fullmatch(rb'[0-7]+\t-?[0-9]+\t-?[0-9]+', line):
                raise ValueError('Invalid stat record')
            mode, size, device = line.split(b'\t')
            mode, size, device = int(mode, 8), int(size), int(device)
            kind = stat.S_IFMT(mode)
            if (not 0 <= mode <= 0xffff or not -(1 << 63) <= size < 1 << 63
                    or not -(1 << 31) <= device < 1 << 31
                    or kind not in {stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK,
                                    stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK}):
                raise ValueError('Invalid stat type or numeric range')
            if kind == stat.S_IFREG:
                if size < 0: raise ValueError('Negative regular-file size')
                counts['files'] += 1
                counts['logical_bytes'] += size
            elif kind == stat.S_IFDIR:
                counts['directories'] += 1
                counts['skipped_mounts'] += (device & 0xffffffff) != (root_device & 0xffffffff)
            elif kind == stat.S_IFLNK:
                counts['symlinks'] += 1
            else:
                counts['other'] += 1
    else:
        raise ValueError('Unknown scan method')
    if (type(counts) is not dict or set(counts) != set(SCAN_FIELDS)
            or any(type(value) is not int or not 0 <= value < 1 << 64 for value in counts.values())):
        raise ValueError('Expected exactly six unsigned 64-bit scan counters')
    return counts


def arguments(method, operation, binary, source, destination, jobs=None):
    if operation not in ('clone', 'copy', 'move', 'delete', 'scan'):
        raise ValueError('Unknown operation')
    options = ['--jobs', str(jobs)] if jobs is not None and operation != 'move' else []
    if method == 'gnu-cp' and operation == 'copy':
        return ['/bin/cp', '-a', '--reflink=never', '--', str(source), str(destination)]
    if method == 'gnu-cp-reflink' and operation == 'clone':
        return ['/bin/cp', '-a', '--reflink=always', '--', str(source), str(destination)]
    if operation == 'scan':
        if method == 'stallionfs':
            return [str(binary), '--json', 'scan'] + options + [str(source)]
        if method != 'find-stat': raise ValueError('Unknown scan reference')
        return ['/usr/bin/find', '-P', '-x', str(source), '-mindepth', '1',
                '-exec', '/usr/bin/stat', '-f', '%Op%t%Dz%t%Dd', '--', '{}', '+']
    if method == 'stallionfs':
        return ([str(binary), operation] + options + [str(source), str(destination)] if operation in ('clone', 'copy', 'move') else
                [str(binary), 'delete', '--recursive'] + options + [str(source)])
    if operation == 'clone':
        args = COPY_TOOLS[method] + [str(source), str(destination)]
        if method == 'rsync' and source.is_dir():
            args[-2] += '/'
        return args
    if operation == 'copy' and method == 'cp':
        return COPY_TOOLS['cp'] + [str(source), str(destination)]
    if operation == 'move' and method == 'move':
        return ['/bin/mv', '-n', str(source), str(destination)]
    if operation == 'delete' and method == 'delete':
        return ['/bin/rm', '-rf', str(source)]
    raise ValueError('Unknown operation reference')


def cache_prepare(mode, timeout):
    if mode == 'warm':
        # The immediately preceding validated snapshot already read every byte.
        return {'mode': mode, 'policy': 'full read during validated before snapshot; residency not guaranteed for trees larger than RAM'}
    result = fileops.command(['/usr/bin/sudo', '-n', '/usr/sbin/purge'], check=False, timeout=timeout)
    return {'mode': mode, 'exit_code': result.returncode,
            'stderr': result.stderr.decode(errors='replace'),
            'policy': 'purge requested; device caches and complete eviction are not observable'}


def restore_setup_symlink_times(target, expected, setup_entries=None):
    """Restore symlink modification times on disposable ditto operands only."""
    repairs = []
    source_inodes = {tuple(entry['device_inode']) for entry in expected['entries'].values()}
    for name, entry in expected['entries'].items():
        if entry['kind'] != 'symlink': continue
        path = target / name
        before = path.lstat()
        if setup_entries is not None:
            fileops.require(setup_entries.get(name) == entry_id(before), 'Setup symlink changed before restoration')
        fileops.require(stat.S_ISLNK(before.st_mode) and os.readlink(os.fsencode(path)).hex() == entry['symlink_bytes'],
                        'Setup symlink changed before timestamp restoration')
        fileops.require((before.st_dev, before.st_ino) not in source_inodes, 'Setup symlink aliases a source inode')
        if before.st_mtime_ns == entry['mtime_ns']: continue
        os.utime(path, ns=(before.st_atime_ns, entry['mtime_ns']), follow_symlinks=False)
        after = path.lstat()
        fileops.require((after.st_dev, after.st_ino, after.st_mode) == (before.st_dev, before.st_ino, before.st_mode)
                        and os.readlink(os.fsencode(path)).hex() == entry['symlink_bytes']
                        and after.st_mtime_ns == entry['mtime_ns'], 'Setup symlink timestamp restoration failed')
        repairs.append({'path': name, 'before_mtime_ns': before.st_mtime_ns, 'after_mtime_ns': after.st_mtime_ns})
    return repairs


def require_fixture_base(base, identity):
    current = base.lstat()
    fileops.require(stat.S_ISDIR(current.st_mode) and current.st_uid == os.getuid()
                    and stat.S_IMODE(current.st_mode) == 0o700 and entry_id(current) == entry_id(identity),
                    f'Fixture base identity changed: {base}')


def entry_id(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_uid, info.st_gid


def snapshot_ids(snapshot):
    kinds = {'directory': stat.S_IFDIR, 'file': stat.S_IFREG, 'symlink': stat.S_IFLNK}
    return {name: (*entry['device_inode'], kinds.get(entry['kind'], entry.get('special_type')), entry['uid'], entry['gid'])
            for name, entry in snapshot['entries'].items()}


def require_link_count(name, observed, internal):
    fileops.require(observed == internal,
                    f'Unaccounted hard link at {name or "."}: {observed} links for {internal} fixture names')


def internal_links(entries):
    # Directory link counts include filesystem-managed names such as "..".
    return Counter(identity for identity in entries.values() if identity[2] != stat.S_IFDIR)


def require_snapshot_links(snapshot, entries):
    counts = internal_links(entries)
    for relative, identity in entries.items():
        if identity[2] != stat.S_IFDIR:
            require_link_count(relative, snapshot['entries'][relative].get('link_count'), counts[identity])


def destination_manifest(snapshot, layout, protected, *, moved):
    entries = snapshot_ids(snapshot)
    for relative, value in entries.items():
        fileops.require(relative in layout and value[2:] == layout[relative][2:]
                        and (value == layout[relative] if moved else value not in protected),
                        f'Unaccounted destination entry: {relative or "."}')
    require_snapshot_links(snapshot, entries)
    return entries


def source_cleanup_metadata(root, source, entries, snapshot):
    """Key the original source snapshot and wrapper metadata by cleanup path."""
    if root == source:
        return snapshot['entries']
    prefix = str(source.relative_to(root))
    verified = {os.path.join(prefix, name) if name else prefix: row
                for name, row in snapshot['entries'].items()}
    kinds = {stat.S_IFDIR: 'directory', stat.S_IFREG: 'file', stat.S_IFLNK: 'symlink'}
    for name, identity in entries.items():
        if name in verified:
            continue
        info = (root / name).lstat()
        fileops.require(entry_id(info) == identity, f'Fixture entry identity changed: {name or "."}')
        verified[name] = {'kind': kinds.get(identity[2], 'special'), 'mtime_ns': info.st_mtime_ns,
                          'ctime_ns': info.st_ctime_ns, 'size': info.st_size, 'link_count': info.st_nlink}
    return verified


def open_cleanup_alias(parent, name, kind):
    """Hold the inode across unlink, including a symlink itself."""
    if hasattr(os, 'O_PATH'):
        flags = os.O_PATH | os.O_NOFOLLOW
    else:
        # Darwin may require read access even for an event-only descriptor.
        # A name replaced by a FIFO must not stall the identity check.
        fileops.require(hasattr(os, 'O_EVTONLY') and kind in (stat.S_IFREG, stat.S_IFLNK, stat.S_IFIFO),
                        f'Cannot safely open hard link for cleanup: {name}')
        if kind == stat.S_IFLNK:
            fileops.require(hasattr(os, 'O_SYMLINK'), f'Cannot safely open symbolic link: {name}')
            flags = os.O_EVTONLY | os.O_SYMLINK | os.O_NONBLOCK
        else:
            flags = os.O_EVTONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    return os.open(name, flags, dir_fd=parent)


def checked_directory_stat(fd, identity, name):
    info = os.fstat(fd)
    fileops.require(entry_id(info) == identity, f'Fixture directory changed: {name or "."}')
    return info


def walk_entries(parent, name, relative, expected=None, remove=False, links=None, verified=None,
                 changed_times=None):
    """Visit by directory descriptor. Never descend through a link or an unrecognized entry."""
    if remove:
        fileops.require(expected is not None, 'Cleanup requires a fixture manifest')
    if expected is not None and links is None:
        links = internal_links(expected)
    if verified is not None and changed_times is None:
        changed_times = {}

    def check_identity(info):
        identity = entry_id(info)
        if expected is not None:
            fileops.require(expected.get(relative) == identity, f'Fixture entry identity changed: {name}')
            if identity[2] != stat.S_IFDIR:
                require_link_count(name, info.st_nlink, links[identity])
        return identity

    def require_metadata(info, path):
        row = verified[path]
        times = changed_times.get(entry_id(info), (row['mtime_ns'], row['ctime_ns']))
        fileops.require((info.st_mtime_ns, info.st_ctime_ns) == times
                        and (not stat.S_ISREG(info.st_mode) or info.st_size == row['size']),
                        f'{row["kind"].capitalize()} changed after validation: {path or "."}')

    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    identity = check_identity(info)
    kind = identity[2]
    if verified is not None and (remove or kind != stat.S_IFDIR):
        require_metadata(info, relative)
    if kind == stat.S_IFDIR:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            checked_directory_stat(fd, identity, name)
            for child in os.listdir(fd):
                key = f'{relative}/{child}' if relative else child
                yield from walk_entries(fd, child, key, expected, remove, links, verified, changed_times)
        finally:
            os.close(fd)
        if verified is not None and not remove:
            # Report changed descendant identities before their parent's timestamps.
            require_metadata(info, relative)
    if remove:
        parent_path = relative.rpartition('/')[0]
        check_parent = verified is not None and bool(relative)
        alias_fd = None
        try:
            if verified is not None and kind != stat.S_IFDIR and links[identity] > 1:
                alias_fd = open_cleanup_alias(parent, name, kind)
                held = os.fstat(alias_fd)
                check_identity(held)
                require_metadata(held, relative)
            if check_parent:
                parent_info = checked_directory_stat(parent, expected[parent_path], parent_path)
                require_metadata(parent_info, parent_path)
            final = os.stat(name, dir_fd=parent, follow_symlinks=False)
            fileops.require(check_identity(final) == identity, f'Fixture entry changed during cleanup: {name}')
            if verified is not None:
                require_metadata(final, relative)
            if kind == stat.S_IFDIR:
                os.rmdir(name, dir_fd=parent)
            else:
                os.unlink(name, dir_fd=parent)
                links[identity] -= 1
            if check_parent:
                # Only a successful removal of a direct child advances these timestamps.
                parent_info = checked_directory_stat(parent, expected[parent_path], parent_path)
                changed_times[expected[parent_path]] = (parent_info.st_mtime_ns, parent_info.st_ctime_ns)
            if alias_fd is not None:
                survivor = os.fstat(alias_fd)
                check_identity(survivor)
                row = verified[relative]
                fileops.require(survivor.st_mtime_ns == row['mtime_ns']
                                and (kind != stat.S_IFREG or survivor.st_size == row['size']),
                                f'{row["kind"].capitalize()} changed during unlink: {relative}')
                changed_times[identity] = (row['mtime_ns'], survivor.st_ctime_ns)
            elif verified is not None:
                changed_times.pop(identity, None)
        finally:
            if alias_fd is not None:
                os.close(alias_fd)
    yield relative, identity


def check_owned(binary, base, identity, roots, *, keep, sentinel_stream, remove=False, snapshots=None):
    """Verify each manifest and all root names before optionally removing the manifested trees."""
    require_fixture_base(base, identity)
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fileops.require(entry_id(identity) == entry_id(os.fstat(fd)), 'Fixture base identity changed')
        expected = set(keep) | {name for name, entries in roots.items() if entries}
        passes = (False, True) if remove and any(roots.values()) else (False,)
        for unlink in passes:
            fileops.no_mounts_below(binary, base)
            require_fixture_base(base, identity)
            fileops.require(set(os.listdir(fd)) == expected, 'Unexpected operation path in fixture root')
            for name, original in keep.items():
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                fileops.require(entry_id(info) == original,
                                f'Fixture entry identity changed: {name}')
                if original[2] != stat.S_IFDIR:
                    require_link_count(name, info.st_nlink, 1)
            fileops.require(os.pread(sentinel_stream.fileno(), len(SENTINEL_DATA) + 1, 0) == SENTINEL_DATA,
                            'Fixture sentinel contents changed')
            for name, entries in roots.items():
                if entries:
                    verified = snapshots.get(name) if snapshots else None
                    count = sum(1 for _ in walk_entries(fd, name, '', entries, unlink, verified=verified))
                    fileops.require(count == len(entries), f'Fixture entries missing: {name}')
                else:
                    try:
                        os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    raise RuntimeError(f'Unexpected operation path: {name}')
    finally:
        os.close(fd)


def preserved(result):
    if 'passed' in result:
        return result['passed'] is True
    return (result.get('strict_equal') is True and result.get('sparse_preserved') is True
            and result.get('independent_clone', True) is True
            and result.get('move_identity', True) is True
            and result.get('move_source_absent', True) is True)


def summarize_report(rows, required_samples, *, native_only=False):
    groups = {}
    for row in rows:
        key = tuple(row[field] for field in ('run', 'fixture', 'operation', 'reference', 'cache', 'phase'))
        groups.setdefault(key, []).append(row)
    result = []
    for key, values in groups.items():
        if native_only:
            valid = [row for row in values if row.get('ok') is True and row.get('validated') is True
                     and not row.get('completion_uncertain')]
            result.append(dict(zip(('run', 'fixture', 'operation', 'reference', 'cache', 'phase'), key)) | {
                'kind': 'descriptive', 'method': key[3], 'expected_samples': required_samples,
                'complete': (len(valid) == len(values) == required_samples
                             and {row['sample'] for row in valid} == set(range(required_samples))),
                'excluded_samples': [row['sample'] for row in values if row not in valid],
                'metrics': {metric: native_metrics.summarize(row[metric] for row in valid) if len(valid) >= 10 else None
                            for metric in native_metrics.PHASE_METRICS[key[-1]]}})
            continue
        native = [row for row in values if row['method'] != 'stallionfs']
        candidate = [row for row in values if row['method'] == 'stallionfs']
        comparisons = {metric: native_metrics.compare_paired(native, candidate, metric)
                       for metric in native_metrics.PHASE_METRICS[key[-1]]}
        result.append(dict(zip(('run', 'fixture', 'operation', 'reference', 'cache', 'phase'), key)) | {
            'expected_pairs': required_samples, 'complete': len(native) == len(candidate) == required_samples,
            'metrics': comparisons})
    return result


def main():
    system = platform.system()
    linux = system == 'Linux'
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, required=not linux)
    p.add_argument('--scratch', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--samples', type=int, default=10)
    p.add_argument('--runs', type=int, default=1 if linux else 3, help='Collection repetitions; Linux admits one native-only run')
    p.add_argument('--cache', nargs='+', choices=['warm', 'cold'], default=['warm'] if linux else ['warm', 'cold'])
    p.add_argument('--fixtures', nargs='+', choices=[*fileops.SAMPLES, *PROFILES, *native_fixtures.PROFILES, *native_fixtures.SCAN_PROFILES, 'installed_dependencies'],
                   default=['docs_5k_100mb'] if linux else list(fileops.SAMPLES) + list(PROFILES) + list(native_fixtures.PROFILES))
    p.add_argument('--copy-tools', nargs='+', choices=list(COPY_TOOLS), default=['cp'] if linux else list(COPY_TOOLS),
                   help='Linux: docs copy/cp or clone/cp-clone, dependencies_100k copy/cp; macOS clone references and ordinary cp -Rp')
    p.add_argument('--operations', nargs='+', choices=['clone', 'copy', 'move', 'delete', 'scan'], default=['copy'] if linux else ['clone', 'move', 'delete'])
    p.add_argument('--jobs', type=int, choices=range(1, 5), help='Explicit StallionFS worker count for clone, copy, delete and scan')
    p.add_argument('--node', type=Path, help='Node executable for installed_dependencies')
    p.add_argument('--npm', type=Path, help='npm CLI JavaScript entrypoint for installed_dependencies')
    p.add_argument('--npm-cache', type=Path, help='Existing isolated offline npm cache')
    p.add_argument('--timeout', type=float, default=600)
    a = p.parse_args()
    for selection in (a.fixtures, a.operations, a.cache, a.copy_tools):
        fileops.require(len(selection) == len(set(selection)), 'Duplicate benchmark selectors are not allowed')
    fileops.require(system in ('Darwin', 'Linux'), 'macOS or Linux is required')
    if linux:
        fileops.require((a.fixtures, a.operations, a.copy_tools) in (
                            (['docs_5k_100mb'], ['copy'], ['cp']),
                            (['docs_5k_100mb'], ['clone'], ['cp-clone']),
                            (['dependencies_100k'], ['copy'], ['cp'])) and a.cache == ['warm']
                        and a.samples == 10 and a.runs == 1
                        and all(value is None for value in (a.binary, a.jobs, a.node, a.npm, a.npm_cache)),
                        'Linux admits only warm docs_5k_100mb copy/cp or clone/cp-clone, or dependencies_100k copy/cp, 10 samples per phase, one run and no binary, jobs or install arguments')
    else:
        fileops.require(a.binary is not None, 'An installed executable is required')
    fileops.require(a.samples >= 10 and a.runs >= 1, 'At least 10 samples and 1 collection run are required')
    fileops.require(0 < a.timeout < float('inf'), 'Timeout must be finite and positive')
    linux_clone = linux and a.operations == ['clone']
    scan_mode = 'scan' in a.operations
    scan_fixtures = [name in native_fixtures.SCAN_PROFILES for name in a.fixtures]
    fileops.require((scan_mode and a.operations == ['scan'] and all(scan_fixtures)) or
                    (not scan_mode and not any(scan_fixtures)),
                    'Select --operations scan only with scan_flat_20k, scan_nested_20k or scan_deep40_20k')
    binary, scratch = (None if linux else a.binary.resolve(strict=True)), a.scratch.resolve(strict=True)
    if binary is not None:
        fileops.require(binary.is_file() and os.access(binary, os.X_OK), 'An installed executable is required')
    if 'installed_dependencies' in a.fixtures:
        fileops.require(all((a.node, a.npm, a.npm_cache)), 'installed_dependencies requires --node, --npm and --npm-cache')
    output = a.output.absolute()
    fileops.require(output.parent.is_dir() and not os.path.lexists(output), 'Use a new output file')
    inventory = fileops.linux_mounts() if linux else json.loads(fileops.command([binary, '--json', 'volumes']).stdout)
    volume = (fileops.linux_scratch_volume(inventory, scratch) if linux else fileops.scratch_volume(inventory, scratch))
    sources = fileops.fingerprint_sources()
    sources.update({x.name: fileops.digest(x) for x in Path(__file__).parent.glob('native_*.py')})
    if 'installed_dependencies' in a.fixtures:
        sources.update({'tests/perf/fixture/'+name: fileops.digest(Path(__file__).parent/'fixture'/name) for name in native_fixtures.LOCKED_FILES})
    if linux:
        executables = {path: fileops.digest(Path(path)) for path in ('/bin/cp', '/usr/bin/time', volume['zfs_executable'])}
        if linux_clone: executables[ZPOOL] = fileops.digest(Path(ZPOOL))
        versions = {path: fileops.command([path, '--version'], environment={**os.environ, 'LC_ALL': 'C'}).stdout.decode(errors='replace').strip()
                    for path in ('/bin/cp', '/usr/bin/time')}
        fileops.require(versions['/bin/cp'].startswith('cp (GNU coreutils)')
                        and 'GNU Time' in versions['/usr/bin/time'], 'GNU cp and GNU time are required')
    else:
        helper = binary.with_name('stallionfs-python')
        fileops.require(helper.is_file(), 'Installed Python helper is missing')
        executables = {str(binary): fileops.digest(binary), str(helper): fileops.digest(helper)}
        for tool in [*COPY_TOOLS.values(), ['/bin/mv'], ['/bin/rm'], ['/usr/bin/time'], ['/bin/chmod']]:
            executables[tool[0]] = fileops.digest(Path(tool[0]))
    if scan_mode:
        executables.update({path: fileops.digest(Path(path)) for path in ('/usr/bin/find', '/usr/bin/stat')})
    report = {'schema': 1, 'version': None if linux else fileops.command([binary, '--version']).stdout.decode().strip(), 'status': 'running', 'passed': False, 'all_metrics_won': False,
              'cold_cache_unavailable': None, 'cleanup_passed': False,
              'timestamp': datetime.now(timezone.utc).isoformat(), 'system': platform.platform(),
              'source_sha256': sources, 'executables': executables, 'volume': volume,
              'selection': {key: str(value) if isinstance(value, Path) else value for key, value in vars(a).items() if value is not None} | {'scratch': str(scratch), 'output': str(output)},
              'limits': [
                  'A collection run is not full-suite acceptance; three consecutive complete campaigns are required.',
                  'Direct timing and wrapped resource samples are separate phases; read-only scans reuse a verified source.',
                  'Move/delete operands use ditto with no-follow symlink timestamp restoration, then strict independence and source checks before timing.',
                  'Direct CPU covers reaped children, not unrelated filesystem services.',
                  'Resource-pass CPU counters may round short commands to zero; this cannot establish a CPU win.',
                  'Block I/O counters are not physical device byte counts or APFS sharing measurements.',
                  'Source hashing may change access times, which are excluded; source identity and change times remain checked.',
                  'This runner covers copy, move, delete and opt-in scans, not the whole native-tool matrix.']}
    if binary is not None: report['selection']['binary'] = str(binary)
    if linux:
        memory = re.findall(r'^MemTotal:\s+([0-9]+) kB$', Path('/proc/meminfo').read_text(), flags=re.MULTILINE)
        fileops.require(len(memory) == 1 and int(memory[0]) > 0, 'Guest memory inventory unavailable')
        report.pop('version'); report.pop('all_metrics_won')
        report.update(benchmark=('Linux/OpenZFS native required-reflink clone' if linux_clone else
                                 'Linux/OpenZFS native ordinary copy'), tool_versions=versions,
                      environment={'kernel': platform.release(), 'machine': platform.machine(),
                                   'cpu_count': os.cpu_count(), 'memory_bytes': int(memory[0]) * 1024,
                                   'host_storage': 'unobserved by guest', 'whole_system_memory': 'unobserved'},
                      limits=[
                          'One native GNU cp method; descriptive statistics only, with no paired verdict or product comparison.',
                          'Direct timing and GNU time resource samples are separate phases; both include process startup.',
                          'Warm means the preceding validated snapshot read every byte; residency is not guaranteed.',
                          'RSS is the measured process peak and excludes ZFS ARC, kernel and host caches.',
                          'Block I/O values remain operation counts, not physical device bytes.',
                          'Allocation is observed with st_blocks; it is not assumed dense or exclusive physical storage.',
                          'Linux POSIX ACLs and user xattrs do not establish Darwin ACL or resource-fork preservation.',
                          'Guest measurements do not establish host storage backing or whole-system memory usage.'])
        if linux_clone:
            report['limits'].extend([
                'Required-reflink API acceptance and strict copy correctness are separate from aggregate pool-counter corroboration.',
                'Stale or unavailable pool counters do not negate API acceptance; physical optimization remains inconclusive without corroboration.',
                'Pool counters do not establish per-file full physical sharing, exclusive storage savings or causal performance benefits.'])
    report['limits'].append('Cleanup checks entry identities, types, names and current mounts before removal. '
                            'Source cleanup also checks the original modification and change times and regular file sizes. '
                            'Paths and mounts can still change between those checks and deletion.')
    report['limits'].append('After cache preparation the runner rechecks mounts, directory names and inode metadata '
                            'before each mutating command. Move and delete also recheck file sizes and modification and '
                            'status change times. This reads no operand payload and can warm executable and '
                            'filesystem metadata caches outside timing. Enrichment and native commands require a stable private fixture between '
                            'the last ownership check and path use.')
    if scan_mode:
        report['limits'].extend([
            'Scan fixtures reuse scan.py\'s flat, nested and deep40 layouts with 20,000 generated files and unchanged special entries.',
            'find/stat includes batched stat startup, extra lookups and per-entry numeric output; count parsing is outside timing. StallionFS aggregates inside its command.',
            'Scan stdout is retained as gzip (mtime=0) then base64, with uncompressed SHA-256 and byte length; compression is outside timing.',
            'Scan CPU includes waited stat descendants; RSS is the largest individual process peak, not combined process-tree memory or capture-buffer memory.',
            'Scan equivalence covers stable owned trees; it does not establish equal behavior during concurrent path replacement.'])
    journal = native_report.ReportJournal(output)
    counts = dict.fromkeys(('rows', 'preparation', 'metadata_preparation', 'comparisons', 'unavailable'), 0)
    pending = {}
    all_rows_valid = True
    journal_failed = False
    def append(kind, index, value):
        nonlocal journal_failed
        try:
            journal.append(kind, index, value)
        except BaseException:
            journal_failed = True
            raise
    def record(kind, value, *, active=False):
        index = counts[kind]
        counts[kind] += 1
        if active:
            if kind in pending: raise RuntimeError('Previous report record is still active')
            pending[kind] = (index, value)
        else:
            append(kind, index, value)
    def checkpoint():
        nonlocal journal_failed
        try:
            for kind, (index, value) in pending.items():
                append(kind, index, value)
            journal.checkpoint(report)
        except BaseException:
            journal_failed = True
            raise
    def release(kind):
        # Call only after the current mutation has been checkpointed.
        pending.pop(kind, None)
    base = identity = sentinel_stream = sentinel_id = None
    source_pending = False
    uncertain = False
    rng = random.Random(20261010)
    blocked_methods = set()
    cold_unavailable = None
    try:
        checkpoint()
        base = Path(tempfile.mkdtemp(prefix='native-suite-', dir=scratch))
        identity = base.lstat()
        report['fixture_root'] = str(base)
        checkpoint()
        sentinel = base / 'outside-sentinel'
        sentinel_stream = sentinel.open('x+b', buffering=0)
        sentinel_id = entry_id(os.fstat(sentinel_stream.fileno()))
        fileops.require(sentinel_stream.write(SENTINEL_DATA) == len(SENTINEL_DATA), 'Incomplete fixture sentinel')
        for run in range(a.runs):
            for name in a.fixtures:
                source_pending = True
                fileops.no_mounts_below(binary, base)
                bound = {}
                def bind(path, *, tree=False, stream=None):
                    value = entry_id(path.lstat() if stream is None else os.fstat(stream.fileno()))
                    fileops.require(bound.setdefault(path, value) == value, f'Fixture setup identity changed: {path}')
                    if tree:  # Completed Git or npm output inside its dedicated directory.
                        fileops.require(value[2] == stat.S_IFDIR, f'Invalid fixture output: {path}')
                        fileops.no_mounts_below(binary, base)
                        for key, observed in walk_entries(None, path, ''):
                            fileops.require(bound.setdefault(path / key, observed) == observed,
                                            f'Fixture output identity changed: {path / key}')
                if name in native_fixtures.SCAN_PROFILES:
                    fileops.require(shutil.disk_usage(scratch).free >= fileops.HEADROOM, 'Insufficient scan fixture space')
                    source = base / name
                    expected_scan = native_fixtures.scan_fixture(source, 20000, native_fixtures.SCAN_PROFILES[name], bind=bind)
                elif name == 'installed_dependencies':
                    fileops.require(shutil.disk_usage(scratch).free >= fileops.HEADROOM, 'Insufficient dependency preparation headroom')
                    preparation = {'run': run, 'fixture': name, 'status': 'preparing'}
                    record('preparation', preparation, active=True); checkpoint()
                    source = native_fixtures.installed_dependencies(base/name, node=a.node, npm=a.npm, cache=a.npm_cache,
                        receipt=preparation, checkpoint=checkpoint, timeout=a.timeout, bind=bind)
                elif name in native_fixtures.PROFILES:
                    spec = native_fixtures.PROFILES[name]
                    reserve = (2 * spec['files'] * spec['width'] * spec['height'] * 3 + fileops.HEADROOM
                               if name == 'photo_library' else fileops.HEADROOM)
                    fileops.require(shutil.disk_usage(scratch).free >= reserve, f'Insufficient space for {name}')
                    source = (native_fixtures.photo_library(base / name, bind=bind, **spec) if name == 'photo_library'
                              else native_fixtures.deep_tree(base / name, bind=bind, **spec))
                elif name in fileops.SAMPLES:
                    fileops.require(shutil.disk_usage(scratch).free >= fileops.HEADROOM, 'Insufficient free space')
                    source = fileops.fixtures(base, [name], bind=bind)[name]
                else:
                    spec = PROFILES[name]
                    reserve = (4 if name.startswith('git_') else 2) * spec['bytes'] + spec['files'] * 8192 + fileops.HEADROOM
                    fileops.require(shutil.disk_usage(scratch).free >= reserve, f'Insufficient space for {name}')
                    source = fileops.large_fixture(base, name, spec, bind=bind)
                cleanup_root = source if source.parent == base else source.parent
                fileops.require(cleanup_root.parent == base and cleanup_root in bound and source in bound,
                                'Unbound fixture source or container')
                def relative_entries(root):
                    return {str(path.relative_to(root)) if path != root else '': value
                            for path, value in bound.items() if path == root or root in path.parents}
                metadata = {'run': run, 'fixture': name, 'kind': 'metadata-enrichment', 'status': 'preparing', 'seed': {}}
                record('metadata_preparation', metadata, active=True)
                uncertain = True
                checkpoint()
                sentinel_keep = {sentinel.name: sentinel_id}
                try:
                    check_owned(binary, base, identity, {cleanup_root.name: relative_entries(cleanup_root)},
                                keep=sentinel_keep, sentinel_stream=sentinel_stream)
                except BaseException as error:
                    metadata.update(status='failed', ownership_error=str(error))
                    raise
                native_fixtures.enrich_metadata(
                    source, receipt=metadata['seed'], bind=bind, scan_layout=native_fixtures.SCAN_PROFILES.get(name),
                    precision_links=native_fixtures.precision_link_paths(name))
                checkpoint()
                snapshot_options = {'allow_special': True} if scan_mode else {}
                expected = native_correctness.snapshot(source, **snapshot_options)
                source_layout = snapshot_ids(expected)
                require_snapshot_links(expected, source_layout)
                fileops.require(source_layout == relative_entries(source), 'Fixture source entries changed during setup')
                source_entries = relative_entries(cleanup_root) if cleanup_root != source else source_layout
                source_metadata = source_cleanup_metadata(cleanup_root, source, source_entries, expected)
                protected = set(source_entries.values()) | {sentinel_id, entry_id(identity)}
                sample_keep = {cleanup_root.name: source_entries[''], sentinel.name: sentinel_id}
                bound.clear()
                metadata['coverage'] = native_fixtures.verify_metadata_coverage(
                    expected, metadata['seed'], precision_links=native_fixtures.precision_link_paths(name),
                    precision_scope='scan-only' if scan_mode else 'copy-clone')
                fileops.require(metadata['coverage']['populated'] is True, 'Metadata coverage incomplete')
                metadata['status'] = 'prepared'
                checkpoint()
                release('metadata_preparation')
                uncertain = False
                if name == 'installed_dependencies':
                    preparation['manifest_sha256'] = hashlib.sha256(json.dumps(expected, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                    regular = [entry for entry in expected['entries'].values() if entry['kind'] == 'file']
                    preparation.update(regular_files=len(regular), logical_bytes=sum(entry['size'] for entry in regular))
                    checkpoint()
                    release('preparation')
                for operation in a.operations:
                    references = (['gnu-cp-reflink' if linux_clone else 'gnu-cp'] if linux else ['find-stat'] if operation == 'scan' else a.copy_tools if operation == 'clone' else
                                  ['cp'] if operation == 'copy' else [operation])
                    for reference in references:
                        for cache, phase in product(a.cache, native_metrics.PHASE_METRICS):
                            selected_methods = [reference] if linux else [reference, 'stallionfs']
                            failed = [method for method in selected_methods
                                      if (name, operation, method) in blocked_methods]
                            if failed:
                                record('unavailable', dict(run=run, fixture=name, operation=operation,
                                    reference=reference, cache=cache, phase=phase, failed_methods=failed,
                                    reason=('method unavailable after failure; no retry' if linux else
                                            'pair unavailable after a method failed; neither side repeated')))
                                continue
                            if cache == 'cold' and cold_unavailable is not None:
                                record('unavailable', dict(run=run, fixture=name, operation=operation, reference=reference, cache=cache, phase=phase, reason=cold_unavailable))
                                continue
                            group_rows = []
                            for sample in range(a.samples):
                                methods = selected_methods.copy(); rng.shuffle(methods)
                                for method in methods:
                                    case = (name, operation, method)
                                    if any((name, operation, member) in blocked_methods for member in methods):
                                        break
                                    target, dest = base / 'target', base / 'destination'
                                    fileops.require(not os.path.lexists(target) and not os.path.lexists(dest), 'Stale operation paths')
                                    operand, setup = source, None
                                    key = dict(run=run, fixture=name, operation=operation, reference=reference,
                                               cache=cache, phase=phase, sample=sample, method=method)
                                    if operation in ('move', 'delete'):
                                        # Setup stays outside timing and does not prelaunch the measured candidate.
                                        setup = key | {'argv': ['/usr/bin/ditto', '--rsrc', '--extattr', '--acl', str(source), str(target)],
                                                       'exit_code': None, 'validated': False}
                                        uncertain = True
                                        record('preparation', setup, active=True); checkpoint()
                                        prepared = fileops.command(setup['argv'], check=False, timeout=a.timeout)
                                        setup.update(exit_code=prepared.returncode,
                                                     stdout_b64=base64.b64encode(prepared.stdout).decode('ascii'),
                                                     stderr_b64=base64.b64encode(prepared.stderr).decode('ascii'))
                                        if prepared.returncode:
                                            uncertain = True
                                            raise RuntimeError('Operand preparation failed; receipt and fixture retained')
                                        setup_root_id = entry_id(target.lstat())
                                        fileops.no_mounts_below(binary, base)
                                        setup_entries = dict(walk_entries(None, target, ''))
                                        fileops.require(setup_entries[''] == setup_root_id, 'Fixture setup identity changed')
                                        if any(entry['kind'] == 'symlink' for entry in expected['entries'].values()):
                                            check_owned(binary, base, identity, {
                                                cleanup_root.name: source_entries, 'target': setup_entries},
                                                keep=sentinel_keep, sentinel_stream=sentinel_stream)
                                        setup['symlink_timestamp_repairs'] = restore_setup_symlink_times(
                                            target, expected, setup_entries)
                                        operand = target
                                    argv = arguments(method, operation, binary, operand, dest, jobs=a.jobs)
                                    report['active_operation'] = key | {'argv': argv, 'state': 'source validation, cache preparation or command pending'}
                                    checkpoint()
                                    if linux_clone: uncertain = True
                                    before = native_correctness.snapshot(operand, **snapshot_options)
                                    setup_correctness = (native_correctness.verify_source(expected, before) if scan_mode else
                                                         native_correctness.verify_clone(expected, before) if setup else
                                                         native_correctness.compare(expected, before))
                                    if setup is not None:
                                        setup.update(correctness=setup_correctness, validated=preserved(setup_correctness))
                                        if not setup['validated']:
                                            raise RuntimeError('Setup did not preserve the source fixture; evidence retained')
                                        setup['source_verification'] = native_correctness.verify_source(
                                            expected, native_correctness.snapshot(source))
                                        setup['validated'] &= setup['source_verification']['unchanged']
                                        if not setup['validated']:
                                            raise RuntimeError('Setup changed the source fixture; evidence retained')
                                        fileops.require(snapshot_ids(before) == setup_entries
                                                        and protected.isdisjoint(setup_entries.values()),
                                                        'Fixture setup identity changed')
                                        uncertain = False
                                    if scan_mode and not setup_correctness['unchanged']:
                                        report['source_precheck_failure'] = setup_correctness
                                        raise RuntimeError('Scan source changed before measurement; preserved for inspection')
                                    fileops.require(scan_mode or preserved(setup_correctness), 'Setup did not preserve the source fixture')
                                    snapshots = {'target': before['entries']} if setup else {}
                                    conditioning = cache_prepare(cache, a.timeout)
                                    if cache == 'cold' and conditioning['exit_code']:
                                        cold_unavailable = 'cache purge unavailable; no further purge retries'
                                        report['cold_cache_unavailable'] = cold_unavailable
                                        record('unavailable', key | {'reason': cold_unavailable, 'cache_receipt': conditioning})
                                        check_owned(binary, base, identity, {
                                            'target': setup_entries if setup else {}, 'destination': {}},
                                            keep=sample_keep, sentinel_stream=sentinel_stream, remove=True,
                                            snapshots=snapshots)
                                        report.pop('active_operation', None)
                                        checkpoint()
                                        release('preparation')
                                        break
                                    if linux_clone and 'clone_pool_evidence' not in report:
                                        pool = volume['dataset'].split('/', 1)[0]
                                        report['clone_pool_evidence'] = {
                                            'pool': pool, 'sample': sample, 'phase': phase,
                                            'before': clone_pool_observation(pool, a.timeout), 'after': None,
                                            'corroboration': {'status': 'inconclusive', 'same_pool_guid': None,
                                                              'full_data_stream_sharing': None}}
                                        checkpoint()
                                    uncertain = True  # Retain evidence until source and sentinel checks complete.
                                    if not scan_mode:
                                        roots = {cleanup_root.name: source_entries,
                                                 'target': setup_entries if setup else {}, 'destination': {}}
                                        try:
                                            check_owned(binary, base, identity, roots, keep=sentinel_keep,
                                                        sentinel_stream=sentinel_stream,
                                                        snapshots=snapshots)
                                        except BaseException as error:
                                            report['active_operation'].update(state='ownership check failed',
                                                                              cache_receipt=conditioning)
                                            if setup is not None:
                                                setup.update(validated=False, ownership_error=str(error))
                                            raise
                                    try:
                                        receipt = native_metrics.collect(argv, timeout_s=a.timeout, phase=phase)
                                    except native_metrics.ChildCompletionUnknown as error:
                                        uncertain = True
                                        failed = key | error.receipt | {'validated': False}
                                        if linux_clone:
                                            failed['clone_evidence'] = {'required_reflink': True, 'api_accepted': None,
                                                                        'full_data_stream_sharing': None}
                                        record('rows', failed, active=True)
                                        raise
                                    row = key | receipt
                                    del receipt
                                    if not linux: row['pair_id'] = sample
                                    row.update(validated=False, cache_receipt=conditioning)
                                    if linux_clone:
                                        row['clone_evidence'] = {'required_reflink': True,
                                            'api_accepted': (row['exit_code'] == 0 if row['exit_code'] is not None
                                                             and not row.get('completion_uncertain') else None),
                                            'full_data_stream_sharing': None}
                                    scan_stdout = (compress_scan_stdout(row) if operation == 'scan'
                                                   and not row.get('completion_uncertain') else None)
                                    record('rows', row, active=True)
                                    report.pop('active_operation', None)
                                    checkpoint()
                                    release('preparation')
                                    if row.get('completion_uncertain'):
                                        uncertain = True
                                        raise fileops.ChildCompletionUnknown('Command completion uncertain; fixture retained')
                                    if linux_clone and not row.get('ok'):
                                        row['correctness'] = {'passed': False, 'reason': 'command or raw measurement failed'}
                                        checkpoint()
                                        raise RuntimeError('Required-reflink command or raw measurement failed; fixture retained')
                                    target_remaining = setup is not None and os.path.lexists(target)
                                    destination_entries = {}
                                    if row['exit_code'] == 0:
                                        if operation == 'scan':
                                            try:
                                                stderr = base64.b64decode(row['stderr_b64'], validate=True)
                                                if (stderr if phase == 'timing' else native_metrics.time_diagnostics(stderr)):
                                                    raise ValueError('Scan command emitted diagnostics')
                                                observed = parse_scan_output(method, scan_stdout,
                                                                             before['entries']['']['device_inode'][0])
                                                row['correctness'] = {'passed': observed == expected_scan,
                                                                      'expected': expected_scan, 'observed': observed}
                                            except (ValueError, KeyError, TypeError) as error:
                                                row['correctness'] = {'passed': False, 'reason': str(error)}
                                        elif operation == 'delete':
                                            row['correctness'] = {'passed': not target_remaining, 'differences': []}
                                        else:
                                            after = native_correctness.snapshot(dest, observe_sharing=True) if operation == 'clone' and not linux else native_correctness.snapshot(dest)
                                            row['correctness'] = (native_correctness.verify_clone(before, after) if operation in ('clone', 'copy') else native_correctness.verify_move(before, after))
                                            if operation == 'move':
                                                row['move_identity'] = row['correctness']['move_identity']
                                            if operation == 'move' and target_remaining:
                                                row['correctness']['move_source_absent'] = False
                                    else:
                                        row['correctness'] = {'passed': False, 'reason': 'command failed'}
                                    source_after = native_correctness.snapshot(source, observe_sharing=operation == 'clone' and not linux, **snapshot_options)
                                    row['source_verification'] = native_correctness.verify_source(
                                        before if scan_mode else expected, source_after)
                                    row['source_unchanged'] = row['source_verification']['unchanged']
                                    del scan_stdout
                                    if operation in ('clone', 'copy', 'move') and row['exit_code'] == 0:
                                        try:
                                            destination_entries = destination_manifest(
                                                after, setup_entries if setup else source_layout, protected,
                                                moved=operation == 'move')
                                            snapshots['destination'] = after['entries']
                                            if linux_clone and report['clone_pool_evidence']['after'] is None:
                                                # The first qualified row is checkpointed before observing pool counters.
                                                check_owned(binary, base, identity, {'destination': destination_entries},
                                                            keep=sample_keep, sentinel_stream=sentinel_stream,
                                                            snapshots=snapshots)
                                        except BaseException as error:
                                            row['correctness'].update(passed=False, ownership_error=str(error))
                                            raise
                                    row['validated'] = preserved(row['correctness']) and row['source_unchanged']
                                    if operation == 'clone' and not linux and row['exit_code'] == 0:
                                        row['data_stream_sharing'] = native_correctness.clone_sharing(source_after, after)
                                        # This requires observed sharing, not a no-fallback command contract.
                                        # macOS cp -c may use copyfile; keep command policy separate.
                                        required = method in ('stallionfs', 'cp-clone')
                                        row['data_stream_sharing']['required'] = required
                                        if required:
                                            row['validated'] &= row['data_stream_sharing']['full_data_stream_sharing'] is True
                                    if linux_clone:
                                        if not row['validated']:
                                            checkpoint()
                                            raise RuntimeError('Required-reflink validation failed; fixture retained')
                                        evidence = report['clone_pool_evidence']
                                        if evidence['after'] is None:
                                            checkpoint()
                                            evidence['after'] = clone_pool_observation(evidence['pool'], a.timeout)
                                            evidence['corroboration'] = clone_pool_corroboration(evidence['before'], evidence['after'])
                                            checkpoint()
                                    if not row['validated'] or not row.get('ok'):
                                        blocked_methods.add(case)
                                        record('unavailable', key | {'reason': 'method failed; remaining identical attempts skipped'})
                                    if not row['source_unchanged']:
                                        uncertain = True
                                        raise RuntimeError('Operation changed the retained source fixture; preserved for inspection')
                                    # Check the measured output even if a pool change already requires retention.
                                    pool_changed = linux_clone and evidence['corroboration']['same_pool_guid'] is False
                                    try:
                                        check_owned(binary, base, identity, {
                                            'target': setup_entries if target_remaining else {},
                                            'destination': destination_entries},
                                            keep=sample_keep, sentinel_stream=sentinel_stream,
                                            remove=not pool_changed, snapshots=snapshots)
                                    except BaseException as error:
                                        row['validated'] = False
                                        row['correctness'].update(passed=False, ownership_error=str(error))
                                        raise
                                    fileops.require(not pool_changed, 'Clone observation pool GUID changed; fixture retained')
                                    uncertain = False
                                    checkpoint()
                                    all_rows_valid &= row['validated'] and bool(row.get('ok'))
                                    projection_fields = (*key, 'pair_id', 'ok', 'validated', 'completion_uncertain',
                                                         'precision_floor', *native_metrics.METRICS)
                                    group_rows.append({field: row[field] for field in projection_fields if field in row})
                                    release('rows')
                                    del row
                                if ((cold_unavailable is not None and cache == 'cold') or
                                        any((name, operation, member) in blocked_methods for member in methods)):
                                    break
                            for comparison in summarize_report(group_rows, a.samples, native_only=linux):
                                record('comparisons', comparison)
                            checkpoint()
                            print(json.dumps({'run': run, 'fixture': name, 'operation': operation,
                                              'reference': reference, 'cache': cache, 'phase': phase}), flush=True)
                if not linux_clone:
                    check_owned(binary, base, identity, {cleanup_root.name: source_entries},
                                keep=sentinel_keep, sentinel_stream=sentinel_stream, remove=True,
                                snapshots={cleanup_root.name: source_metadata})
                    source_pending = False
        if linux_clone: uncertain = True
        fileops.require(all(fileops.digest(Path(path)) == value for path, value in executables.items()), 'Executable changed')
        current_sources = fileops.fingerprint_sources()
        current_sources.update({x.name: fileops.digest(x) for x in Path(__file__).parent.glob('native_*.py')})
        if 'installed_dependencies' in a.fixtures:
            current_sources.update({'tests/perf/fixture/'+name: fileops.digest(Path(__file__).parent/'fixture'/name) for name in native_fixtures.LOCKED_FILES})
        fileops.require(current_sources == sources, 'Harness or product source changed')
        report['status'] = 'complete'
        report['passed'] = bool(counts['rows']) and not counts['unavailable'] and all_rows_valid
        if linux_clone: uncertain = False
    except BaseException as error:
        if scan_mode or isinstance(error, (fileops.ChildCompletionUnknown, native_metrics.ChildCompletionUnknown, subprocess.TimeoutExpired, KeyboardInterrupt, SystemExit)):
            uncertain = True
        report.update(status='failed', error=f'{type(error).__name__}: {error}')
        raise
    finally:
        try:
            if journal_failed:
                uncertain = True
            else:
                checkpoint()
            if base is None:
                pass
            elif uncertain or sentinel_id is None or identity is None or (source_pending and report['status'] != 'complete'):
                report['retained_fixture'] = str(base)
            else:
                # Deferred Linux source cleanup also waits for the final report checkpoint.
                roots = {cleanup_root.name: source_entries} if source_pending else {}
                snapshots = {cleanup_root.name: source_metadata} if source_pending else {}
                roots[sentinel.name] = {'': sentinel_id}
                require_fixture_base(base, identity)
                check_owned(binary, base, identity, roots, keep={}, sentinel_stream=sentinel_stream, remove=True,
                            snapshots=snapshots)
                require_fixture_base(base, identity)
                base.rmdir()
                report['cleanup_passed'] = not base.exists()
        except BaseException as cleanup_error:
            report.update(passed=False, status='failed', retained_fixture=str(base),
                          cleanup_error=f'{type(cleanup_error).__name__}: {cleanup_error}')
            if 'error' not in report:
                raise
        finally:
            primary_error = sys.exc_info()[1]
            try:
                if not journal_failed:
                    checkpoint()
                    if not linux:
                        expected_cases = (
                            dict(run=run, fixture=fixture, operation=operation, reference=reference, cache=cache)
                            for run, fixture, operation, cache in product(range(a.runs), a.fixtures, a.operations, a.cache)
                            for reference in (a.copy_tools if operation == 'clone' else
                                              ['find-stat'] if operation == 'scan' else
                                              ['cp'] if operation == 'copy' else [operation]))
                        report['case_performance_screens'] = native_metrics.case_performance_screens(
                            expected_cases, journal.iter_latest('comparisons'), journal.iter_latest('rows'),
                            requested_pairs=a.samples,
                            correctness_passed=report.get('status') == 'complete' and report.get('passed') is True,
                            cleanup_passed=report.get('cleanup_passed') is True)
                    journal.finish(report)
                elif base is not None:
                    print(f'Report write failed; fixture retained at {base}', file=sys.stderr)
            except BaseException as report_error:
                if primary_error is None: raise
                print(f'Final report also failed: {report_error}', file=sys.stderr)
            finally:
                primary_error = sys.exc_info()[1]
                try:
                    try:
                        journal.close()
                    finally:
                        if sentinel_stream is not None:
                            sentinel_stream.close()
                except BaseException as close_error:
                    if primary_error is None: raise
                    print(f'Journal close also failed: {close_error}', file=sys.stderr)
    return 0 if report['passed'] else 1



if __name__ == '__main__':
    raise SystemExit(main())
