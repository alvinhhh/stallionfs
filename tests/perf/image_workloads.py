"""Reproducible offline macOS image comparison. No mounts or external datasets."""
import argparse
import ctypes
import errno
import hashlib
import json
import lzma
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import stat
import statistics
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CANDIDATE = HERE.parents[1]
BASE = 'a708e110d6163b12bc7786b3af5092a1b71c91bb'
FLAGS = ('-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-deprecated-declarations')
CASES = ('tree', 'browse', 'random', 'sequential', 'sparse', 'export', 'initialize', 'resave', 'update', 'verify')
IMPORT_CASES = ('checkout', 'mixed', 'wide', 'boundary', 'linked', 'sparse_import', 'resource_fork', 'tags', 'vendored', 'allocated')
FORK_CASES = ('fork_resave', 'fork_edit', 'fork_tail', 'fork_replace')
MUTATIONS = frozenset(('export', 'initialize', 'resave', 'update', *FORK_CASES))


SUITES = {
    'workspace': ('checkout', 'mixed', 'linked', 'wide', 'boundary'), 'sparse': ('sparse_import',),
    'storage': ('vendored', 'allocated'), 'image': CASES, 'resource': ('resource_fork', 'tags'),
    'attributes': FORK_CASES, 'all': (*CASES, *FORK_CASES, *IMPORT_CASES),
}
METRICS = frozenset(('wall_ns', 'cpu_us', 'peak_rss', 'units', 'growth', 'allocated_delta',
                     'reads', 'writes', 'read_bytes', 'write_bytes'))
IMPORT_METRICS = frozenset(('directory_entries', 'inventory_ns', 'inventory_cpu_us',
                            'inventory_read_bytes', 'inventory_dirents', 'scratch_bytes',
                            'import_heap_peak', 'xattr_value_peak', 'xattr_bytes', 'xattr_reads'))


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, timeout=150).decode('utf-8').strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(root, dest):
    src = root / 'filesystem'
    flags = ('clang', *FLAGS, '-I', src, '-I', root / 'stallionfs')
    obj, importer = dest.with_suffix('.o'), dest.with_suffix('.import.o')
    for path, output in ((src / 'image.c', obj), (root / 'stallionfs/_native_import.c', importer)):
        tracking = ('-DWORKLOAD_IMPORT',) if output == importer else ()
        run(*flags, *tracking, '-include', HERE / 'image_io.h', '-c', path, '-o', output)
    run(*flags, HERE / 'image_workloads.c', obj, importer, '-o', dest)


def source_paths(root):
    names = run('git', 'ls-files', '-z', cwd=root).rstrip('\0').split('\0')
    return [Path(p) for p in names if Path(p).suffix in ('.py', '.c', '.h', '.swift', '.md')]


def corpus(root, tree, db, revised):
    """Preserve names, hierarchy and sizes. Use the real source bytes as SQLite blobs."""
    sources = source_paths(root)
    paths = {Path('.'): 0}
    con = sqlite3.connect(db)
    try:
        con.execute('PRAGMA page_size=4096')
        con.execute('CREATE TABLE source(path TEXT PRIMARY KEY, revision INTEGER, content BLOB)')
        with tree.open('x', encoding='utf-8') as manifest:
            for path in sources:
                data = (root / path).read_bytes()
                con.execute('INSERT INTO source VALUES (?, ?, ?)', (str(path), 100, data))
                for p in [*reversed(path.parents), path]:
                    if p in paths:
                        continue
                    if not p.name or p.name.strip() != p.name or '\n' in p.name or len(p.name.encode()) > 255:
                        raise ValueError('unsupported fixture component')
                    paths[p] = len(paths)
                    directory = p != path
                    print(paths[p.parent], int(directory), 0 if directory else len(data), p.name, file=manifest)
        con.commit()
    finally:
        con.close()
    shutil.copyfile(db, revised)
    con = sqlite3.connect(revised)
    try:
        con.execute('UPDATE source SET revision=101 WHERE rowid % 29 = 1')
        con.commit()
        if con.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('fixture integrity')
    finally:
        con.close()
    if db.stat().st_size != revised.stat().st_size:
        raise ValueError('fixture changed size')
    with db.open('rb') as a, revised.open('rb') as b:
        changed = sum(a.read(4096) != b.read(4096) for _ in range(db.stat().st_size // 4096))
    if not 0 < changed < db.stat().st_size // 4096:
        raise ValueError('expected a partly changed database')
    return {'files': len(sources), 'entries': len(paths) - 1, 'database_bytes': db.stat().st_size,
            'changed_pages': changed, 'tree': sha(tree), 'database': sha(db), 'revised': sha(revised)}


def summarize(pairs):
    metrics = pairs[0]['candidate']
    result = {}
    for metric in metrics:
        medians = {role: statistics.median(p[role][metric] for p in pairs)
                   for role in ('reference', 'candidate')}
        result[metric] = medians
        if all(p['candidate'][metric] > 0 for p in pairs):
            ratios = [p['reference'][metric] / p['candidate'][metric] for p in pairs]
            medians['median_ratio'] = statistics.median(ratios)
            medians['wins'] = sum(r > 1 for r in ratios)
    return result


def sparse_fixture(source, database):
    """A mostly empty disk with a header, an allocated zero page and a partial tail."""
    with (source / 'disk.raw').open('xb') as disk, database.open('rb') as db:
        disk.write(db.read(4096))
        disk.seek(1 << 30)
        disk.write(bytes(4096))
        disk.seek(2 << 30)
        disk.write(b'StallionFS disk footer\n')
    with (source / 'blank.raw').open('xb') as blank:
        blank.truncate(512 << 20)
    logical = data = 0
    blocks = set()
    for path in source.iterdir():
        size = path.stat().st_size
        logical += size
        with path.open('rb') as f:
            pos = 0
            while pos < size:
                try:
                    start = os.lseek(f.fileno(), pos, os.SEEK_DATA)
                except OSError as exc:
                    if exc.errno == errno.ENXIO:
                        break
                    raise
                stop = os.lseek(f.fileno(), start, os.SEEK_HOLE)
                if not pos <= start < stop <= size:
                    raise ValueError('invalid sparse geometry')
                if path.name != 'disk.raw':
                    raise ValueError('blank disk has allocated blocks')
                data += stop - start
                if data >= 1 << 20:
                    raise ValueError('sparse fixture requires native hole reporting')
                blocks.update(range(start // 4096, (stop + 4095) // 4096))
                pos = stop
    if not {0, 1 << 18, 1 << 19}.issubset(blocks):
        raise ValueError('missing header, allocated zero page or tail')
    with (source.parent / 'disk.blocks').open('x', encoding='ascii') as f:
        for block in sorted(blocks):
            print(block, file=f)
    return {'logical_bytes': logical, 'source_data_bytes': data}


def sparse_inputs(source):
    return source / 'disk.raw', source / 'blank.raw', source.parent / 'disk.blocks'


def check_sparse_reader(scratch, db):
    reader = scratch / 'reference'
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        source = Path(tmp) / 'repo'
        source.mkdir(mode=0o700)
        sparse_fixture(source, db)
        inputs = sparse_inputs(source)
        for fault in ('wrong-holes', 'wrong-zero', 'wrong-tail'):
            dest = Path(tmp) / fault
            dest.mkdir(mode=0o700)
            run(reader, dest, fault, *inputs)
            bad = subprocess.run([reader, dest, 'audit-sparse', *inputs], capture_output=True, timeout=150)
            if (bad.returncode, bad.stdout, bad.stderr) != (2, b'', b'sparse import oracle mismatch\n'):
                raise ValueError(f'reference reader accepted or failed to inspect {fault}: {bad.stderr!r}')


def vendored_fixture(source, reference, linked):
    """Same source hierarchy as independent copies or a hardlinked package store."""
    common = {path.name: (reference / path).read_bytes() for path in map(Path, (
        'LICENSE', 'README.md', 'tests/perf/fixture/package.json', 'tests/perf/fixture/package-lock.json'))}
    logical = 0
    for i in range(64):
        package = source / f'project-{i:02d}'
        package.mkdir(mode=0o700)
        for name, data in {**common, 'index.js': f'export default {i};\n'.encode()}.items():
            if linked and i and name in common:
                os.link(source / 'project-00' / name, package / name)
            else:
                (package / name).write_bytes(data)
            logical += len(data)
    return {'logical_bytes': logical, 'packages': 64, 'aliases': 63 * len(common) if linked else 0}


def allocation_fixture(source, database):
    """A physically written file, including mapped zeros between SQLite pages."""
    path = source / 'reserved.dat'
    chunk = bytes(1 << 20)
    with path.open('xb') as file, database.open('rb') as db:
        for i in range(32):
            file.write(db.read(4096) + chunk[4096:] if i % 4 == 0 else chunk)
        file.write(b'\0' * 29)
    size = path.stat().st_size
    with path.open('rb') as file:
        if os.lseek(file.fileno(), 0, os.SEEK_DATA) or os.lseek(file.fileno(), 0, os.SEEK_HOLE) != size:
            raise ValueError('allocation fixture has a hole')
    return {'logical_bytes': size, 'source_data_bytes': size}


def resource_fixture(source, database, attributes):
    """A large resource fork with a non-aligned tail and distinct window contents."""
    document = source / 'document'
    document.write_bytes(b'document')
    contents = database.read_bytes()
    size = (64 << 20) + 23
    value = (contents * (size // len(contents) + 1))[:size]
    set_attribute(attributes, document, b'com.apple.ResourceFork', value)
    return {'fork_bytes': size}


def tag_fixture(source, database, attributes):
    """Checksums for 48 pages on each of eight binary objects."""
    with database.open('rb') as db:
        for index in range(8):
            document = source / f'chunk-{index}'
            content = db.read(48 * 4096)
            if len(content) != 48 * 4096:
                raise ValueError('database too small for tagged objects')
            document.write_bytes(content)
            for page in reversed(range(48)):
                key = f'org.stallionfs.page.{page:02d}'.encode()
                digest = hashlib.sha256(content[page * 4096:(page+1) * 4096]).digest()
                set_attribute(attributes, document, key, digest)


def set_attribute(attributes, path, name, value):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                              ctypes.c_uint32, ctypes.c_int]
    if libc.setxattr(os.fsencode(path), name, value, len(value), 0, 1):
        raise OSError(ctypes.get_errno(), 'setxattr')
    info = path.lstat()
    attributes.setdefault((info.st_dev, info.st_ino), {})[name.hex()] = {
        'size': len(value), 'sha256': hashlib.sha256(value).hexdigest(),
    }


def describe(reader, operation, paths, *args):
    for start in range(0, len(paths), 128):
        batch = paths[start:start + 128]
        lines = run(reader, operation, *args, *batch).splitlines()
        if len(lines) != len(batch):
            raise ValueError('incomplete independent inspection')
        yield from map(json.loads, lines)


def source_manifest(reader, root, attributes):
    """Derive expected bytes and topology before invoking either importer."""
    paths = [root, *sorted(root.rglob('*'))]
    expected = {}
    for path in paths:
        info = path.lstat()
        identity = info.st_dev, info.st_ino
        row = dict(mode=info.st_mode, uid=info.st_uid, gid=info.st_gid,
                   flags=info.st_flags, xattrs=attributes.get(identity, {}))
        if stat.S_ISDIR(info.st_mode):
            row.update(kind=1, links=1, children=sorted(os.fsencode(n).hex() for n in os.listdir(path)))
        elif stat.S_ISLNK(info.st_mode):
            row.update(kind=3, links=info.st_nlink, size=info.st_size,
                       target=os.fsencode(os.readlink(path)).hex())
        elif stat.S_ISREG(info.st_mode):
            # These fixtures write all bytes. The separate sparse oracle
            # derives the exact data and hole locations from the source.
            blocks = (info.st_size + 4095) // 4096
            with path.open('rb') as handle:
                digest = hashlib.file_digest(handle, 'sha256').hexdigest()
            row.update(kind=2, links=info.st_nlink, size=info.st_size, sha256=digest,
                       mapped=list(range(blocks)), mapped_bytes=4096 * blocks)
        else:
            raise ValueError('unexpected fixture type')
        expected[str(path.relative_to(root.parent))] = identity, row
    # Use nanosecond host timestamps. Access time can change as a result
    # of scanning the fixture and is checked by the importer itself.
    times = describe(reader, 'host-times', paths)
    for (_, row), observed in zip(expected.values(), times, strict=True):
        row.update(birth=observed['birth'], modification=observed['modification'])
    return expected


def compare_import(expected, rows):
    forward, reverse = {}, {}
    for (path, (identity, fields)), row in zip(expected.items(), rows, strict=True):
        inode = row['inode']
        if (type(inode) is not int or inode < 2 or forward.setdefault(identity, inode) != inode
                or reverse.setdefault(inode, identity) != identity):
            raise ValueError(f'{path} changed hard link relationship')
        for key, value in fields.items():
            actual = sorted(row[key]) if key == 'children' else row[key]
            if actual != value:
                raise ValueError(f'{path} independent {key} comparison failed')


def workspace(executable, directory, case, reference, database):
    source = directory / 'input' / 'repo'
    dest = directory / 'owned'
    source.mkdir(mode=0o700, parents=True)
    dest.mkdir(mode=0o700)
    geometry = {}
    attributes = {}
    if case in ('checkout', 'mixed'):
        files = source_paths(reference)
        for path in files:
            (source / path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            (source / path).write_bytes((reference / path).read_bytes())
        expected = len(files) + len({parent for path in files for parent in path.parents})
        if case == 'mixed':
            # A checkout with generated links and opaque metadata on a shared object.
            (source / 'current').symlink_to('filesystem')
            shared = source / 'filesystem/image.c'
            os.link(shared, source / 'src-copy.c')
            os.link(shared, source / 'tests/source.c')
            set_attribute(attributes, shared, b'org.stallionfs.fixture', b'source\x00v1')
            set_attribute(attributes, source / 'tests', b'org.stallionfs.fixture', b'tests')
            expected += 3
    elif case in ('linked', 'vendored'):
        expected = 1 + 64 * 6
        geometry = vendored_fixture(source, reference, case == 'linked')
    elif case == 'allocated':
        expected = 2
        geometry = allocation_fixture(source, database)
    elif case == 'tags':
        expected = 9
        tag_fixture(source, database, attributes)
    elif case == 'resource_fork':
        expected = 2
        geometry = resource_fixture(source, database, attributes)
    elif case == 'sparse_import':
        expected = 3
        geometry = sparse_fixture(source, database)
    elif case == 'boundary':
        # Just beyond the first page. Isolate indexing from payload costs.
        expected = 258
        for i in range(257):
            (source / f'x-{i:04d}').touch()
    else:
        # A flat cache of small, independently named objects in insertion order.
        expected = 2049
        for i in range(expected - 1):
            content = f'export const id = {i};\n'.encode()
            (source / (hashlib.sha256(content).hexdigest() + '.js')).write_bytes(content)
    reader = executable.parent / 'describe'
    if case != 'sparse_import':
        manifest = source_manifest(reader, source, attributes)
        if len(manifest) != expected:
            raise ValueError('fixture path count changed')
    row = json.loads(run(executable, directory, 'import', source, dest, dest / 'image.sfs'))
    if row['units'] != expected:
        raise ValueError('incomplete tree import')
    if case == 'sparse_import':
        run(executable.parent / 'reference', dest, 'audit-sparse', *sparse_inputs(source))
    else:
        rows = describe(reader, 'describe', list(manifest), dest)
        compare_import(manifest, rows)
    row.update(geometry)
    return row


def work_bounds(case, reference, candidate, corpus):
    """Per-pair structural limits, independent of timing noise."""
    limits = {'read_bytes': reference['read_bytes'], 'write_bytes': reference['write_bytes'],
              'growth': reference['growth']}
    if case == 'verify':
        # Metadata and auxiliary reads add to the seeded RAW payload.
        payload = corpus['database_bytes'] + 2 * 4096
        if any(row['read_bytes'] < payload for row in (reference, candidate)):
            raise ValueError('verify omitted seeded data')
    elif case == 'sequential':
        limits['reads'] = reference['reads'] // 4
    elif case == 'resave':
        limits.update(growth=8 * 4096, write_bytes=9 * 4096, reads=reference['reads'] // 4)
    elif case == 'initialize':
        limits.update(growth=reference['growth'] // 6, write_bytes=reference['write_bytes'] // 6)
    elif case == 'export':
        limits['writes'] = reference['writes'] // 4
    elif case == 'update':
        limits.update(growth=reference['growth'] // 4, reads=reference['reads'] // 4)
    elif case in FORK_CASES:
        # Dense comparison can visit old leaves plus a bounded probe on fallback.
        limits['read_bytes'] += 128 * 1024
        if case == 'fork_replace':
            limits['writes'] = reference['writes'] // 4
        elif case == 'fork_tail':
            # A ninth edit at the end keeps the validated data prefix.
            limits.update(growth=24 * 4096, write_bytes=25 * 4096)
        else:
            limits.update(growth=8 * 4096, write_bytes=9 * 4096)
    elif case in IMPORT_CASES:
        # Each source pass enumerates each name and both dot entries per directory.
        directories = {'wide': 1, 'boundary': 1, 'resource_fork': 1, 'tags': 1, 'sparse_import': 1, 'allocated': 1,
                       'vendored': 65, 'linked': 65}.get(case, corpus['entries'] - corpus['files'] + 1)
        count = candidate['units'] - 1 + 2 * directories
        if (candidate['inventory_dirents'], candidate['directory_entries']) != (count, 3 * count):
            raise ValueError(f'{case} unexpected enumeration work')
        limits['scratch_bytes'] = reference['scratch_bytes']
        limits['import_heap_peak'] = reference['import_heap_peak']
        if case == 'wide':
            limits['import_heap_peak'] = min(limits['import_heap_peak'], 256 * 1024)
        elif case == 'boundary':
            # A 4 KiB name pool overlaps 256 + 512 identity slots of 16 bytes.
            limits['import_heap_peak'] = min(limits['import_heap_peak'], 16 * 1024)
        divisor = {'checkout': 2, 'mixed': 2, 'wide': 6, 'vendored': 10, 'allocated': 12}.get(case)
        if divisor:
            limits['growth'] //= divisor
            limits['write_bytes'] //= divisor
        if case == 'linked':
            limits['growth'] = reference['growth'] // 4
        if case == 'sparse_import':
            limits['read_bytes'] = (2 << 20) + 32 * candidate['source_data_bytes']
        # Count positive-size requests, returned bytes and the largest logical
        # source buffer. These are exact for both versions of the fixed fixtures.
        old = new = (0, 0, 0)
        if case == 'mixed':
            # The nine-byte file tag has three names. The directory has one.
            # Capture and comparisons visit each name. Load visits each inode.
            old = new = (10 + 4, 10 * 9 + 4 * 5, 9)
        elif case == 'tags':
            calls = 4 * 8 * 48
            old = new = (calls, calls * 32, 32)
            limits.update(reads=reference['reads'] // 2, growth=reference['growth'] // 2,
                          read_bytes=reference['read_bytes'] * 2 // 3)
        elif case == 'resource_fork':
            size = candidate['fork_bytes']
            windows = (size + 65535) // 65536
            # Four complete value passes, each with a one-byte positioning probe.
            old = (4, 4 * size, size)
            new = (4 * (windows + 1), 4 * (size + 1), 65536)
            limits['read_bytes'] = reference['read_bytes'] - 2 * size
            limits['writes'] = reference['writes'] + windows
        for row, expected in ((reference, old), (candidate, new)):
            if (row['xattr_reads'], row['xattr_bytes'], row['xattr_value_peak']) != expected:
                raise ValueError(f'{case} inconsistent attribute work')
    for metric, limit in limits.items():
        if not 0 <= candidate[metric] <= limit:
            raise ValueError(f'{case} {metric}={candidate[metric]} exceeds {limit}')



def harness_hashes():
    return {name: sha(HERE / name) for name in ('image_workloads.py', 'image_workloads.c', 'image_io.h')}


def valid_hex(value, length):
    return isinstance(value, str) and len(value) == length and all(c in '0123456789abcdef' for c in value)


def check_row(name, row, corpus):
    """Derive work from the fixture, independently of the worker's counters."""
    entries, db = corpus['entries'], corpus['database_bytes']
    units = {
        'tree': 20 * entries, 'browse': 20 * (entries + 3), 'random': 8192 * 4096,
        'sequential': 8 * db, 'sparse': 4 * (64 << 20), 'initialize': (32 << 20) + 29,
        'verify': db + 2 * 4096,
        'checkout': entries + 1, 'mixed': entries + 4, 'wide': 2049, 'boundary': 258, 'linked': 385,
        'vendored': 385, 'allocated': 2, 'resource_fork': 2, 'tags': 9, 'sparse_import': 3,
        **dict.fromkeys(FORK_CASES, (1 << 20) - 23),
    }.get(name, db)
    keys = METRICS | IMPORT_METRICS if name in IMPORT_CASES else METRICS
    geometry = {}
    if name in ('vendored', 'linked'):
        geometry = {'packages': 64, 'aliases': 252 if name == 'linked' else 0}
        keys = keys | {'logical_bytes'}
    elif name == 'resource_fork':
        geometry = {'fork_bytes': (64 << 20) + 23}
    elif name == 'sparse_import':
        geometry = {'logical_bytes': (5 << 29) + 23}
        keys = keys | {'source_data_bytes'}
    elif name == 'allocated':
        geometry = dict.fromkeys(('logical_bytes', 'source_data_bytes'), (32 << 20) + 29)
    if (not isinstance(row, dict) or row.keys() != keys | geometry.keys()
            or any(type(v) is not int or v < 0 for v in row.values())
            or row['units'] != units or any(row[k] != v for k, v in geometry.items())
            or not all(row[k] for k in ('wall_ns', 'cpu_us', 'peak_rss', 'read_bytes', 'reads'))):
        raise ValueError(f'{name} invalid sample or geometry')
    if name == 'sparse_import' and not 8192 < row['source_data_bytes'] < 1 << 20:
        raise ValueError('invalid sparse data coverage')
    if name in MUTATIONS or name in IMPORT_CASES:
        if not row['writes'] or not row['growth'] or row['growth'] % 4096 or row['write_bytes'] < row['growth']:
            raise ValueError(f'{name} missing image publication')
    elif any(row[k] for k in ('growth', 'writes', 'write_bytes', 'allocated_delta')):
        raise ValueError(f'{name} read-only run changed the image')
    if name in IMPORT_CASES and (not row['import_heap_peak'] or not row['inventory_dirents']
                                 or row['inventory_cpu_us'] > row['cpu_us']
                                 or row['inventory_ns'] > row['wall_ns']
                                 or row['inventory_read_bytes'] > row['read_bytes']):
        raise ValueError(f'{name} invalid inventory measurement')


def check_series(name, samples, summary):
    """Flag sustained slowdowns. Short development runs have structural checks only."""
    if len(samples) < 10:
        return
    floor = 10 if name == 'sparse_import' else 1.5 if name in (
        'tree', 'browse', 'random', 'sequential', 'sparse', 'resave', 'update', 'verify',
        'checkout', 'mixed', 'wide', 'boundary', 'linked', 'allocated', 'vendored') else 0.67
    for metric in ('wall_ns', 'cpu_us'):
        misses = sum(p['reference'][metric] < floor * p['candidate'][metric] for p in samples)
        if 10 * misses >= 9 * len(samples) and summary[metric]['median_ratio'] < floor:
            raise ValueError(f'{name} sustained {metric} regression below {floor}x')
    rss = summary['peak_rss']
    if rss['candidate'] > 1.5 * rss['reference'] + (1 << 20):
        raise ValueError(f'{name} excessive worker RSS')


def verify_report(report, expected, suite, pairs):
    fields = {'schema', 'commits', 'suite', 'harness_sha256', 'compiler', 'flags', 'os', 'arch',
              'sqlite', 'repeats', 'warmup_pairs', 'cases', 'corpus'}
    if (not valid_hex(expected, 40) or not isinstance(report, dict) or report.keys() != fields
            or report['schema'] != 3 or report['suite'] != suite or report['flags'] != list(FLAGS)
            or report['commits'] != {'reference': BASE, 'candidate': expected}
            or report['harness_sha256'] != harness_hashes()
            or report['arch'] not in ('arm64', 'x86_64')
            or not all(isinstance(report[k], str) and report[k] for k in ('os', 'compiler', 'sqlite'))
            or type(report['repeats']) is not int or report['repeats'] != pairs
            or type(report['warmup_pairs']) is not int or report['warmup_pairs'] != 1):
        raise ValueError('wrong revision, harness or experiment configuration')
    corpus = report['corpus']
    if (corpus.keys() != {'files', 'entries', 'database_bytes', 'changed_pages', 'tree', 'database', 'revised'}
            or not all(valid_hex(corpus[k], 64) for k in ('tree', 'database', 'revised'))
            or corpus['database'] == corpus['revised']
            or not all(type(corpus[k]) is int for k in ('files', 'entries', 'database_bytes', 'changed_pages'))
            or not 0 < corpus['files'] <= corpus['entries'] < 4096 or corpus['database_bytes'] % 4096
            or not 0 < corpus['changed_pages'] < corpus['database_bytes'] // 4096):
        raise ValueError('invalid corpus identity')
    if report['cases'].keys() != set(SUITES[suite]):
        raise ValueError('incomplete workload set')
    for name, case in report['cases'].items():
        if case.keys() != {'samples', 'summary'} or len(case['samples']) != pairs:
            raise ValueError(f'{name} incomplete pairs')
        fixed = {}
        for i, pair in enumerate(case['samples']):
            if pair.keys() != {'first', 'reference', 'candidate'} or pair['first'] != ('candidate' if i % 2 else 'reference'):
                raise ValueError(f'{name} wrong pair order')
            for role in ('reference', 'candidate'):
                row = pair[role]
                check_row(name, row, corpus)
                for key in row.keys() - METRICS - IMPORT_METRICS:
                    if row[key] != fixed.setdefault(key, row[key]):
                        raise ValueError(f'{name} inconsistent {key}')
            work_bounds(name, pair['reference'], pair['candidate'], corpus)
        summary = summarize(case['samples'])
        if canonical(summary) != canonical(case['summary']):
            raise ValueError(f'{name} invalid summary')
        check_series(name, case['samples'], summary)


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n'


def read_report(path):
    # One canonical report per file. Reject trailing input and duplicate fields.
    limit = 4 << 20
    with path.open('rb') as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('oversized workload report')
    if path.suffix == '.xz':
        reader = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=32 << 20)
        raw = reader.decompress(raw, max_length=limit + 1)
        if not reader.eof or reader.unused_data or len(raw) > limit:
            raise ValueError('invalid compressed workload report')
    report = json.loads(raw)
    if raw != canonical(report).encode():
        raise ValueError('noncanonical workload report')
    return report


def compare(reference, scratch, repeats, suite):
    roots = {'reference': reference, 'candidate': CANDIDATE}
    commits = {k: run('git', 'rev-parse', 'HEAD', cwd=v) for k, v in roots.items()}
    if commits['reference'] != BASE:
        raise ValueError('wrong reference checkout')
    for path in roots.values():
        if run('git', 'status', '--porcelain', '--untracked-files=no', cwd=path):
            raise ValueError('modified tracked sources')
    report = {'schema': 3, 'commits': commits, 'suite': suite, 'harness_sha256': harness_hashes(),
              'compiler': run('clang', '--version').splitlines()[0],
              'flags': list(FLAGS), 'os': platform.mac_ver()[0], 'arch': platform.machine(),
              'sqlite': sqlite3.sqlite_version, 'repeats': repeats, 'warmup_pairs': 1, 'cases': {}}
    for role, root in roots.items():
        build(root, scratch / role)
    if set(SUITES[suite]).intersection(IMPORT_CASES) - {'sparse_import'}:
        # Use the uninstrumented baseline reader for both producers.
        run('clang', *FLAGS, '-I', reference / 'filesystem',
            reference / 'tests/native_image_fixture.c', reference / 'filesystem/image.c',
            '-o', scratch / 'describe')
    tree, db, revised = (scratch / p for p in ('tree', 'db', 'revised'))
    report['corpus'] = corpus(reference, tree, db, revised)
    print('Corpus', report['corpus'], flush=True)
    if suite in ('all', 'sparse'):
        check_sparse_reader(scratch, db)
    seed = scratch / 'seed'
    fork_seed = scratch / 'fork-seed'
    if suite in ('all', 'attributes'):
        fork_seed.mkdir(mode=0o700)
        run(scratch / 'reference', fork_seed, 'seed-fork', tree, db, db)
    output = {'update': revised}
    if suite in ('all', 'image'):
        allocation_fixture(scratch, db)
        output['initialize'] = scratch / 'reserved.dat'
        seed.mkdir(mode=0o700)
        run(scratch / 'reference', seed, 'seed', tree, db, db)
        for role in roots:
            with tempfile.TemporaryDirectory(dir=scratch) as tmp:
                image = Path(tmp) / 'image'
                shutil.copyfile(seed / 'image', image)
                image.chmod(0o600)
                for kind in ('random', 'sequential', 'sparse'):
                    bad = subprocess.run([scratch / role, tmp, f'wrong-{kind}', tree, db, db],
                                         capture_output=True, timeout=150)
                    expected = f'{kind} read oracle mismatch\n'.encode()
                    if (bad.returncode, bad.stdout, bad.stderr) != (2, b'', expected):
                        raise ValueError(f'{role} did not reject incorrect {kind} data')
                # Use only this role's disposable copy. The first matching data
                # cell is the SQLite header page, written before the sparse file.
                run(scratch / role, tmp, 'verify-short', tree, db, db)
                with db.open('rb') as source, image.open('r+b') as target:
                    page = source.read(4096)
                    if len(page) != 4096 or not page.startswith(b'SQLite format 3\0'):
                        raise ValueError('missing SQLite header page')
                    while True:
                        cell = target.read(4096)
                        if len(cell) != 4096:
                            raise ValueError('no seeded database cell')
                        if cell == page:
                            target.seek(-1, os.SEEK_CUR)
                            target.write(bytes([cell[-1] ^ 1]))
                            break
                run(scratch / role, tmp, 'verify-damaged', tree, db, db)
    for kind, original in (('resave', seed), ('fork_resave', fork_seed)):
        if not original.is_dir():
            continue
        for role in roots:
            with tempfile.TemporaryDirectory(dir=scratch) as tmp:
                image = Path(tmp) / 'image'
                shutil.copyfile(original / 'image', image)
                image.chmod(0o600)
                bad = subprocess.run([scratch / role, tmp, f'wrong-{kind}', tree, db, db],
                                     capture_output=True, timeout=150)
                expected = f'{kind} save oracle mismatch\n'.encode()
                if (bad.returncode, bad.stdout, bad.stderr) != (2, b'', expected):
                    raise ValueError(f'{role} did not reject a skipped {kind}')
    for case in SUITES[suite]:
        pairs = []
        print('Measuring', case, flush=True)
        for rep in range(repeats + 1):
            order = list(roots) if rep % 2 else list(reversed(roots))
            pair = {'first': order[0]}
            for role in order:
                with tempfile.TemporaryDirectory(dir=scratch) as tmp:
                    if case in IMPORT_CASES:
                        row = workspace(scratch / role, Path(tmp), case, reference, db)
                    else:
                        dest = Path(tmp) / 'image'
                        shutil.copyfile((fork_seed if case in FORK_CASES else seed) / 'image', dest)
                        dest.chmod(0o600)
                        row = json.loads(run(scratch / role, tmp, case, tree, db, output.get(case, db)))
                    if row['wall_ns'] <= 0 or row['units'] <= 0 or row['peak_rss'] <= 0:
                        raise ValueError('invalid sample')
                    if case not in MUTATIONS and case not in IMPORT_CASES and any(row[k] for k in ('growth', 'writes', 'write_bytes')):
                        raise ValueError('read-only case wrote image bytes')
                    pair[role] = row
            for metric in ('units', 'logical_bytes', 'source_data_bytes', 'fork_bytes'):
                if pair['reference'].get(metric) != pair['candidate'].get(metric):
                    raise ValueError(f'work mismatch for {metric}')
            work_bounds(case, pair['reference'], pair['candidate'], report['corpus'])
            if rep:
                pairs.append(pair)
        summary = summarize(pairs)
        report['cases'][case] = {'samples': pairs, 'summary': summary}
        print(case, json.dumps(summary, sort_keys=True), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--output', type=Path)
    action.add_argument('--verify', type=Path)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--expected-source-sha')
    parser.add_argument('--pairs', type=int, choices=range(2, 21, 2), default=10)
    parser.add_argument('--suite', choices=SUITES, default='all')
    args = parser.parse_args()
    if args.verify:
        if not args.expected_source_sha or args.reference:
            parser.error('--verify requires --expected-source-sha and no checkout')
        report = read_report(args.verify)
        verify_report(report, args.expected_source_sha, args.suite, args.pairs)
        print(f"Verified {len(report['cases'])} workloads, {args.pairs} pairs each, {args.expected_source_sha}")
        return
    if not args.reference or sys.platform != 'darwin' or os.geteuid() == 0:
        parser.error('run as an ordinary macOS user with --reference')
    revision = run('git', 'rev-parse', 'HEAD', cwd=CANDIDATE)
    if args.expected_source_sha and args.expected_source_sha != revision:
        parser.error('wrong candidate checkout')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='sfs-paired-') as tmp:
        report = compare(args.reference.resolve(), Path(tmp).resolve(), args.pairs, args.suite)
    with args.output.open('x', encoding='utf-8') as f:
        f.write(canonical(report))
    verify_report(read_report(args.output), revision, args.suite, args.pairs)


if __name__ == '__main__':
    main()
