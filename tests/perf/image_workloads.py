"""Reproducible offline macOS image comparison. No mounts or external datasets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CANDIDATE = HERE.parents[1]
BASE = 'd78a8e63ef9e347796d05e1b2be8c4ace739189b'
FLAGS = ('-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-deprecated-declarations')
CASES = ('tree', 'random', 'sequential', 'sparse', 'export', 'resave', 'update', 'verify')
MUTATIONS = frozenset(('export', 'resave', 'update'))


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, timeout=150).decode('utf-8').strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(root, dest):
    src = root / 'filesystem'
    obj = dest.with_suffix('.o')
    run('clang', *FLAGS, '-Dpread=workload_pread', '-Dpwrite=workload_pwrite',
        '-c', src / 'image.c', '-o', obj)
    run('clang', *FLAGS, '-I', src, HERE / 'image_workloads.c', obj, '-o', dest)


def corpus(root, tree, db, revised):
    """Preserve names, hierarchy and sizes. Use the real source bytes as SQLite blobs."""
    names = run('git', 'ls-files', '-z', cwd=root).rstrip('\0').split('\0')
    sources = [Path(p) for p in names if Path(p).suffix in ('.py', '.c', '.h', '.swift', '.md')]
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


def compare(reference, scratch, repeats):
    roots = {'reference': reference, 'candidate': CANDIDATE}
    commits = {k: run('git', 'rev-parse', 'HEAD', cwd=v) for k, v in roots.items()}
    if commits['reference'] != BASE:
        raise ValueError('wrong reference checkout')
    for path in roots.values():
        if run('git', 'status', '--porcelain', '--untracked-files=no', cwd=path):
            raise ValueError('modified tracked sources')
    report = {'schema': 1, 'commits': commits, 'compiler': run('clang', '--version').splitlines()[0],
              'flags': FLAGS, 'os': platform.mac_ver()[0], 'arch': platform.machine(),
              'sqlite': sqlite3.sqlite_version, 'repeats': repeats, 'warmup_pairs': 1, 'cases': {}}
    for role, root in roots.items():
        build(root, scratch / role)
    tree, db, revised = (scratch / p for p in ('tree', 'db', 'revised'))
    report['corpus'] = corpus(reference, tree, db, revised)
    print('Corpus', report['corpus'], flush=True)
    seed = scratch / 'seed'
    seed.mkdir(mode=0o700)
    run(scratch / 'reference', seed, 'seed', tree, db, db)
    for case in CASES:
        pairs = []
        print('Measuring', case, flush=True)
        for rep in range(repeats + 1):
            order = list(roots) if rep % 2 else list(reversed(roots))
            pair = {'first': order[0]}
            for role in order:
                with tempfile.TemporaryDirectory(dir=scratch) as tmp:
                    dest = Path(tmp) / 'image'
                    shutil.copyfile(seed / 'image', dest)
                    dest.chmod(0o600)
                    row = json.loads(run(scratch / role, tmp, case, tree, db, revised if case == 'update' else db))
                    if row['wall_ns'] <= 0 or row['units'] <= 0 or row['peak_rss'] <= 0:
                        raise ValueError('invalid sample')
                    if case not in MUTATIONS and any(row[k] for k in ('growth', 'writes', 'write_bytes')):
                        raise ValueError('read-only case wrote image bytes')
                    pair[role] = row
            if pair['reference']['units'] != pair['candidate']['units']:
                raise ValueError('work mismatch')
            if rep:
                pairs.append(pair)
        summary = summarize(pairs)
        report['cases'][case] = {'samples': pairs, 'summary': summary}
        print(case, json.dumps(summary, sort_keys=True), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--pairs', type=int, choices=range(2, 21, 2), default=10)
    args = parser.parse_args()
    if sys.platform != 'darwin' or os.geteuid() == 0:
        parser.error('run as an ordinary macOS user')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='sfs-paired-') as tmp:
        report = compare(args.reference.resolve(), Path(tmp).resolve(), args.pairs)
    with args.output.open('x', encoding='utf-8') as f:
        print(json.dumps(report, sort_keys=True, separators=(',', ':')), file=f)


if __name__ == '__main__':
    main()
