"""Operator probe for an admitted synthetic workspace under packaged sfs run."""
import sys

RUNTIME_PATH = '/Applications/StallionFS.app/Contents/Resources/Runtime'
PYTHON_PATH = RUNTIME_PATH + '/CPython/bin/python3.13'


def check_interpreter():
    lib = RUNTIME_PATH + '/CPython/lib/'
    expected = {lib + suffix for suffix in
                ('python313.zip', 'python3.13', 'python3.13/lib-dynload')}
    if not (sys.executable == PYTHON_PATH and sys.platform == 'darwin'
            and sys.version_info[:3] == (3, 13, 18) and sys.implementation.name == 'cpython'
            and sys.implementation.cache_tag == 'cpython-313' and sys.abiflags == ''
            and sys._is_gil_enabled() and sys.flags.isolated and sys.flags.no_site
            and sys.flags.dont_write_bytecode and len(sys.path) == len(expected)
            and set(sys.path) == expected):
        sys.exit('Use the admitted packaged Python with -I -B -S')


if __name__ == '__main__':
    check_interpreter()

import argparse
from contextlib import contextmanager, ExitStack
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat


SITE = Path(RUNTIME_PATH) / 'CLI/lib/python3.13/site-packages'
PHASES = ('create-a', 'verify-a', 'create-b', 'verify-b')
NAMES = {'A': '.stallionfs-persistence-a', 'B': '.stallionfs-persistence-b'}
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
TAG = 'stallionfs-persistence-probe-v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def packaged_observer():
    require(Path(PYTHON_PATH).resolve(strict=True) == Path(PYTHON_PATH),
            'Expected physical packaged interpreter')
    require(not any(key == 'stallionfs' or key.startswith('stallionfs.') for key in sys.modules),
            'Expected fresh package context')
    package = SITE / 'stallionfs/__init__.py'
    extension = SITE / 'stallionfs/_scan.cpython-313-darwin.so'
    for path in (package, extension):
        require(path.resolve(strict=True) == path and path.is_file(),
                'Expected physical packaged module')
    sys.path.insert(0, str(SITE))
    import stallionfs
    from stallionfs import _scan
    require(stallionfs.__file__ == str(package) and _scan.__file__ == str(extension),
            'Unexpected module origin')
    return _scan.mount_for_descriptor


@contextmanager
def opened(name, flags, parent=None):
    fd = os.open(name, flags, 0o600, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def check_mount(fd, witness, volume, observe):
    row = dict(observe(fd))
    row['fsid'] = list(row['fsid'])
    require(row['path'] == str(volume) and row['filesystem'] == 'stallionfs'
            and row['owner'] == os.getuid() and row['readonly'] is False
            and row['ignore_ownership'] is False, 'Unexpected mounted filesystem')
    # The native row includes the source text. It is not backing-image authority.
    require(json.dumps(row, sort_keys=True) == json.dumps(witness, sort_keys=True),
            'Mounted descriptor differs from accepted observation')
    return row


def absent(repo, name):
    try:
        os.stat(name, dir_fd=repo, follow_symlinks=False)
    except FileNotFoundError as error:
        if error.errno == errno.ENOENT:
            return
        raise
    raise ValueError('Unexpected entry: ' + name)


def file_identity(repo, fd, name):
    info = os.fstat(fd)
    entry = os.stat(name, dir_fd=repo, follow_symlinks=False)
    require(stat.S_ISREG(info.st_mode) and info.st_dev == os.fstat(repo).st_dev
            and info.st_nlink == 1 and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and os.path.samestat(info, entry),
            'Unexpected file identity: ' + name)
    return info.st_dev, info.st_ino


def create(repo, name, content):
    with opened(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, repo) as fd:
        identity = file_identity(repo, fd, name)
        offset = 0
        while offset < len(content):
            count = os.write(fd, content[offset:])
            require(count > 0, 'Write made no progress')
            offset += count
        os.fsync(fd)
        require(file_identity(repo, fd, name) == identity, 'Created entry changed')
    return identity


def verify(repo, name, expected, identity=None):
    entry = os.stat(name, dir_fd=repo, follow_symlinks=False)
    require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1,
            'Expected an ordinary single-link entry: ' + name)
    with opened(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, repo) as fd:
        require(os.path.samestat(entry, os.fstat(fd)), 'Entry changed during open')
        before = file_identity(repo, fd, name)
        require(identity is None or identity == before, 'Created entry was replaced')
        actual = bytearray()
        while len(actual) <= len(expected):
            chunk = os.read(fd, len(expected) + 1 - len(actual))
            if not chunk:
                break
            actual.extend(chunk)
        require(actual == expected, 'Unexpected content: ' + name)
        require(file_identity(repo, fd, name) == before, 'Read entry changed')
    return {'name': name, 'length': len(actual), 'sha256': hashlib.sha256(actual).hexdigest()}


def probe(store, workspace, trial, phase, witness, observe):
    require(all(re.fullmatch('[0-9a-f]{32}', value) for value in (workspace, trial)),
            'Expected workspace and trial as 32 lowercase hexadecimal digits')
    require(phase in PHASES, 'Unknown phase')
    root = Path(store)
    require(root.anchor == '/' and str(root) == store and '..' not in root.parts,
            'Expected a physical absolute store path')
    volume = root / 'workspaces' / workspace / 'volume'
    expected_repo = volume / 'repo'
    require(os.getcwd() == str(expected_repo), 'Unexpected child working directory')
    content = {key: f'stallionfs-persistence-v1 {workspace} {trial} {key}\n'.encode('ascii')
               for key in NAMES}

    with ExitStack() as stack:
        repo = stack.enter_context(opened('.', DIRECTORY))
        parent = stack.enter_context(opened('/', DIRECTORY))
        for part in volume.parts[1:]:
            parent = stack.enter_context(opened(part, DIRECTORY, parent))
        named_repo = stack.enter_context(opened('repo', DIRECTORY, parent))
        here = os.fstat(repo)
        require(os.path.samestat(here, os.fstat(named_repo)) and here.st_uid == os.getuid()
                and here.st_dev == os.fstat(parent).st_dev, 'Repository identity differs')
        check_mount(repo, witness, volume, observe)
        require(os.access('.', os.W_OK | os.X_OK, dir_fd=repo), 'Repository is not writable')
        files = {}
        created = {}
        if phase == 'create-a':
            absent(repo, NAMES['B'])
            created['A'] = create(repo, NAMES['A'], content['A'])
        if phase == 'create-b':
            verify(repo, NAMES['A'], content['A'])
            check_mount(repo, witness, volume, observe)
            created['B'] = create(repo, NAMES['B'], content['B'])
        files['A'] = verify(repo, NAMES['A'], content['A'], created.get('A'))
        missing = []
        if phase in ('create-a', 'verify-a'):
            absent(repo, NAMES['B'])
            missing.append(NAMES['B'])
        else:
            files['B'] = verify(repo, NAMES['B'], content['B'], created.get('B'))
        mount = check_mount(repo, witness, volume, observe)
    return dict(tag=TAG, workspace=workspace, trial=trial, phase=phase, mount=mount,
                repository=str(expected_repo), files=files, absent=missing)


def unique_fields(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs), 'Duplicate field in mount observation')
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('store')
    parser.add_argument('workspace')
    parser.add_argument('trial')
    parser.add_argument('phase', choices=PHASES)
    parser.add_argument('mount_json', help='Accepted JSON mount row for this mount interval')
    args = parser.parse_args()
    witness = json.loads(args.mount_json, object_pairs_hook=unique_fields)
    receipt = probe(args.store, args.workspace, args.trial, args.phase, witness, packaged_observer())
    print(json.dumps(receipt, sort_keys=True), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, ImportError) as error:
        sys.exit(f'Persistence probe failed: {error}')
