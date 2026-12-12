"""Exercise a public alpha.2 folder store with the freshly installed candidate."""

import base64
import hashlib
from importlib.metadata import distribution
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile
import time


class CheckFailed(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


OUTPUT_LIMIT = 256 * 1024


def run(*args, timeout=120):
    # Both the pipe read and the wait after EOF share one deadline.
    deadline = time.monotonic() + timeout
    output = bytearray()
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0 and select.select([child.stdout], [], [], remaining)[0], 'Command timed out')
                chunk = os.read(child.stdout.fileno(), min(65536, OUTPUT_LIMIT + 1 - len(output)))
                if not chunk:
                    break
                require(len(output) + len(chunk) <= OUTPUT_LIMIT, 'Unexpected command output size')
                output.extend(chunk)
            require(child.wait(timeout=max(0, deadline - time.monotonic())) == 0, 'Command failed')
        except subprocess.TimeoutExpired:
            raise CheckFailed('Command timed out') from None
        finally:
            if child.returncode is None:
                child.kill()  # The Popen context reaps the child.
    return bytes(output)


def verify_helper(scripts, helper):
    # Both archives are installed with bin/pip. Its shebang can use python3.X
    # even though this check was started with bin/python.
    pip = (scripts / 'pip').read_bytes()
    for python in scripts.glob('python*'):
        if not re.fullmatch(r'python(?:3(?:\.\d+t?)?)?', python.name) or not os.access(python, os.X_OK):
            continue
        executable = os.fsencode(python)
        headers = [] if re.search(rb'\s', executable) else [b'#!' + executable + b'\n']
        # pip quotes a path containing spaces. Only admit literal shell words.
        if re.fullmatch(rb'[/A-Za-z0-9._+ @%:=,-]+', executable):
            word = b'"' + executable + b'"' if b' ' in executable else executable
            headers.append(b"#!/bin/sh\n'''exec' " + word + b" \"$0\" \"$@\"\n' '''\n")
        if pip.startswith(tuple(headers)) and helper.startswith(tuple(headers)):
            require(b'from stallionfs.__main__ import main' in helper.splitlines(), 'Unexpected helper entry point')
            return
    raise CheckFailed('Unexpected helper interpreter')


def verify_install(checkout, revision, source, venv):
    # Run under the selected venv's isolated interpreter, outside both archives.
    from stallionfs import core

    require(Path(sys.prefix) == venv and run('git', '-C', checkout, 'rev-parse', 'HEAD').decode().strip() == revision,
            'Unexpected interpreter or checkout')
    dist = distribution('stallionfs')
    require(json.loads(dist.read_text('direct_url.json'))['url'] == source.as_uri(),
            'Installed distribution came from another source')
    module = Path(core.__file__).resolve(strict=True)
    require(module.is_relative_to(venv) and module.read_bytes() == (source / 'stallionfs/core.py').read_bytes()
            == run('git', '-C', checkout, 'show', revision + ':stallionfs/core.py'),
            'Installed module differs from pinned source')
    for name in ('sfs', 'stallionfs-python'):
        path = venv / 'bin' / name
        require(path.resolve(strict=True) == path and os.access(path, os.X_OK), 'Unexpected launcher path')
        record, = (f for f in dist.files if f.name == name and dist.locate_file(f).resolve() == path)
        data = path.read_bytes()
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
        require(record.hash.mode == 'sha256' and record.hash.value == digest, 'Installed launcher differs from RECORD')
        if name == 'stallionfs-python':
            verify_helper(venv / 'bin', data)
    require(run(venv / 'bin/sfs', '--version') == b'0.7.0\n', 'Unexpected installed version')


def identifier(value, length=32):
    require(isinstance(value, str) and re.fullmatch(rf'[0-9a-f]{{{length}}}', value), 'Invalid object ID')
    return value


def identity(path):
    require(path.resolve(strict=True) == path and path.is_dir(), 'Unexpected directory')
    info = path.stat()
    return [info.st_dev, info.st_ino]


def verify_restored_identity(active, closed):
    require(identity(active) == closed['object'] and identity(active / 'repo') == closed['payload'],
            'Unexpected restored directory identity')


def tracked_entry(repo):
    entry = run('git', '-C', repo, 'ls-files', '--stage', '--', 'tracked')
    require(re.fullmatch(rb'100644 (?:[0-9a-f]{40}|[0-9a-f]{64}) 0\ttracked\n', entry),
            'Expected one stage-0 index entry for tracked')
    return entry


def replace_fixture(path, data):
    # Never follow a returned CLI path or truncate a linked fixture.
    require(path.resolve(strict=True) == path and path.is_file(), 'Unexpected fixture path')
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
    os.replace(stream.name, path)


def verify_retained(result, snapshot, recovery, workspace, protected):
    require(result == {'snapshots': [snapshot], 'recovery': [recovery],
                       'protected': [workspace + '.json'] if protected else []},
            'Unexpected retained IDs or trash protection')


def exercise(alpha, candidate, root):
    store = root / 'store'
    require(Path(os.environ['STALLIONFS_HOME']) == store and not os.path.lexists(store), 'Expected a fresh store')
    source = root / 'fixture'
    source.mkdir()
    run('git', '-C', source, 'init', '-q', '--template=')
    run('git', '-C', source, 'config', '--local', 'user.name', 'Upgrade test')
    run('git', '-C', source, 'config', '--local', 'user.email', 'upgrade@example.invalid')
    original, before_rollback, after_rollback = b'snapshot\n', b'recovery\n', b'restored workspace\n'
    (source / 'tracked').write_bytes(original)
    run('git', '-C', source, 'add', '--', 'tracked')
    run('git', '-C', source, 'commit', '-qm', 'Initial fixture')
    commit = run('git', '-C', source, 'rev-parse', 'HEAD').decode().strip()
    index_entry = tracked_entry(source)

    def cli(executable, *args):
        print(('Alpha.2' if executable == alpha else 'Candidate'), args[0], flush=True)
        return json.loads(run(executable, '--json', *args))

    seed = identifier(cli(alpha, 'prepare', source, '--key', 'source-upgrade')['id'], 64)
    created = cli(alpha, 'create', seed, '--jobs', '1')
    workspace = identifier(created['id'])
    branch = 'stallionfs/' + workspace
    active = store / 'workspaces' / workspace
    repo = active / 'repo'
    require((created['branch'], created['seed'], created['commit'], created['path']) ==
            (branch, seed, commit, str(repo)), 'Unexpected created workspace')
    first_identity = identity(active)
    saved = cli(alpha, 'snapshot', workspace, '--quiescent')
    snapshot = identifier(saved['id'])
    require(saved['workspace'] == workspace and saved['backend'] == 'folder', 'Unexpected snapshot owner')
    tracked = repo / 'tracked'
    replace_fixture(tracked, before_rollback)
    rolled = cli(alpha, 'rollback', workspace, snapshot, '--quiescent')
    recovery = identifier(rolled['recovery'])
    require(rolled['workspace'] == workspace and rolled['snapshot'] == snapshot and snapshot != recovery
            and tracked.read_bytes() == original, 'Unexpected rollback result')
    replace_fixture(tracked, after_rollback)
    require(cli(alpha, 'cleanup', '--enable')['enabled'] is True, 'Cleanup disabled')
    require(cli(alpha, 'enroll', workspace)['enrolled'] is True, 'Workspace unenrolled')
    closed = cli(alpha, 'close', workspace, '--quiescent')
    state_file = store / 'lifecycle' / (workspace + '.json')
    state = json.loads(state_file.read_bytes())
    require(state == {'format': 1, **closed} and state['id'] == workspace and state['enrolled'] is True
            and state['status'] == 'closed' and state['object'] == first_identity and state['payload'] == identity(repo),
            'Unexpected closed workspace state')
    print('Simulating eight days of closure by changing only the synthetic workspace closed_at field', flush=True)
    state['closed_at'] -= 8 * 24 * 60 * 60
    replace_fixture(state_file, json.dumps(state, allow_nan=False).encode())
    require(cli(alpha, 'cleanup', '--apply') == {'retired': [workspace], 'skipped': []}, 'Cleanup did not retire fixture')

    trash = store / 'trash' / workspace
    entry, = cli(candidate, 'list', 'trash')
    require(entry['id'] == workspace and entry['branch'] == branch and entry['path'] == str(trash / 'repo')
            and identity(trash) == first_identity and not os.path.lexists(active), 'Unexpected trashed workspace')
    marker = store / 'protected' / (workspace + '.json')
    protection = json.loads(marker.read_bytes())
    require(protection['object'] == first_identity and protection['generation'] == closed['generation']
            and protection['id'] == workspace, 'Unexpected protection record')
    verify_retained(cli(candidate, 'retained'), snapshot, recovery, workspace, True)
    require(cli(candidate, 'gc', '--older-than', '0') == {'would_delete': []}, 'GC selected protected trash')
    restored = cli(candidate, 'restore', workspace)
    require((restored['id'], restored['branch'], restored['seed'], restored['commit'], restored['path']) ==
            (workspace, branch, seed, commit, str(repo))
            and not os.path.lexists(trash), 'Unexpected restored workspace')
    verify_restored_identity(active, closed)
    verify_retained(cli(candidate, 'retained'), snapshot, recovery, workspace, False)
    require(not os.path.lexists(marker) and not os.path.lexists(marker.with_suffix('.restored')),
            'Restored workspace still has a protection record')
    repositories = (repo, store / 'snapshots' / snapshot / 'repo', store / 'recovery' / recovery / 'repo')
    verify_repositories(repositories, (after_rollback, original, before_rollback), branch, commit, index_entry)


def verify_repositories(repositories, expected_bytes, branch, commit, index_entry):
    require(len({tuple(identity(path / '.git')) for path in repositories}) == 3, 'Expected three independent repositories')
    for path, data in zip(repositories, expected_bytes, strict=True):
        require((path / 'tracked').read_bytes() == data
                and run('git', '-C', path, 'symbolic-ref', '--short', 'HEAD').decode().strip() == branch
                and run('git', '-C', path, 'rev-parse', 'HEAD').decode().strip() == commit
                and tracked_entry(path) == index_entry,
                'Unexpected workspace, snapshot or recovery contents')


def main(checkout, revision, source, old_checkout, old_revision, root):
    source, root = Path(source), Path(root)
    alpha, candidate = root / 'venv', source / '.venv'
    for tree, sha, archive, venv in ((old_checkout, old_revision, root / 'source', alpha),
                                     (checkout, revision, source, candidate)):
        print('Checking installed CLI and module for', sha, flush=True)
        run(venv / 'bin/python', '-I', '-B', __file__, '--verify-install', tree, sha, archive, venv)
        for path in (venv / 'bin/sfs', archive / 'stallionfs/core.py'):
            print(f'{sha} {path.name} sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}', flush=True)
    exercise(alpha / 'bin/sfs', candidate / 'bin/sfs', root)
    print('Restored alpha.2 folder, branch, snapshot and rollback recovery verified')


if __name__ == '__main__':
    try:
        if sys.argv[1] == '--verify-install':
            tree, sha, archive, venv = sys.argv[2:]
            verify_install(tree, sha, Path(archive), Path(venv))
        else:
            main(*sys.argv[1:])
    except CheckFailed as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError, ImportError):
        sys.exit('Source upgrade check failed at the reported stage')
