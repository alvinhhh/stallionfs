"""Admit a cold source install and its missing-app report on the hosted runner."""

import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import shlex
import sys
import sysconfig
import tarfile
import tomllib


APP = Path('/Applications/StallionFS.app')
QUALIFICATION = 'Passing these checks does not imply release qualification or extension enablement.'
REMOVAL_PLAN = [
    'See the finite removal and restoration procedure in the FSKit maintenance guide '
    '(https://github.com/alvinhhh/stallionfs/blob/main/docs/fskit-maintenance.md#finite-removal-and-restoration-procedure).',
    'Removal and restoration require independent artifact and publisher verification, known installation history, '
    'and fresh, complete downtime across all users. Stop while provenance, history, or activity is uncertain.',
    'Removal requires the exact admitted app and independently authenticated recovery bytes. '
    'Restoration requires the exact last installed artifact and confirmation that no newer executable could have been installed. '
    'Follow the guide for the actual app state.',
    'Use the guide for your exact owned command link and File System Extension settings. '
    "Preserve other users' links, foreign entries, and system registrations.",
    'Keep your workspaces, snapshots and recovery data in {root}, along with other stores, external files and recovery archives.',
]


class AdmissionError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise AdmissionError(message)


def verify_doctor(text, structured, *, version, scripts, store, home, macos):
    helper = str(scripts / 'stallionfs-python')
    command = home / '.local/bin/sfs'
    selected = str(scripts / 'sfs')
    missing = str(FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(APP / 'Contents/Info.plist')))
    skipped = {'state': 'skipped', 'error': 'App is absent'}
    removal = [step.format(root=store) for step in REMOVAL_PLAN]
    report = {
        'ready': False,
        'informational': ['developer_id_signature', 'gatekeeper_accepted', 'store_root_exists'],
        'checks': dict.fromkeys((
            'app_present', 'extension_present', 'host_executable_usable', 'extension_matches_app',
            'app_platform_compatible', 'version_matches_cli', 'command_installed', 'command_on_path',
            'developer_id_signature', 'gatekeeper_accepted', 'store_root_exists',
        ), False),
        'cli_version': version,
        'python_helper': helper,
        'command': {
            'state': 'missing', 'command': str(command), 'target': str(APP / 'Contents/Resources/Runtime/CLI/bin/sfs'),
            'on_path': False, 'path_setup': 'export PATH=' + shlex.quote(str(command.parent)) + ':"$PATH"',
            'dangling': False, 'executable': False, 'path_ambiguous': False, 'path_command': selected,
        },
        'app': {
            'path': str(APP), 'present': False, 'host_executable_usable': False, 'extension_present': False,
            'extension_matches_app': False, 'version': None, 'bundle_version': None,
            'version_matches_cli': False, 'error': missing,
        },
        'app_platform': {
            'state': 'unsupported', 'macos_version': macos, 'hardware': 'Apple silicon',
            'minimum_macos': '27.0', 'required_hardware': 'Apple silicon',
        },
        'signature': {'state': 'unknown', 'verify': skipped, 'details': skipped, 'authorities': []},
        'gatekeeper': {'state': 'skipped', 'probe': skipped},
        'store_root': {'path': str(store), 'exists': False},
        'removal_plan': removal,
        'qualification': QUALIFICATION,
    }
    require(structured == json.dumps(report, sort_keys=True) + '\n', 'Unexpected structured installation report')
    lines = [
        'Installation: not ready',
        QUALIFICATION,
        'CLI version: ' + version,
        'Python helper: ' + helper,
        f'Command: missing at {command}, not on PATH, PATH selects {selected}',
        f'App: {APP}, missing: {missing}',
        f'FSKit app platform: unsupported (Apple silicon, macOS {macos}). '
        'The packaged app requires Apple silicon and macOS 27.0 or newer.',
        'Signature: unknown: App is absent',
        'Gatekeeper: skipped: App is absent',
        f'Store root: {store}, not created yet (informational)',
        'Removal plan (instructions only; nothing has been changed):',
        *(f'{index}. {step}' for index, step in enumerate(removal, 1)),
        'Release signing (informational, not part of readiness): no Developer ID signature; not accepted by Gatekeeper.',
        'Not ready: app missing; extension missing; FSKit app requirements are unmet or unknown; '
        'app version must match CLI; command link must be installed; command must be on PATH.',
    ]
    require(text == '\n'.join(lines) + '\n', 'Unexpected text installation report')


def pip_failure(lines):
    """Report a build stage without echoing pip output or local paths."""
    stage = 'Source installation failed'
    for line in lines:
        line = line.lower()
        if any(marker in line for marker in (
                'installing build dependencies ... error', 'installing backend dependencies ... error',
                'when installing build dependencies', 'pip subprocess to install build dependencies',
                'could not find a version that satisfies the requirement setuptools')):
            return 'Build dependency setup failed'
        if any(marker in line for marker in (
                'urllib.request.urlopen(urls[name]', 'source download exceeds bounds', 'pinned git build input',
                'corresponding git source differs', 'pinned curl header', 'source archive exceeds bounds')):
            return 'Git source download or verification failed'
        if ('failed building wheel for stallionfs' in line or
                'building wheel for stallionfs (pyproject.toml) ... error' in line):
            stage = 'StallionFS wheel build failed'
    return stage


def verify_git(source, runtime):
    # Use the package in the new venv. The pip failure path runs before it exists.
    from stallionfs import _git_runtime

    try:
        payload = _git_runtime.regular_payload(runtime, allow_wheel_umask=True)
    except (OSError, ValueError, EOFError, tarfile.TarError):
        raise AdmissionError('Installed Git payload failed validation') from None
    recipe_hash = hashlib.sha256((source / 'tools/build_git_runtime.py').read_bytes()).hexdigest()
    require(payload['manifest']['build']['recipe_sha256'] == recipe_hash,
            'Installed Git runtime differs from source build recipe')
    require(os.access(runtime / 'bin/git', os.X_OK), 'Installed Git is not executable')


def main(source):
    version = tomllib.loads((source / 'pyproject.toml').read_text())['project']['version']
    scripts = Path(sysconfig.get_path('scripts'))
    macos = platform.mac_ver()[0]
    require(sys.version_info[:2] == (3, 12) and macos.split('.')[0] == '15' and platform.machine() == 'arm64',
            'Expected macOS 15 arm64 and Python 3.12')
    for name in ('version', 'help', 'doctor.text', 'doctor.json'):
        require(not Path(name + '.err').read_bytes(), f'{name} wrote to stderr')
    require(Path('version.txt').read_text() == version + '\n', 'Installed version differs from source')
    require(Path('help.txt').read_text().startswith('usage: '), 'Installed help lacks usage')
    verify_doctor(Path('doctor.text').read_text(), Path('doctor.json').read_text(), version=version, scripts=scripts,
                  store=Path(os.environ['STALLIONFS_HOME']), home=Path(pwd.getpwuid(os.getuid()).pw_dir), macos=macos)

    verify_git(source, Path(sysconfig.get_path('platlib')) / 'stallionfs/_git')
    print(f'Admitted sfs {version}, help usage, compiled Git payload, and complete missing-app reports with store absent')


if __name__ == '__main__':
    if sys.argv[1:] == ['--pip-failure']:
        print(pip_failure(sys.stdin))
        sys.exit(0)
    try:
        main(Path(sys.argv[1]))
    except AdmissionError as error:
        sys.exit(str(error))
    except (OSError, ImportError, KeyError, TypeError, ValueError):
        sys.exit('Could not read source-install evidence')
