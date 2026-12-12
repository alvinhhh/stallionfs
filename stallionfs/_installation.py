"""Read-only installation observations, not release qualification."""
import ctypes
import errno
import os
from pathlib import Path
import platform
import plistlib
import re
import stat
import struct
import subprocess
import sys
import sysconfig
from xml.parsers.expat import ExpatError

from . import __version__, _command

APP = Path('/Applications/StallionFS.app')
_APP_MINIMUM_MACOS = (27, 0)
INFORMATIONAL = frozenset({'store_root_exists', 'developer_id_signature', 'gatekeeper_accepted'})
INFO_ERRORS = (OSError, ValueError, TypeError, AttributeError, plistlib.InvalidFileException, ExpatError)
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
    'Preserve other users\' links, foreign entries, and system registrations.',
    'Keep your workspaces, snapshots and recovery data in {root}, along with other stores, external files and recovery archives.',
]


def _is_dir(path):
    try:
        return path.is_dir()
    except OSError:
        return False


def _probe(executable, arguments):
    tool = Path(executable).name
    try:
        result = subprocess.run([executable, *arguments], stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=10, check=False)
        return {'state': 'completed', 'returncode': result.returncode,
                'stdout': result.stdout, 'stderr': result.stderr}
    except FileNotFoundError:
        return {'state': 'unavailable', 'error': tool + ' is not available'}
    except subprocess.TimeoutExpired:
        return {'state': 'timeout', 'error': tool + ' timed out after 10 seconds'}
    except (OSError, UnicodeError) as error:
        return {'state': 'error', 'error': str(error)}


def _path_command(name):
    """First executable `name` on PATH, and whether a ~ entry precedes it.

    Shells disagree on ~ in PATH (bash and sh expand ~, ~+, ~-, ~N and ~user; zsh
    expands none), so the result is ambiguous when such an entry is searched first.
    """
    for directory in os.environ.get('PATH', os.defpath).split(os.pathsep):
        if directory.startswith('~'):
            return None, True
        candidate = Path(directory or '.') / name
        try:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate, False
        except OSError:
            continue
    return None, False


def _same_directory(left, right):
    try:
        return os.path.samefile(left, right)
    except OSError:
        return False


def _arm64_executable(fd, size):
    """Check the packaged Mach-O layout without executing or mapping the file."""
    arm64 = 0x0100000c
    start = 0
    header = os.pread(fd, 32, 0)
    magic, count = struct.unpack_from('>II', header)
    if magic in (0xcafebabe, 0xcafebabf):  # fat_header, fat_arch or fat_arch_64
        # The packager admits arm64, arm64e and x86_64 once each.
        if not 1 <= count <= 3:
            return False
        arch = struct.Struct('>IIIII' if magic == 0xcafebabe else '>IIQQII')
        table = os.pread(fd, count * arch.size, 8)
        if len(table) != count * arch.size:
            return False
        selected = None
        for cpu, subtype, offset, length, *_ in arch.iter_unpack(table):
            if offset < 8 + len(table) or offset + length > size:
                return False
            if cpu == arm64 and subtype & 0xffffff == 0:
                if selected is not None:
                    return False
                selected = offset, length
        if selected is None or selected[1] < 32:
            return False
        start, size = selected
        header = os.pread(fd, 32, start)

    magic, cpu, subtype, kind, count, length, _, _ = struct.unpack('<8I', header)
    if (magic != 0xfeedfacf or cpu != arm64 or subtype & 0xffffff or kind != 2  # MH_EXECUTE
            or not 0 < count <= 1024 or not 8 * count <= length <= min(size - 32, 1024 * 1024)):
        return False
    commands = os.pread(fd, length, start + 32)
    if len(commands) != length:
        return False
    pos = text_end = entry = 0
    macos = False
    for _ in range(count):
        cmd, n = struct.unpack_from('<II', commands, pos)
        if n < 8 or n % 8 or pos + n > length:
            return False
        if cmd == 0x19:  # LC_SEGMENT_64
            if n < 72:
                return False
            offset, span, _, protection = struct.unpack_from('<QQII', commands, pos + 40)
            if offset + span > size:
                return False
            if offset == 0 and protection & 4:  # VM_PROT_EXECUTE
                text_end = span
        elif cmd == 0x80000028:  # LC_MAIN
            if n != 24 or entry:
                return False
            entry, = struct.unpack_from('<Q', commands, pos + 8)
        elif cmd == 0x32:  # LC_BUILD_VERSION
            if n < 24 or struct.unpack_from('<I', commands, pos + 8)[0] != 1:
                return False
            macos = True
        pos += n
    return macos and pos == length and 32 + length <= entry and entry + 4 <= text_end


def _usable_executable(path):
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size < 32 or not os.access(path, os.X_OK):
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            current = os.fstat(fd)
            return (stat.S_ISREG(current.st_mode) and os.path.samestat(before, current) and current.st_size >= 32
                    and _arm64_executable(fd, current.st_size))
        finally:
            os.close(fd)
    except (OSError, struct.error):
        return False


def _command_status():
    home = _command._home()
    target = APP / 'Contents/Resources/Runtime/CLI/bin/sfs'
    with _command._bin(home, create=False) as held:
        entry = None if held is None else _command._link(held[-1][2])
        if held is not None:
            _command._check_directories(held)
        result = _command._result(home, entry, target)
        result['dangling'] = _command._ours(entry, target) and not target.exists()
        result['executable'] = _usable_executable(target)
        resolved, result['path_ambiguous'] = _path_command('sfs')
        result['path_command'] = None if resolved is None else str(resolved)
        result['on_path'] = (resolved is not None and not result['path_ambiguous']
                             and _same_directory(resolved.parent, home / '.local/bin')
                             and _command._ours(entry, target) and result['executable'])
        return result


def _bundle_info(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('Info.plist must be a regular file')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError('Info.plist must be a regular file')
        return plistlib.load(source)


def _check_extension(extension, version, build):
    info = _bundle_info(extension / 'Contents/Info.plist')
    if info.get('CFBundleIdentifier') != 'com.alvinhhh.stallionfs.module':
        raise ValueError('Unexpected extension bundle identifier')
    if info.get('CFBundleExecutable') != 'StallionFS':
        raise ValueError('Unexpected extension executable name')
    if not version or info.get('CFBundleShortVersionString') != version:
        raise ValueError('Extension version does not match the app')
    if not build or info.get('CFBundleVersion') != build:
        raise ValueError('Extension build does not match the app')
    binary = extension / 'Contents/MacOS/StallionFS'
    if not _usable_executable(binary):
        raise ValueError('Extension executable is missing or unusable')


def _rosetta_translated():
    try:
        probe = ctypes.CDLL(None, use_errno=True).sysctlbyname
        probe.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                          ctypes.c_void_p, ctypes.c_size_t)
        probe.restype = ctypes.c_int
        translated = ctypes.c_int()
        size = ctypes.c_size_t(ctypes.sizeof(translated))
        status = probe(b'sysctl.proc_translated', ctypes.byref(translated), ctypes.byref(size), None, 0)
    except (AttributeError, OSError):
        return None
    if status == -1 and ctypes.get_errno() == errno.ENOENT:
        return False
    if status == 0 and size.value == ctypes.sizeof(translated) and translated.value in (0, 1):
        return bool(translated.value)
    return None


def _app_platform():
    version = running = hardware = None
    minimum = '.'.join(map(str, _APP_MINIMUM_MACOS))
    if sys.platform == 'darwin':
        try:
            observed = platform.mac_ver()[0]
        except (OSError, KeyError, TypeError, ValueError, ExpatError):
            observed = ''
        if isinstance(observed, str) and re.fullmatch(r'[0-9]{1,4}(?:\.[0-9]{1,4}){0,2}', observed):
            version = observed
            parts = tuple(map(int, version.split('.')))
            running = parts + (0,) * (3 - len(parts))
        try:
            machine = platform.machine()
        except OSError:
            machine = ''
        if machine == 'arm64':
            hardware = 'Apple silicon'
        elif machine == 'x86_64':
            translated = _rosetta_translated()
            if translated is not None:
                hardware = 'Apple silicon' if translated else 'Intel'
    if sys.platform != 'darwin' or hardware == 'Intel' or (running is not None and running < _APP_MINIMUM_MACOS):
        state = 'unsupported'
    elif version is None or hardware is None:
        state = 'unknown'
    else:
        state = 'supported'
    return {'state': state, 'macos_version': version, 'hardware': hardware, 'minimum_macos': minimum,
            'required_hardware': 'Apple silicon'}


def inspect(root):
    root = Path(root).expanduser().absolute()
    extension = APP / 'Contents/Extensions/StallionFS.appex'
    app = {'path': str(APP), 'present': _is_dir(APP),
           'host_executable_usable': False, 'extension_present': _is_dir(extension),
           'extension_matches_app': False}
    try:
        info = _bundle_info(APP / 'Contents/Info.plist')
        version, build = info.get('CFBundleShortVersionString'), info.get('CFBundleVersion')
        if not isinstance(version, str) or not isinstance(build, str):
            raise ValueError('Missing or invalid bundle version fields')
        app.update(version=version, bundle_version=build, version_matches_cli=version == __version__)
    except INFO_ERRORS as error:
        app.update(version=None, bundle_version=None, version_matches_cli=False, error=str(error))
    else:
        if app['present']:
            try:
                if info.get('CFBundleExecutable') != 'StallionFS':
                    raise ValueError('Unexpected app executable name')
                binary = APP / 'Contents/MacOS/StallionFS'
                if not _usable_executable(binary):
                    raise ValueError('App executable is missing or unusable')
            except (OSError, ValueError) as error:
                app['host_error'] = str(error)
            else:
                app['host_executable_usable'] = True
    if app['extension_present']:
        try:
            _check_extension(extension, app['version'], app['bundle_version'])
        except INFO_ERRORS as error:
            app['extension_error'] = str(error)
        else:
            app['extension_matches_app'] = True
    try:
        command = _command_status()
    except (OSError, ValueError, KeyError, TypeError) as error:
        command = {'state': 'error', 'error': str(error)}
    if app['present']:
        verify = _probe('/usr/bin/codesign', ['--verify', '--deep', '--strict', str(APP)])
        details = _probe('/usr/bin/codesign', ['-dv', str(APP)])
        assessment = _probe('/usr/sbin/spctl', ['--assess', '--no-cache', '--type', 'execute', str(APP)])
    else:
        verify = {'state': 'skipped', 'error': 'App is absent'}
        details = dict(verify)
        assessment = dict(verify)
    signature = {'state': 'unknown', 'verify': verify, 'details': details}
    authorities = [line.removeprefix('Authority=') for line in
                   (details.get('stdout', '') + '\n' + details.get('stderr', '')).splitlines()
                   if line.startswith('Authority=')]
    signature['authorities'] = authorities
    if verify['state'] != 'completed' or details['state'] != 'completed':
        signature['state'] = 'unknown'
    else:
        diagnostic = verify['stderr'] + '\n' + details['stderr']
        if 'not signed at all' in diagnostic:
            signature['state'] = 'unsigned'
        elif verify['returncode'] != 0:
            signature['state'] = 'invalid'
        elif details['returncode'] != 0:
            signature['state'] = 'unknown'
        elif 'Signature=adhoc' in diagnostic:
            signature['state'] = 'ad-hoc'
        elif any(authority.startswith('Developer ID Application:') for authority in authorities):
            signature['state'] = 'Developer ID'
        else:
            signature['state'] = 'other'
    gatekeeper = {'state': ('accepted' if assessment['returncode'] == 0 else 'rejected')
                  if assessment['state'] == 'completed' else assessment['state'], 'probe': assessment}
    app_platform = _app_platform()
    checks = {
        'app_present': app['present'], 'extension_present': app['extension_present'],
        'host_executable_usable': app['host_executable_usable'],
        'extension_matches_app': app['extension_matches_app'],
        'app_platform_compatible': app_platform['state'] == 'supported',
        'version_matches_cli': app['version_matches_cli'],
        'command_installed': command['state'] == 'installed' and command.get('executable', False)
                             and not command.get('dangling', False),
        'command_on_path': command.get('on_path', False),
        'developer_id_signature': signature['state'] == 'Developer ID',
        'gatekeeper_accepted': gatekeeper['state'] == 'accepted',
        'store_root_exists': _is_dir(root),
    }
    invoked = Path(sys.argv[0]).absolute()
    helper = (invoked.with_name('stallionfs-python') if invoked.name in ('sfs', 'stallionfs', 'stallionfs-python')
              else Path(sysconfig.get_path('scripts')) / 'stallionfs-python')
    return {'ready': all(value for name, value in checks.items() if name not in INFORMATIONAL),
            'informational': sorted(INFORMATIONAL),
            'checks': checks, 'cli_version': __version__,
            'python_helper': str(helper), 'command': command,
            'app': app, 'app_platform': app_platform, 'signature': signature, 'gatekeeper': gatekeeper,
            'store_root': {'path': str(root), 'exists': checks['store_root_exists']},
            'removal_plan': [step.format(root=root) for step in REMOVAL_PLAN],
            'qualification': QUALIFICATION}


def describe(result):
    lines = ['Installation: ' + ('ready' if result['ready'] else 'not ready'),
             result['qualification'], 'CLI version: ' + result['cli_version'],
             'Python helper: ' + result['python_helper']]
    command = result['command']
    command_text = command['state']
    if command.get('command'):
        command_text += ' at ' + command['command']
        command_text += ', on PATH' if command['on_path'] else ', not on PATH'
    if command.get('dangling'):
        command_text += ', broken link (target is missing)'
    elif command.get('state') == 'installed' and not command.get('executable'):
        command_text += ', target is not executable'
    if command.get('path_ambiguous'):
        command_text += (', PATH has a ~ entry before any sfs, which shells resolve differently;'
                         ' replace ~ with $HOME or an absolute path')
    elif command.get('path_command') and not command['on_path']:
        command_text += ', PATH selects ' + command['path_command']
    if command.get('error'):
        command_text += ': ' + command['error']
    lines.append('Command: ' + command_text)
    app = result['app']
    app_text = app['path']
    if app['present']:
        if app['version'] is not None:
            app_text += ', version ' + app['version']
            app_text += ' (matches CLI)' if app['version_matches_cli'] else ' (does not match CLI)'
            app_text += ', build ' + app['bundle_version']
        else:
            app_text += ', version unavailable'
        if app.get('host_error'):
            app_text += ', ' + app['host_error']
        app_text += ', extension present' if app['extension_present'] else ', extension missing'
        if app.get('extension_error'):
            app_text += ' (' + app['extension_error'] + ')'
    else:
        app_text += ', missing'
    if app.get('error'):
        app_text += ': ' + app['error']
    lines.append('App: ' + app_text)
    app_platform = result['app_platform']
    hardware = app_platform['hardware'] or 'processor unknown'
    version = 'macOS ' + app_platform['macos_version'] if app_platform['macos_version'] else 'macOS version unknown'
    lines.append(f"FSKit app platform: {app_platform['state']} ({hardware}, {version}). "
                 f"The packaged app requires {app_platform['required_hardware']} and macOS "
                 f"{app_platform['minimum_macos']} or newer.")
    signature = result['signature']
    signature_text = signature['state']
    if signature['authorities']:
        signature_text += ' (' + '; '.join(signature['authorities']) + ')'
    if signature['state'] == 'unknown':
        reasons = []
        for probe in (signature['verify'], signature['details']):
            reason = probe.get('error')
            if not reason and probe.get('returncode', 0) != 0:
                reason = probe.get('stderr', '').strip() or 'codesign exited ' + str(probe['returncode'])
            if reason and reason not in reasons:
                reasons.append(reason)
        if reasons:
            signature_text += ': ' + '; '.join(reasons)
    lines.append('Signature: ' + signature_text)
    gatekeeper = result['gatekeeper']
    gatekeeper_text = gatekeeper['state']
    if gatekeeper['probe'].get('error'):
        gatekeeper_text += ': ' + gatekeeper['probe']['error']
    lines.append('Gatekeeper: ' + gatekeeper_text)
    store = result['store_root']
    lines.append('Store root: ' + store['path'] + (', exists' if store['exists'] else ', not created yet (informational)'))
    lines.append('Removal plan (instructions only; nothing has been changed):')
    lines.extend(str(index) + '. ' + step for index, step in enumerate(result['removal_plan'], 1))
    names = {'app_present': 'app missing', 'extension_present': 'extension missing',
             'app_platform_compatible': 'FSKit app requirements are unmet or unknown',
             'version_matches_cli': 'app version must match CLI',
             'command_installed': 'command link must be installed', 'command_on_path': 'command must be on PATH'}
    if app['present']:
        names['host_executable_usable'] = 'app executable must be usable'
    if app['extension_present']:
        names['extension_matches_app'] = 'extension must match the app'
    signing = {'developer_id_signature': 'no Developer ID signature', 'gatekeeper_accepted': 'not accepted by Gatekeeper'}
    unsigned = [label for name, label in signing.items() if not result['checks'][name]]
    if unsigned:
        lines.append('Release signing (informational, not part of readiness): ' + '; '.join(unsigned) + '.')
    failed = [label for name, label in names.items() if not result['checks'][name]]
    if failed:
        lines.append('Not ready: ' + '; '.join(failed) + '.')
    return '\n'.join(lines)
