"""Installation observations use inert app fixtures and mocked platform probes."""
from contextlib import redirect_stderr, redirect_stdout
import ctypes
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from stallionfs import __main__ as cli, _installation as installation


def app_executable():
    """Inert arm64 Mach-O layout with one file-backed instruction slot."""
    start = 32 + 72 + 24 + 24
    header = struct.pack('<8I', 0xfeedfacf, 0x0100000c, 0, 2, 3, start - 32, 0, 0)
    text = struct.pack('<II16s4Q4I', 0x19, 72, b'__TEXT', 0, 16384, 0, start + 4, 5, 5, 0, 0)
    main = struct.pack('<IIQQ', 0x80000028, 24, start, 0)
    build = struct.pack('<6I', 0x32, 24, 1, 27 << 16, 27 << 16, 0)
    return header + text + main + build + bytes(4)


class Installation(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.app = self.root / 'StallionFS.app'
        self.extension = self.app / 'Contents/Extensions/StallionFS.appex'
        self.extension_binary = self.extension / 'Contents/MacOS/StallionFS'
        self.extension_binary.parent.mkdir(parents=True)
        self.extension_binary.write_bytes(app_executable())
        self.extension_binary.chmod(0o755)
        self.extension_info = self.extension / 'Contents/Info.plist'
        self.extension_metadata = {'CFBundleIdentifier': 'com.alvinhhh.stallionfs.module',
                                   'CFBundleExecutable': 'StallionFS',
                                   'CFBundleShortVersionString': installation.__version__,
                                   'CFBundleVersion': '146'}
        self.extension_info.write_bytes(plistlib.dumps(self.extension_metadata))
        self.info = self.app / 'Contents/Info.plist'
        self.host_metadata = {'CFBundleExecutable': 'StallionFS',
                              'CFBundleShortVersionString': installation.__version__,
                              'CFBundleVersion': '146'}
        self.info.write_bytes(plistlib.dumps(self.host_metadata))
        self.host_binary = self.app / 'Contents/MacOS/StallionFS'
        self.host_binary.parent.mkdir()
        self.host_binary.write_bytes(app_executable())
        self.host_binary.chmod(0o755)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.target = self.app / 'Contents/Resources/Runtime/CLI/bin/sfs'
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(app_executable())
        self.target.chmod(0o755)
        for item in (patch.object(installation, 'APP', self.app),
                     patch.object(installation.platform, 'mac_ver', return_value=('27.0', ('', '', ''), '')),
                     patch.object(installation.platform, 'machine', return_value='arm64'),
                     patch.object(installation._command, '_home', return_value=self.home),
                     patch.object(installation._command, '_acl'),
                     patch.object(installation.subprocess, 'run', side_effect=self.probe)):
            item.start()
            self.addCleanup(item.stop)
        self.bin = self.home / '.local/bin'
        self.bin.mkdir(parents=True)
        (self.bin / 'sfs').symlink_to(self.target)
        path = patch.dict(installation._command.os.environ, {'PATH': str(self.bin)})
        path.start()
        self.addCleanup(path.stop)

    def probe(self, argv, **kwargs):
        self.assertEqual(kwargs['timeout'], 10)
        self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
        self.assertTrue(kwargs['capture_output'])
        diagnostic = 'Authority=Developer ID Application: Example (TEAM)\n' if '-dv' in argv else ''
        return SimpleNamespace(returncode=0, stdout='', stderr=diagnostic)

    def test_ready_report_is_read_only(self):
        before = {str(path): (path.lstat().st_mode, path.lstat().st_mtime_ns)
                  for path in self.root.rglob('*')}
        with patch.object(installation.sys, 'argv', ['/installed/bin/sfs']):
            result = installation.inspect(self.root)
        self.assertTrue(result['ready'])
        self.assertTrue(result['checks']['host_executable_usable'])
        self.assertTrue(result['checks']['extension_matches_app'])
        self.assertEqual(result['signature']['state'], 'Developer ID')
        self.assertEqual(result['gatekeeper']['state'], 'accepted')
        self.assertEqual(result['app']['bundle_version'], '146')
        self.assertEqual(result['python_helper'], '/installed/bin/stallionfs-python')
        self.assertIn('does not imply release qualification', result['qualification'])
        after = {str(path): (path.lstat().st_mode, path.lstat().st_mtime_ns)
                 for path in self.root.rglob('*')}
        self.assertEqual(before, after)
        self.assertFalse((self.bin / installation._command.LOCK).exists())

    def test_installation_needs_attention_when_host_executable_is_missing(self):
        self.host_binary.unlink()
        with redirect_stdout(io.StringIO()) as output:
            code = cli.main(['--root', str(self.root), '--json', 'doctor', '--installation'])
        self.assertEqual(code, 1)
        result = json.loads(output.getvalue())
        self.assertFalse(result['ready'])
        self.assertTrue(result['checks']['app_present'])
        self.assertFalse(result['checks']['host_executable_usable'])
        self.assertTrue(result['checks']['extension_matches_app'])
        self.assertEqual(result['app']['bundle_version'], '146')
        self.assertEqual(result['signature']['state'], 'Developer ID')
        self.assertIn('App executable is missing or unusable', installation.describe(result))

    def test_host_executable_name_and_mode_are_required(self):
        self.info.write_bytes(plistlib.dumps(dict(self.host_metadata, CFBundleExecutable='OtherExecutable')))
        result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertEqual(result['app']['host_error'], 'Unexpected app executable name')
        self.info.write_bytes(plistlib.dumps(self.host_metadata))
        self.host_binary.chmod(0o644)
        result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertEqual(result['app']['host_error'], 'App executable is missing or unusable')

    def test_partial_app_executables_are_not_ready_even_with_execute_permission(self):
        whole = app_executable()
        store = self.root / 'absent'
        for binary, check in ((self.extension_binary, 'extension_matches_app'),
                              (self.host_binary, 'host_executable_usable'),
                              (self.target, 'command_installed')):
            for contents in (b'', b'x' * len(whole), whole[:32], whole[:-1]):
                with self.subTest(binary=binary.name, check=check, size=len(contents)):
                    binary.write_bytes(contents)
                    self.assertTrue(os.access(binary, os.X_OK))
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(cli.main(['--root', str(store), '--json', 'doctor', '--installation']), 1)
                    report = json.loads(output.getvalue())
                    self.assertFalse(report['ready'])
                    self.assertFalse(report['checks'][check])
                    self.assertIn('Not ready:', installation.describe(report))
                    self.assertFalse(store.exists())
                    self.assertEqual(binary.read_bytes(), contents)
            binary.write_bytes(whole)
        self.assertTrue(installation.inspect(store)['ready'])

    def test_app_executable_requires_a_macos_arm64_entry_in_a_complete_segment(self):
        for offset, value in ((4, 0x01000007), (12, 6), (16, 0), (20, 0xffffffff),
                              (36, 0), (92, 1), (112, 0), (136, 2)):
            with self.subTest(offset=offset):
                binary = bytearray(app_executable())
                struct.pack_into('<I', binary, offset, value)
                self.extension_binary.write_bytes(binary)
                self.assertFalse(installation.inspect(self.root)['ready'])

    def test_universal_app_checks_the_arm64_slice_within_its_declared_bounds(self):
        binary = app_executable()
        for magic, layout in ((0xcafebabe, '>5I'), (0xcafebabf, '>IIQQII')):
            for length in (len(binary), len(binary) - 1, len(binary) + 1, 31):
                with self.subTest(magic=magic, length=length):
                    header = struct.pack('>II', magic, 1)
                    fields = (0x0100000c, 0, 16384, length, 14)
                    table = struct.pack(layout, *fields, *((0,) if magic == 0xcafebabf else ()))
                    self.host_binary.write_bytes((header + table).ljust(16384, b'\0') + binary)
                    with patch.object(installation.os, 'pread', wraps=os.pread) as read:
                        self.assertEqual(installation.inspect(self.root)['ready'], length == len(binary))
                    if length < 32:
                        self.assertFalse(any(call.args[2] >= 16384 for call in read.call_args_list))

    def test_app_executable_read_error_or_symlink_is_not_ready(self):
        with patch.object(installation.os, 'pread', side_effect=OSError(errno.EIO, 'read failed')):
            self.assertFalse(installation.inspect(self.root)['ready'])
        self.extension_binary.unlink()
        self.extension_binary.symlink_to(self.host_binary)
        self.assertFalse(installation.inspect(self.root)['checks']['extension_matches_app'])

    def test_installation_needs_attention_on_older_macos(self):
        with (patch('platform.mac_ver', return_value=('26.6.2', ('', '', ''), '')),
              patch('platform.machine', return_value='arm64'),
              redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error):
            code = cli.main(['--root', str(self.root), '--json', 'doctor', '--installation'])
        self.assertEqual(code, 1)
        self.assertEqual(error.getvalue(), '')
        report = json.loads(output.getvalue())
        self.assertFalse(report['ready'])
        self.assertTrue(report['checks']['extension_matches_app'])
        self.assertFalse(report['checks']['app_platform_compatible'])
        self.assertEqual(report['app_platform']['state'], 'unsupported')
        self.assertIn('requires Apple silicon and macOS 27.0 or newer', installation.describe(report))

    def test_current_apple_silicon_needs_no_rosetta_probe(self):
        for version in ('27', '27.0', '28.0.1'):
            with (self.subTest(version=version), patch.object(installation.ctypes, 'CDLL') as library,
                  patch.object(installation.platform, 'mac_ver', return_value=(version, (), ''))):
                result = installation.inspect(self.root)
            library.assert_not_called()
            self.assertTrue(result['ready'])
            self.assertEqual(result['app_platform'], {'state': 'supported', 'macos_version': version,
                                                     'minimum_macos': '27.0', 'hardware': 'Apple silicon',
                                                     'required_hardware': 'Apple silicon'})

    def test_x86_64_observation_distinguishes_rosetta_from_intel_and_unknown(self):
        full_size = ctypes.sizeof(ctypes.c_int)
        cases = (
            (0, 1, full_size, 0, 'Apple silicon', 'supported'),
            (0, 0, full_size, 0, 'Intel', 'unsupported'),
            (-1, 0, full_size, errno.ENOENT, 'Intel', 'unsupported'),
            (-1, 0, full_size, errno.EPERM, None, 'unknown'),
            (0, 2, full_size, 0, None, 'unknown'),
            (0, 1, full_size - 1, 0, None, 'unknown'),
        )
        for code, value, length, reported_errno, hardware, state in cases:
            def probe(name, output, size, new_value, new_size):
                self.assertEqual((name, new_value, new_size), (b'sysctl.proc_translated', None, 0))
                self.assertEqual(ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t))[0], full_size)
                ctypes.cast(output, ctypes.POINTER(ctypes.c_int))[0] = value
                ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t))[0] = length
                return code

            with (self.subTest(code=code, value=value, length=length, errno=reported_errno),
                  patch.object(installation.platform, 'machine', return_value='x86_64'),
                  patch.object(installation.ctypes, 'CDLL') as library,
                  patch.object(installation.ctypes, 'get_errno', return_value=reported_errno)):
                library.return_value.sysctlbyname.side_effect = probe
                result = installation.inspect(self.root)
                library.assert_called_once_with(None, use_errno=True)
                library.return_value.sysctlbyname.assert_called_once()
                self.assertEqual(result['app_platform']['hardware'], hardware)
                self.assertEqual(result['app_platform']['state'], state)
                self.assertEqual(result['ready'], state == 'supported')

    def test_unknown_macos_version_needs_attention(self):
        for version in ('', '27..0', '27.0beta', '27.0.0.1'):
            with self.subTest(version=version), patch.object(installation.platform, 'mac_ver', return_value=(version, (), '')):
                result = installation.inspect(self.root)
                self.assertFalse(result['ready'])
                self.assertEqual(result['app_platform']['state'], 'unknown')
                self.assertIsNone(result['app_platform']['macos_version'])

    def test_unknown_machine_needs_attention(self):
        with (patch.object(installation.platform, 'machine', return_value=''),
              patch.object(installation.ctypes, 'CDLL') as library):
            result = installation.inspect(self.root)
        library.assert_not_called()
        self.assertFalse(result['ready'])
        self.assertEqual(result['app_platform']['state'], 'unknown')
        self.assertIsNone(result['app_platform']['hardware'])

    def test_removal_advice_requires_exact_artifact_and_downtime(self):
        for app in (self.app, self.root / 'absent-app'):
            with self.subTest(app=app), patch.object(installation, 'APP', app):
                advice = '\n'.join(installation.inspect(self.root)['removal_plan'])
                self.assertIn('docs/fskit-maintenance.md#finite-removal-and-restoration-procedure', advice)
                self.assertIn('exact last installed artifact', advice)
                self.assertIn('no newer executable', advice)
                self.assertIn('fresh, complete downtime across all users', advice)
                self.assertIn('Stop while provenance, history, or activity is uncertain', advice)
                self.assertIn('Preserve other users\' links, foreign entries, and system registrations', advice)
                self.assertIn('workspaces, snapshots and recovery data in ' + str(self.root), advice)
                self.assertNotIn('same version', advice)
                self.assertNotIn('command remove', advice)
                self.assertNotIn('Trash', advice)

    def test_command_must_be_executable_and_selected_on_path(self):
        self.target.chmod(0o644)
        result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertFalse(result['checks']['command_installed'])
        self.target.chmod(0o755)
        other_bin = self.root / 'other-bin'
        other_bin.mkdir()
        other = other_bin / 'sfs'
        other.write_bytes(b'foreign executable')
        other.chmod(0o755)
        with patch.dict(os.environ, {'PATH': str(other_bin) + os.pathsep + str(self.bin)}):
            result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertTrue(result['checks']['command_installed'])
        self.assertFalse(result['checks']['command_on_path'])
        self.assertEqual(result['command']['path_command'], str(other))

    def test_symlinked_and_dotted_managed_bin_on_path_is_selected(self):
        alias = self.root / 'bin-alias'
        alias.symlink_to(self.bin)
        dotted = str(self.home / '.local/../.local/bin')
        for entry in (str(alias), dotted):
            with self.subTest(entry=entry), patch.dict(os.environ, {'PATH': entry}):
                result = installation.inspect(self.root)
                self.assertTrue(result['checks']['command_on_path'])
                self.assertTrue(result['ready'])

    def test_tilde_path_entries_that_depend_on_the_shell_are_ambiguous(self):
        other_bin = self.home / 'other'
        other_bin.mkdir()
        other = other_bin / 'sfs'
        other.write_bytes(b'foreign executable')
        other.chmod(0o755)
        for path in [prefix + '/other' + os.pathsep + str(self.bin)
                     for prefix in ('~', '~+', '~-', '~0')] + ['~/.local/bin']:
            with self.subTest(path=path), \
                    patch.dict(os.environ, {'HOME': str(self.home), 'PATH': path}):
                result = installation.inspect(self.root)
                self.assertTrue(result['command']['path_ambiguous'])
                self.assertFalse(result['checks']['command_on_path'])
                self.assertFalse(result['ready'])
                text = installation.describe(result)
                self.assertIn('replace ~ with $HOME or an absolute path', text)
                self.assertNotIn('PATH selects', text)

    def test_tilde_path_entries_that_do_not_change_the_result_are_fine(self):
        with patch.dict(os.environ, {'HOME': str(self.home), 'PATH': str(self.bin) + os.pathsep + '~/other'}):
            result = installation.inspect(self.root)
        self.assertFalse(result['command']['path_ambiguous'])
        self.assertTrue(result['checks']['command_on_path'])

    def test_case_variant_of_managed_bin_counts_when_filesystem_is_case_insensitive(self):
        upper = self.home / '.LOCAL/BIN'
        real_samefile = os.path.samefile
        real_is_file = Path.is_file
        def samefile(left, right):
            if Path(left) == upper:
                left = self.bin
            return real_samefile(left, right)
        def is_file(path):
            return real_is_file(self.bin / 'sfs') if path == upper / 'sfs' else real_is_file(path)
        with patch.object(installation.os.path, 'samefile', side_effect=samefile), \
                patch.object(Path, 'is_file', is_file), \
                patch.object(installation.os, 'access', return_value=True), \
                patch.dict(os.environ, {'PATH': str(upper)}):
            result = installation.inspect(self.root)
        self.assertTrue(result['checks']['command_on_path'])

    def test_nonregular_plist_is_rejected_without_opening(self):
        self.info.unlink()
        os.mkfifo(self.info)
        with patch.object(installation.os, 'open', wraps=os.open) as opened:
            result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertIn('regular file', result['app']['error'])
        self.assertNotIn(self.info, [call.args[0] for call in opened.call_args_list])
        self.info.unlink()
        self.info.mkdir()
        result = installation.inspect(self.root)
        self.assertIn('regular file', result['app']['error'])

    def test_bad_root_has_json_error_without_traceback(self):
        output, errors = io.StringIO(), io.StringIO()
        original = Path.expanduser

        def expanduser(path):
            if str(path).startswith('~nonexistent_sfs_pr70_user/'):
                raise RuntimeError('Could not determine home directory.')
            return original(path)

        with patch.object(installation.Path, 'expanduser', expanduser), \
                redirect_stdout(output), redirect_stderr(errors):
            code = cli.main(['--root', '~nonexistent_sfs_pr70_user/store', '--json', 'doctor', '--installation'])
        self.assertEqual(code, 1)
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(json.loads(errors.getvalue()), {'error': 'Could not determine home directory.'})
        self.assertEqual(len(errors.getvalue().splitlines()), 1)

    def test_security_probes_use_fixed_system_paths(self):
        for name in ('codesign', 'spctl'):
            candidate = self.bin / name
            candidate.write_bytes(b'inert PATH entry')
            candidate.chmod(0o755)
        with patch.object(installation.subprocess, 'run', side_effect=self.probe) as run:
            installation.inspect(self.root)
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [['/usr/bin/codesign', '--verify', '--deep', '--strict', str(self.app)],
                          ['/usr/bin/codesign', '-dv', str(self.app)],
                          ['/usr/sbin/spctl', '--assess', '--no-cache', '--type', 'execute', str(self.app)]])

    def test_signature_states(self):
        cases = [('unsigned', 1, 'code object is not signed at all'),
                 ('ad-hoc', 0, 'Signature=adhoc'),
                 ('invalid', 1, 'a sealed resource is missing or invalid'),
                 ('other', 0, 'Authority=Apple Development: Example')]
        for expected, code, diagnostic in cases:
            with self.subTest(state=expected), patch.object(installation.subprocess, 'run',
                    return_value=SimpleNamespace(returncode=code, stdout='', stderr=diagnostic)):
                result = installation.inspect(self.root)
                self.assertEqual(result['signature']['state'], expected)
                self.assertTrue(result['ready'])
                self.assertFalse(result['checks']['developer_id_signature'])
                self.assertIn('Signature: ' + expected, installation.describe(result))

    def test_tools_missing_timeout_and_failure_are_reports(self):
        for error, expected in ((FileNotFoundError('probe missing'), 'unavailable'),
                                (subprocess.TimeoutExpired('codesign', 10), 'timeout'),
                                (OSError('probe failed'), 'error')):
            with self.subTest(error=error), patch.object(installation.subprocess, 'run', side_effect=error):
                result = installation.inspect(self.root)
                self.assertEqual(result['signature']['verify']['state'], expected)
                self.assertEqual(result['signature']['details']['state'], expected)
                self.assertEqual(result['gatekeeper']['state'], expected)
                self.assertTrue(result['ready'])

    def test_mismatched_version_missing_extension_and_root(self):
        self.info.write_bytes(plistlib.dumps(dict(self.host_metadata, CFBundleShortVersionString='0.6.0',
                                                  CFBundleVersion='1')))
        self.extension.rename(self.root / 'parked.appex')
        absent = self.root / 'absent'
        result = installation.inspect(absent)
        self.assertFalse(result['ready'])
        for check in ('version_matches_cli', 'extension_present', 'store_root_exists'):
            self.assertFalse(result['checks'][check])
        self.assertFalse(absent.exists())
        text = installation.describe(result)
        self.assertIn('version 0.6.0 (does not match CLI)', text)
        self.assertIn('extension missing', text)
        self.assertIn('app version must match CLI', text.splitlines()[-1])
        self.assertNotIn('store', text.splitlines()[-1])

    def test_mismatched_extension_build_is_not_ready(self):
        self.assertTrue(installation.inspect(self.root)['ready'])
        self.extension_info.write_bytes(plistlib.dumps(dict(self.extension_metadata, CFBundleVersion='145')))
        result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertTrue(result['checks']['extension_present'])
        self.assertFalse(result['checks']['extension_matches_app'])
        self.assertIn('Extension build does not match the app', installation.describe(result))
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(['--root', str(self.root), '--json', 'doctor', '--installation']), 1)
        self.assertFalse(json.loads(output.getvalue())['checks']['extension_matches_app'])

    def test_extension_metadata_and_executable_are_required(self):
        for field, value, error in (
                ('CFBundleIdentifier', 'example.other', 'Unexpected extension bundle identifier'),
                ('CFBundleExecutable', 'OtherExecutable', 'Unexpected extension executable name'),
                ('CFBundleShortVersionString', '0.6.0', 'Extension version does not match the app')):
            with self.subTest(field=field):
                self.extension_info.write_bytes(plistlib.dumps(dict(self.extension_metadata, **{field: value})))
                result = installation.inspect(self.root)
                self.assertFalse(result['ready'])
                self.assertEqual(result['app']['extension_error'], error)
        self.extension_info.write_bytes(plistlib.dumps(self.extension_metadata))
        self.extension_binary.chmod(0o644)
        result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertEqual(result['app']['extension_error'], 'Extension executable is missing or unusable')
        self.extension_binary.unlink()
        self.extension_info.unlink()
        result = installation.inspect(self.root)
        self.assertFalse(result['ready'])
        self.assertTrue(result['checks']['extension_present'])
        self.assertFalse(result['checks']['extension_matches_app'])

    def test_gatekeeper_rejection_does_not_hide_valid_signature(self):
        def rejected(argv, **kwargs):
            if '--assess' in argv:
                return SimpleNamespace(returncode=3, stdout='', stderr='rejected')
            return self.probe(argv, **kwargs)
        with patch.object(installation.subprocess, 'run', side_effect=rejected):
            result = installation.inspect(self.root)
        self.assertEqual(result['signature']['state'], 'Developer ID')
        self.assertEqual(result['gatekeeper']['state'], 'rejected')
        self.assertTrue(result['ready'])
        self.assertIn('not accepted by Gatekeeper', installation.describe(result))

    def test_missing_store_is_informational(self):
        absent = self.root / 'new-store'
        result = installation.inspect(absent)
        self.assertTrue(result['ready'])
        self.assertFalse(result['store_root']['exists'])
        self.assertFalse(result['checks']['store_root_exists'])
        self.assertFalse(absent.exists())
        text = installation.describe(result)
        self.assertIn('not created yet (informational)', text)
        self.assertNotIn('Not ready:', text)
        self.assertIn('recovery data in ' + str(absent), text)

    def test_unreadable_store_root_is_reported(self):
        original = Path.is_dir

        def is_dir(path):
            if path.name == 'locked-store':
                raise PermissionError(13, 'Permission denied')
            return original(path)

        with patch.object(Path, 'is_dir', is_dir):
            result = installation.inspect(self.root / 'locked-store')
        self.assertFalse(result['store_root']['exists'])
        self.assertIn('Removal plan', installation.describe(result))

    def test_readable_text_without_json_blobs(self):
        result = installation.inspect(self.root)
        text = installation.describe(result)
        self.assertIn('Command: installed at ' + str(self.bin / 'sfs') + ', on PATH', text)
        self.assertIn('version ' + installation.__version__ + ' (matches CLI)', text)
        self.assertIn('extension present', text)
        self.assertIn('Signature: Developer ID (Developer ID Application: Example (TEAM))', text)
        self.assertIn('Gatekeeper: accepted', text)
        self.assertNotIn('{', text)
        self.assertNotIn('Not ready:', text)
        with patch.object(installation.subprocess, 'run', side_effect=FileNotFoundError):
            text = installation.describe(installation.inspect(self.root))
        self.assertIn('Signature: unknown: codesign is not available', text)
        self.assertIn('Gatekeeper: unavailable: spctl is not available', text)
        self.assertNotIn('Not ready:', text)
        self.assertIn('Release signing (informational, not part of readiness): no Developer ID signature', text)
        self.assertNotIn('developer_id_signature', text)

    def test_missing_command_directory_is_not_created(self):
        (self.bin / 'sfs').unlink()
        self.bin.rmdir()
        result = installation.inspect(self.root)
        self.assertEqual(result['command']['state'], 'missing')
        self.assertFalse(self.bin.exists())

    def test_missing_and_malformed_plist_and_absent_app(self):
        self.info.unlink()
        self.assertIn('error', installation.inspect(self.root)['app'])
        self.info.write_bytes(b'<plist><broken>')
        self.assertIn('error', installation.inspect(self.root)['app'])
        with patch.object(installation, 'APP', self.root / 'missing'), \
                patch.object(installation.subprocess, 'run') as probe:
            result = installation.inspect(self.root)
            self.assertFalse(result['app']['present'])
            self.assertFalse(result['ready'])
            self.assertEqual(result['gatekeeper']['state'], 'skipped')
            probe.assert_not_called()

    @staticmethod
    def source_install_tool(name='ci_source_install'):
        tool = Path(__file__).resolve().parents[1] / 'tools' / (name + '.py')
        spec = importlib.util.spec_from_file_location(name, tool)
        source_install = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(source_install)
        return source_install

    def test_source_upgrade_rejects_stale_protection_and_swapped_recovery(self):
        tool = self.source_install_tool('ci_source_upgrade')
        inventory = {'snapshots': ['s'], 'recovery': ['r'], 'protected': ['w.json']}
        tool.verify_retained(inventory, 's', 'r', 'w', True)
        with self.assertRaises(tool.CheckFailed):
            tool.verify_retained(inventory, 's', 'r', 'w', False)
        with self.assertRaises(tool.CheckFailed):
            tool.verify_retained(inventory, 'r', 's', 'w', True)

    def test_source_upgrade_checks_restored_payload_identity(self):
        tool = self.source_install_tool('ci_source_upgrade')
        active = self.root / 'workspace'
        repo = active / 'repo'
        repo.mkdir(parents=True)
        (repo / 'tracked').write_bytes(b'restored')
        closed = {'object': tool.identity(active), 'payload': tool.identity(repo)}
        tool.verify_restored_identity(active, closed)
        original = self.root / 'original'
        repo.rename(original)
        shutil.copytree(original, repo)
        with self.assertRaisesRegex(tool.CheckFailed, 'restored directory identity'):
            tool.verify_restored_identity(active, closed)

    def test_source_upgrade_checks_each_retained_index_and_worktree(self):
        tool = self.source_install_tool('ci_source_upgrade')
        repos = [self.root / name for name in ('workspace', 'snapshot', 'recovery')]
        contents = (b'restored', b'original', b'edited')
        for repo, data in zip(repos, contents):
            (repo / '.git').mkdir(parents=True)
            (repo / 'tracked').write_bytes(data)
        entry = b'100644 ' + b'a' * 40 + b' 0\ttracked\n'
        indexes = dict.fromkeys(repos, entry)

        def git(command, option, repo, *args):
            self.assertEqual((command, option), ('git', '-C'))
            return {('symbolic-ref', '--short', 'HEAD'): b'branch', ('rev-parse', 'HEAD'): b'commit',
                    ('ls-files', '--stage', '--', 'tracked'): indexes[repo]}[args]

        with patch.object(tool, 'run', side_effect=git):
            tool.verify_repositories(repos, contents, 'branch', 'commit', entry)
            with self.assertRaisesRegex(tool.CheckFailed, 'contents'):
                tool.verify_repositories(repos, (contents[0], contents[2], contents[1]), 'branch', 'commit', entry)
            for repo in repos:
                for bad in (b'', entry * 2, entry.replace(b' 0\t', b' 2\t'), entry.replace(b'a' * 40, b'b' * 40)):
                    indexes[repo] = bad
                    with self.subTest(repo=repo.name, index=bad), self.assertRaises(tool.CheckFailed):
                        tool.verify_repositories(repos, contents, 'branch', 'commit', entry)
                indexes[repo] = entry

    def test_source_upgrade_checks_the_pip_interpreter_in_both_launcher_forms(self):
        tool = self.source_install_tool('ci_source_upgrade')
        entry = b'from stallionfs.__main__ import main\n'
        for directory in ('venv', 'long venv path'):
            scripts = self.root / directory / 'bin'
            scripts.mkdir(parents=True)
            python = scripts / 'python3.12'
            python.symlink_to(sys.executable)
            (scripts / 'python').symlink_to(sys.executable)
            sibling = self.root / (directory + '-sibling/bin/python3.12')
            sibling.parent.mkdir(parents=True)
            sibling.symlink_to(sys.executable)

            def header(path, shell):
                word = os.fsencode(path)
                if not shell:
                    return b'#!' + word + b'\n'
                if b' ' in word:
                    word = b'"' + word + b'"'
                return b"#!/bin/sh\n'''exec' " + word + b" \"$0\" \"$@\"\n' '''\n"

            for shell in ((True,) if ' ' in str(python) else (False, True)):
                correct = header(python, shell)
                (scripts / 'pip').write_bytes(correct)
                tool.verify_helper(scripts, correct + entry)
                for bad in (header(sibling, shell), header(scripts / 'python', shell),
                            b'#!/bin/sh\nexit 1\n' + correct, correct.replace(b'\n', b' --extra\n', 1)):
                    with self.subTest(directory=directory, shell=shell, header=bad), self.assertRaises(tool.CheckFailed):
                        tool.verify_helper(scripts, bad + entry)

    def test_source_upgrade_caps_stdout_before_exit_and_discards_stderr(self):
        tool = self.source_install_tool('ci_source_upgrade')
        argv = (sys.executable, '-I', '-B', '-c')
        script = 'import sys; sys.stderr.write("private"); sys.stdout.buffer.write(b"x" * %d); sys.stdout.flush()'
        self.assertEqual(tool.run(*argv, script % tool.OUTPUT_LIMIT), b'x' * tool.OUTPUT_LIMIT)
        with self.assertRaisesRegex(tool.CheckFailed, '^Unexpected command output size$'):
            tool.run(*argv, script % (tool.OUTPUT_LIMIT + 1) + '; import time; time.sleep(5)', timeout=3)
        with self.assertRaisesRegex(tool.CheckFailed, '^Command failed$'):
            tool.run(*argv, 'import sys; print("private"); sys.exit(1)')

    def test_source_upgrade_reaps_stalled_commands_with_open_or_closed_stdout(self):
        tool = self.source_install_tool('ci_source_upgrade')
        argv = (sys.executable, '-I', '-B', '-c', 'import time; time.sleep(10)')
        for closed in (False, True):
            with self.subTest(closed=closed):
                child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL if closed else subprocess.PIPE)
                if closed:
                    # Supply EOF before the deadline starts, regardless of child startup time.
                    reader, writer = os.pipe()
                    os.close(writer)
                    child.stdout = os.fdopen(reader, 'rb')
                with patch.object(tool.subprocess, 'Popen', return_value=child), \
                        patch.object(child, 'wait', wraps=child.wait) as wait, \
                        self.assertRaisesRegex(tool.CheckFailed, '^Command timed out$'):
                    tool.run(*argv, timeout=0.5)
                timed_waits = [call for call in wait.call_args_list if call.kwargs.get('timeout') is not None]
                self.assertEqual(len(timed_waits), int(closed))
                self.assertLess(child.returncode, 0)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(child.pid, os.WNOHANG)

    def test_source_install_requires_the_complete_bundled_git_payload(self):
        from stallionfs import _git_runtime

        tool = self.source_install_tool()
        git = self.root / '_git'
        (git / 'bin').mkdir(parents=True)
        binary = git / 'bin/git'
        binary.write_bytes(b'test executable')
        binary.chmod(0o755)
        recipe = self.root / 'tools/build_git_runtime.py'
        recipe.parent.mkdir()
        recipe.write_bytes(b'test recipe')
        manifest = {
            'kind': 'package-git-runtime',
            'build': {'recipe_sha256': hashlib.sha256(recipe.read_bytes()).hexdigest()},
            'files': [{'path': 'bin/git', 'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()}],
        }
        (git / 'manifest.json').write_text(json.dumps(manifest))
        with patch.object(_git_runtime, 'regular_payload', wraps=_git_runtime.regular_payload) as admit:
            with self.assertRaisesRegex(tool.AdmissionError, 'Git payload failed validation'):
                tool.verify_git(self.root, git)
            admit.assert_called_once_with(git, allow_wheel_umask=True)
        with patch.object(_git_runtime, 'regular_payload', return_value={'manifest': manifest}):
            tool.verify_git(self.root, git)
            recipe.write_bytes(b'different recipe')
            with self.assertRaisesRegex(tool.AdmissionError, 'source build recipe'):
                tool.verify_git(self.root, git)

    def test_source_install_reports_fixed_failure_categories_only(self):
        tool = self.source_install_tool()
        wheel = 'ERROR: Failed building wheel for stallionfs'
        for lines, expected in (
            (['Installing build dependencies ... error'], 'Build dependency setup failed'),
            (['Pinned Git build input differs', wheel], 'Git source download or verification failed'),
            ([wheel, 'with urllib.request.urlopen(URLS[name], timeout=30)'], 'Git source download or verification failed'),
            ([wheel], 'StallionFS wheel build failed'),
            ([], 'Source installation failed'),
        ):
            with self.subTest(expected=expected):
                log = ['unrecognized diagnostic', *lines, 'other output']
                self.assertEqual(tool.pip_failure(line + ' /private/example' for line in log), expected)

    def test_source_install_admits_only_the_complete_missing_app_report(self):
        source_install = self.source_install_tool()
        app = self.root / 'missing.app'
        scripts = self.root / 'venv/bin'
        scripts.mkdir(parents=True)
        executable = scripts / 'sfs'
        executable.touch()
        executable.chmod(0o755)
        (self.bin / 'sfs').unlink()
        store = self.root / 'absent-store'
        macos = '15.6'
        context = dict(version=installation.__version__, scripts=scripts, store=store, home=self.home, macos=macos)

        with (patch.object(installation, 'APP', app), patch.object(source_install, 'APP', app),
              patch.object(installation.sys, 'platform', 'darwin'),
              patch.object(installation.sys, 'argv', [str(scripts / 'stallionfs-python')]),
              patch.object(installation.platform, 'mac_ver', return_value=(macos, ('', '', ''), '')),
              patch.dict(os.environ, {'PATH': str(scripts), 'STALLIONFS_HOME': str(store)}),
              patch.object(installation, '_probe') as probe):
            reports = []
            for options in ([], ['--json']):
                with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
                    self.assertEqual(cli.main([*options, 'doctor', '--installation']), 1)
                self.assertEqual(error.getvalue(), '')
                reports.append(output.getvalue())
            probe.assert_not_called()
            self.assertFalse(store.exists())

            text, structured = reports
            source_install.verify_doctor(text, structured, **context)
            for field, value in (
                ('command', {'state': 'error', 'error': 'probe failed'}),
                ('signature', {'state': 'unknown'}),
                ('gatekeeper', {'state': 'timeout'}),
                ('python_helper', '/other/bin/stallionfs-python'),
                ('store_root', {'path': '/other/store', 'exists': False}),
            ):
                changed = dict(json.loads(structured), **{field: value})
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'structured installation report'):
                    source_install.verify_doctor(text, json.dumps(changed, sort_keys=True) + '\n', **context)
            with self.assertRaisesRegex(ValueError, 'text installation report'):
                source_install.verify_doctor(text.split('\n', 1)[0] + '\n', structured, **context)

    def test_command_missing_dangling_foreign_and_admission_failure(self):
        link = self.bin / 'sfs'
        link.unlink()
        self.assertEqual(installation.inspect(self.root)['command']['state'], 'missing')
        link.symlink_to(self.target)
        self.target.unlink()
        result = installation.inspect(self.root)
        self.assertTrue(result['command']['dangling'])
        self.assertFalse(result['ready'])
        link.unlink()
        link.write_bytes(b'foreign')
        self.assertEqual(installation.inspect(self.root)['command']['state'], 'conflict')
        self.assertEqual(link.read_bytes(), b'foreign')
        with patch.object(installation._command, '_home', side_effect=ValueError('unsafe home')):
            self.assertEqual(installation.inspect(self.root)['command']['state'], 'error')

    def test_cli_dispatch_text_json_and_exit_status(self):
        for ready in (True, False):
            result = installation.inspect(self.root)
            result['ready'] = ready
            for structured in (True, False):
                output = io.StringIO()
                args = ['--root', str(self.root)] + (['--json'] if structured else []) + ['doctor', '--installation']
                with redirect_stdout(output), patch.object(installation, 'inspect', return_value=result) as inspect:
                    self.assertEqual(cli.main(args), 0 if ready else 1)
                inspect.assert_called_once_with(str(self.root))
                if structured:
                    self.assertEqual(json.loads(output.getvalue()), result)
                else:
                    self.assertIn('Removal plan', output.getvalue())
                    self.assertIn(result['qualification'], output.getvalue())
