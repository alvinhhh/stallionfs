"""Native ZIP round-trip with inert bundle contents and fake Apple trust checks."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import test_maintenance_packaging


SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('build_fskit_distribution', SOURCE / 'tools/build_fskit_distribution.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


code = builder.code
ARM = (0x100000c, 0)
INTEL = (0x1000007, 3)
PROFILE = b'inert distribution profile'
APPROVAL = builder.ModuleApproval(hashlib.sha256(PROFILE).hexdigest(), 'a' * 64,
                                  'PREFIX0001.' + builder.MODULE_IDENTIFIER)
TEAM = 'OTHER00001'
RUNTIME = 'Contents/Resources/Runtime/'
EXECUTABLES = (RUNTIME + 'CPython/bin/python3.13', RUNTIME + 'Git/bin/git',
               RUNTIME + 'CLI/bin/sfs', RUNTIME + 'CLI/bin/stallionfs')
EXTENSIONS = tuple(RUNTIME + 'CLI/lib/python3.13/site-packages/stallionfs/' + name + '.cpython-313-darwin.so'
                   for name in ('_scan', '_image'))


def thin(arch=ARM, kind=2):
    header = struct.pack('<8I', 0xfeedfacf, *arch, kind, 1, 16, 0, 0)
    return header + struct.pack('<4I', 0x1d, 16, 48, 16) + bytes(16)


def universal(wide=False, second=INTEL, kind=2, mixed=False):
    header = struct.pack('>2I', 0xcafebabf if wide else 0xcafebabe, 2)
    for arch, offset in ((ARM, 16384), (second, 32768)):
        header += (struct.pack('>IIQQII', *arch, offset, 64, 14, 0) if wide
                   else struct.pack('>5I', *arch, offset, 64, 14))
    first = header.ljust(16384, b'\0') + thin(kind=2 if mixed else kind)
    return first.ljust(32768, b'\0') + thin(second, kind)


def signed(path, identifier, team=TEAM, offset=0):
    entitlements = {}
    if identifier == builder.MODULE_IDENTIFIER:
        entitlements = {'com.apple.developer.fskit.fsmodule': True,
                        'com.apple.security.app-sandbox': True,
                        'com.apple.application-identifier': APPROVAL.app_id,
                        'com.apple.developer.team-identifier': team}
    return code.Signature(os.fsencode(path), identifier, team, 0x10000, 42.0, entitlements,
                          APPROVAL.signer_sha256, offset.to_bytes(20, 'big'))


class DistributionPolicy(unittest.TestCase):
    def test_complete_architecture_tables_and_signed_command_bounds(self):
        self.assertEqual(code.slices(b'ordinary resource'), ())
        self.assertEqual(code.slices(thin()), (code.Slice(*ARM, 0, 2),))
        intel64 = (INTEL[0], 0x80000003)
        self.assertEqual(code.slices(thin(intel64)), (code.Slice(*intel64, 0, 2),))
        for wide in (False, True):
            self.assertEqual(code.slices(universal(wide)),
                             (code.Slice(*ARM, 16384, 2), code.Slice(*INTEL, 32768, 2)))
        fat = universal()
        for data in (fat[:24], fat[:-1], fat + b'extra', universal(second=ARM), universal(kind=6, mixed=True),
                     fat[:36] + struct.pack('>I', 16384) + fat[40:],
                     fat[:32768] + thin(), thin(kind=1), thin((7, 3)), thin()[:-1],
                     thin()[:32] + bytes(32), thin()[:36] + bytes(28),
                     *(bytes.fromhex(magic) + bytes(60) for magic in
                       ('feedface', 'feedfacf', 'cefaedfe', 'bebafeca', 'bfbafeca'))):
            with self.subTest(header=data[:48]), self.assertRaises(ValueError):
                code.slices(data)

    def test_only_executables_require_runtime_but_all_require_timestamp_and_identity(self):
        path = Path('/fixture')
        signature = signed(path, 'nested')
        for kind in (2, 6, 8):
            item, = code.slices(thin(kind=kind))

            def check(value):
                builder.check_signature(value, path, item, TEAM, None, APPROVAL)

            check(signature)
            if kind == 2:
                with self.assertRaises(ValueError):
                    check(signature._replace(flags=0))
            else:
                check(signature._replace(flags=0))
            for change in (dict(timestamp=None), dict(timestamp=float('nan')), dict(identifier=''),
                           dict(main=b'/different'), dict(team='WRONG00001'), dict(cdhash=b''), dict(signer=None),
                           dict(flags=True), dict(flags=0x10002), dict(entitlements=None),
                           dict(entitlements={'com.apple.security.get-task-allow': True}),
                           dict(entitlements={'com.apple.security.cs.disable-library-validation': False})):
                with self.subTest(kind=kind, fields=change.keys()), self.assertRaises(ValueError):
                    check(signature._replace(**change))

    def test_exact_signed_module_claims_with_independent_prefix(self):
        path = Path('/module')
        item, = code.slices(thin())
        signature = signed(path, builder.MODULE_IDENTIFIER)

        def check(value):
            builder.check_signature(value, path, item, TEAM, builder.MODULE_IDENTIFIER, APPROVAL)

        check(signature)
        claims = signature.entitlements
        for key in claims:
            reduced = claims.copy()
            del reduced[key]
            with self.assertRaises(ValueError):
                check(signature._replace(entitlements=reduced))
            for value in (1, False, 'true', 'OTHER00001.' + builder.MODULE_IDENTIFIER, 'PREFIX0001'):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    check(signature._replace(entitlements={**claims, key: value}))
        for extra in ('get-task-allow', 'com.apple.security.cs.disable-library-validation',
                      'application-identifier', 'keychain-access-groups'):
            with self.assertRaises(ValueError):
                check(signature._replace(entitlements={**claims, extra: True}))
        for change in (dict(signer='b' * 64), dict(identifier=builder.HOST_IDENTIFIER), dict(flags=0)):
            with self.assertRaises(ValueError):
                check(signature._replace(**change))

    def test_profile_approval_is_required_and_exact(self):
        row = dict(path=builder.MODULE_PROFILE, type='file', size=len(PROFILE), sha256=APPROVAL.profile_sha256)
        APPROVAL.validate([row])
        for rows in ([], [dict(row, type='symlink')], [dict(row, size=0)], [dict(row, sha256='c' * 64)]):
            with self.assertRaises(ValueError):
                APPROVAL.validate(rows)
        for change in (dict(profile_sha256=''), dict(signer_sha256='a' * 63),
                       dict(app_id='PREFIX0001.*'), dict(app_id='PREFIX0001.' + builder.HOST_IDENTIFIER)):
            with self.assertRaises(ValueError):
                APPROVAL._replace(**change).validate([row])

    def test_native_entitlements_signature_slots_and_timestamp_require_typed_evidence(self):
        adapter = object.__new__(code.Security)
        adapter.cf = Mock()
        adapter.types = {name: name for name in ('CFDictionary', 'CFData', 'CFURL', 'CFNumber', 'CFDate')}
        adapter.cf.CFGetTypeID.side_effect = lambda value: value
        adapter.cf.CFDataGetLength.return_value = 16
        adapter.cf.CFDictionaryGetCount.return_value = 0
        self.assertEqual(adapter._entitlements(None, None), {})
        self.assertEqual(adapter._entitlements('CFDictionary', 'CFData'), {})
        for dictionary, blob in ((None, 'CFData'), ('CFNumber', None), ('CFDictionary', 'CFNumber')):
            with self.assertRaises(ValueError):
                adapter._entitlements(dictionary, blob)
        adapter._key = lambda name: name
        adapter.cf.CFGetTypeID.side_effect = lambda value: value[0] if isinstance(value, tuple) else value
        adapter.cf.CFNumberIsFloatType.side_effect = lambda number: type(number[1]) is float

        def read_number(number, kind, output):
            output._obj.value = number[1]
            return True

        adapter.cf.CFNumberGetValue.side_effect = read_number
        values = {'InfoTotalSignatures': ('CFNumber', 1), 'InfoChosenSignature': ('CFNumber', 1),
                  'InfoMainExecutable': 'CFURL', 'InfoFlags': ('CFNumber', 0x10000), 'InfoTime': 'CFDate'}
        adapter.cf.CFDictionaryGetValue.side_effect = lambda info, key: values.get(key)
        with patch.dict(values, InfoTotalSignatures=None, InfoChosenSignature=None), self.assertRaises(ValueError):
            adapter._signature(1, Mock())
        for field in ('InfoTotalSignatures', 'InfoChosenSignature'):
            for bad in (None, 'CFBoolean', ('CFNumber', 1.0), ('CFNumber', 0), ('CFNumber', 2)):
                with self.subTest(field=field, bad=bad), patch.dict(values, {field: bad}), self.assertRaises(ValueError):
                    adapter._signature(1, Mock())
        adapter.cf.CFURLGetFileSystemRepresentation.assert_not_called()
        for timestamp in (None, 'CFNumber'):
            values['InfoTimestamp'] = timestamp
            with self.assertRaisesRegex(ValueError, 'malformed signing information'):
                adapter._signature(1, Mock())
        self.assertEqual(adapter.cf.CFURLGetFileSystemRepresentation.call_count, 2)
        adapter.cf.CFDateGetAbsoluteTime.assert_not_called()

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS toolchain required')
    def test_native_validity_refuses_unsigned_macho(self):
        architecture = platform.machine()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve() / 'unsigned'
            subprocess.run(['/usr/bin/clang', '-arch', architecture, '-Wl,-no_adhoc_codesign',
                            '-x', 'c', '-', '-o', str(target)], input=b'int main(void) { return 0; }',
                           check=True, timeout=30)
            data = target.read_bytes()
            magic, cpu, subtype, kind = struct.unpack_from('<4I', data)
            self.assertEqual((magic, kind), (0xfeedfacf, code.MH_EXECUTE))
            self.assertEqual(code.ARCHITECTURES[cpu, subtype], architecture)
            # Exercise Security directly without running the fixture or requesting signing metadata.
            security = code.Security()
            with self.assertRaises(code.SecurityError) as refused:
                security.inspect(target, False, code.Slice(cpu, subtype, 0, kind),
                                 'anchor apple generic and ' + builder.DEVELOPER_ID_APPLICATION)
            self.assertEqual(refused.exception.operation, 'SecStaticCodeCheckValidity')
            self.assertEqual(refused.exception.status, -67062)  # errSecCSUnsigned
            with self.assertRaisesRegex(ValueError, 'Missing signature'):
                code.slices(data)

    def test_invalid_code_never_returns_signing_information_and_releases_owned_objects(self):
        adapter = object.__new__(code.Security)
        adapter.cf, adapter.sec = Mock(), Mock()
        adapter._typed = lambda value, kind: value
        adapter.key_callbacks = None
        adapter._key = lambda name: 10
        adapter.cf.CFURLCreateFromFileSystemRepresentation.return_value = 1
        adapter.cf.CFStringCreateWithCString.return_value = 2
        adapter.cf.CFNumberCreate.side_effect = [4, 5, 6]
        adapter.cf.CFDictionaryCreate.return_value = 7

        def create(*args):
            args[-1]._obj.value = 3 if len(args) == 3 else 8
            return 0

        adapter.sec.SecRequirementCreateWithString.side_effect = create
        adapter.sec.SecStaticCodeCreateWithPathAndAttributes.side_effect = create
        adapter.sec.SecStaticCodeCheckValidity.return_value = -1
        with self.assertRaisesRegex(code.SecurityError, r'SecStaticCodeCheckValidity failed .*OSStatus -1\)'):
            adapter.inspect(Path('/fixture'), False, code.Slice(*ARM, 16384, 2), 'fixture')
        adapter.sec.SecStaticCodeCheckValidity.assert_called_once_with(8, (1 << 4) | (1 << 29), 3)
        adapter.sec.SecCodeCopySigningInformation.assert_not_called()
        self.assertEqual(adapter.cf.CFRelease.call_args_list, [call(n) for n in range(8, 0, -1)])


@unittest.skipUnless(sys.platform == 'darwin', 'macOS archive tools required')
class BuildDistribution(unittest.TestCase):
    def setUp(self):
        temp = subprocess.check_output(['/usr/bin/getconf', 'DARWIN_USER_TEMP_DIR'], text=True, timeout=10).strip()
        local = tempfile.TemporaryDirectory(dir=Path(temp).resolve(strict=True), prefix='distribution-fixtures-')
        self.addCleanup(local.cleanup)
        fixture = test_maintenance_packaging.Signing()
        # Keep iCloud/File Provider metadata out of the synthetic clean app.
        with patch.object(test_maintenance_packaging, 'ROOT', Path(local.name) / 'source'):
            fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.app = fixture.app
        self.app.chmod(0o755)
        host = self.app / 'Contents/Info.plist'
        info = plistlib.loads(host.read_bytes())
        info.update(CFBundleExecutable='StallionFS', CFBundleShortVersionString=fixture.build['package_version'])
        host.write_bytes(plistlib.dumps(info))
        module = 'Contents/Extensions/StallionFS.appex/Contents'
        info['CFBundleIdentifier'] = 'com.alvinhhh.stallionfs.module'
        self.module_info = fixture.write(module + '/Info.plist', plistlib.dumps(info))
        self.observer = fixture.o
        self.fixed = fixture.o['FIXED_SIGNERS']
        self.native = fixture.roles['native']
        for main in (builder.HOST_MAIN, builder.MODULE_MAIN, self.native, *EXECUTABLES):
            fixture.write(main, thin(), 0o755)
        for extension in EXTENSIONS:
            fixture.write(extension, thin(kind=8), 0o644)
        bundle = builder.package._runtime_bundle()
        self.descriptor = self.app / bundle.DESCRIPTOR
        metadata = json.loads(self.descriptor.read_bytes())
        metadata.update(paths=bundle.RELATIVE_PATHS, python_version='3.13.18', soabi='cpython-313-darwin')
        payload = bundle.git_payload(self.app / RUNTIME / 'Git')
        metadata['git'].update(payload_entries=payload['entries'], payload_sha256=payload['sha256'])
        self.descriptor.write_text(json.dumps(metadata))
        fixture.write(builder.MODULE_PROFILE, PROFILE)
        fixture.write('Contents/Resources/.hidden', thin(kind=6))
        fixture.write('Contents/Resources/plugin.so', thin(kind=8))
        fixture.write('Contents/Resources/unexpected.data', universal())
        self.security = self.enterContext(patch.object(code, 'Security')).return_value
        self.security.inspect.side_effect = self.inspect
        self.publisher = fixture.o['PUBLISHER_TEAM']
        self.release = fixture.base / 'release'
        self.release.mkdir(mode=0o700)
        self.leaf = fixture.write('Contents/_CodeSignature/CodeResources', b'inert seal')
        (self.app / 'Contents/Empty').mkdir(mode=0o755)
        (self.app / 'Contents/CodeResources-link').symlink_to('_CodeSignature/CodeResources')
        self.calls = []
        self.tool = builder.package._tool_output

    def inspect(self, target, is_bundle, item, requirement):
        path = target / builder.HOST_MAIN if is_bundle else target
        app = next(parent for parent in path.parents if parent.name == builder.APP_NAME)
        relative = str(target.relative_to(app))
        identifier = self.fixed.get(relative)
        expected = (self.observer['publisher_requirement'](identifier, self.publisher) if identifier
                    else self.observer['team_requirement'](self.publisher))
        self.assertEqual(requirement, expected + ' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
                         ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists')
        return signed(path, identifier or 'nested', self.publisher, item.offset)

    def assert_before_staging(self):
        self.assertFalse(list(self.release.iterdir()))
        self.assertFalse(any(argv[0] in ('/usr/bin/ditto', '/usr/bin/xcrun') for argv in self.calls))

    def test_nested_development_certificate_fails_on_either_pass_before_ticket(self):
        for extracted in (False, True):
            def wrong_class(target, is_bundle, item, requirement):
                result = self.inspect(target, is_bundle, item, requirement)
                if target.name == '.hidden' and ('.verification' in target.parts) == extracted:
                    raise ValueError('same team development certificate')
                return result

            self.security.inspect.side_effect = wrong_class
            with self.assertRaisesRegex(ValueError, 'same team development'):
                self.build()
            if not extracted:
                self.assert_before_staging()
            else:
                self.assertTrue(any(argv[:3] == ['/usr/bin/ditto', '-x', '-k'] for argv in self.calls))
                self.assertFalse(any(argv[0] == '/usr/bin/xcrun' for argv in self.calls))
                self.assert_incomplete()

    def test_second_slice_must_be_observed_and_admitted(self):
        for failure in (None, 'repeat', 'entitlement'):
            def incomplete(target, is_bundle, item, requirement):
                result = self.inspect(target, is_bundle, item, requirement)
                if target.name == 'unexpected.data' and item.offset == 32768:
                    if failure == 'repeat':
                        return result._replace(cdhash=(16384).to_bytes(20, 'big'))
                    if failure == 'entitlement':
                        return result._replace(entitlements={'get-task-allow': True})
                    return None
                return result

            self.security.inspect.side_effect = incomplete
            with self.assertRaisesRegex(ValueError, 'unexpected.data'):
                self.build()
            self.assert_before_staging()

    def test_fixed_identifiers_main_paths_and_roles_cannot_be_substituted(self):
        for relative in (builder.HOST_MAIN, builder.MODULE_MAIN, self.native):
            for change in (dict(identifier='nested'), dict(main=b'/other'), dict(flags=0),
                           dict(entitlements={'unexpected': True})):
                def substitute(*args):
                    result = self.inspect(*args)
                    return result._replace(**change) if result.main == os.fsencode(self.app / relative) else result

                self.security.inspect.side_effect = substitute
                with self.subTest(relative=relative, fields=change.keys()), self.assertRaises(ValueError):
                    self.build()
                self.assert_before_staging()

    def test_runtime_roles_must_be_physical_macho_files_of_the_expected_kind(self):
        for name in (*EXECUTABLES, *EXTENSIONS):
            path = self.app / name
            before, mode = path.read_bytes(), path.stat().st_mode & 0o777
            for replacement in (None, b'fake-git', thin(kind=6)):
                path.unlink()
                if replacement is not None:
                    path.write_bytes(replacement)
                    path.chmod(mode)
                with self.subTest(name=name, replacement=replacement), self.assertRaisesRegex(ValueError, 'Mach-O'):
                    self.build()
                self.assert_before_staging()
                path.write_bytes(before)
                path.chmod(mode)
            if name in EXECUTABLES:
                path.chmod(0o644)
                with self.assertRaisesRegex(ValueError, 'Mach-O role'):
                    self.build()
                self.assert_before_staging()
                path.chmod(mode)
        alias = self.app / EXTENSIONS[0]
        alias.unlink()
        alias.symlink_to(Path(EXTENSIONS[1]).name)
        with self.assertRaisesRegex(ValueError, 'missing required Mach-O'):
            self.build()
        self.assert_before_staging()

    def test_runtime_descriptor_cannot_redirect_roles_or_change_the_abi(self):
        metadata = json.loads(self.descriptor.read_bytes())
        for change in (dict(paths=dict(metadata['paths'], git=EXECUTABLES[0])), dict(schema=1),
                       dict(python_version='3.12.0'), dict(soabi='other')):
            self.descriptor.write_text(json.dumps({**metadata, **change}))
            with self.assertRaisesRegex(ValueError, 'runtime metadata'):
                self.build()
            self.assert_before_staging()

    def test_required_arm64_and_matching_bundle_architectures(self):
        for name in (builder.HOST_MAIN, builder.MODULE_MAIN, self.native, *EXECUTABLES, *EXTENSIONS):
            path = self.app / name
            kind = 8 if name in EXTENSIONS else 2
            path.write_bytes(thin(INTEL, kind))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Missing arm64'):
                self.build()
            self.assert_before_staging()
            path.write_bytes(thin(kind=kind))
        for name in (*EXECUTABLES[2:], *EXTENSIONS):
            kind = 8 if name in EXTENSIONS else 2
            path = self.app / name
            path.write_bytes(universal(kind=kind))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'wheel architecture'):
                self.build()
            self.assert_before_staging()
            path.write_bytes(thin(kind=kind))
        (self.app / builder.HOST_MAIN).write_bytes(universal())
        with self.assertRaisesRegex(ValueError, 'architectures differ'):
            self.build()
        self.assert_before_staging()
        (self.app / builder.MODULE_MAIN).write_bytes(universal())
        self.assertTrue((self.build() / builder.BINDINGS_NAME).is_file())

    def test_changed_resource_after_read_stops_before_staging(self):
        def mutate(*args):
            result = self.inspect(*args)
            self.leaf.write_bytes(b'changed seal')
            return result

        self.security.inspect.side_effect = mutate
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.build()
        self.assert_before_staging()

    def test_wrong_host_executable_name_or_alias_is_rejected(self):
        host = self.app / 'Contents/Info.plist'
        info = plistlib.loads(host.read_bytes())
        host.write_bytes(plistlib.dumps(dict(info, CFBundleExecutable='Other')))
        with self.assertRaisesRegex(ValueError, 'extension identity'):
            self.build()
        host.write_bytes(plistlib.dumps(info))
        main = self.app / builder.HOST_MAIN
        main.rename(main.with_name('Other'))
        main.symlink_to('Other')
        with self.assertRaisesRegex(ValueError, 'bundle executable'):
            self.build()
        self.assert_before_staging()

    def test_changed_embedded_profile_refuses_before_staging(self):
        (self.app / builder.MODULE_PROFILE).write_bytes(b'other profile')
        with self.assertRaisesRegex(ValueError, 'unapproved embedded'):
            self.build()
        self.assert_before_staging()

    def tools(self, argv, directory):
        self.calls.append(argv)
        if argv[0] == '/usr/bin/codesign' or argv[:3] == ['/usr/bin/xcrun', 'stapler', 'validate']:
            return ''
        return self.tool(argv, directory)

    def build(self, tools=None):
        with patch.object(builder.package, '_tool_output', side_effect=tools or self.tools):
            return builder.build_distribution(self.app, self.release, self.publisher, APPROVAL)

    def assert_incomplete(self):
        self.assertFalse(list(self.release.glob('*/' + builder.BINDINGS_NAME)))

    def test_unsigned_source_refuses_before_creating_an_archive(self):
        (self.app / 'Contents/CodeResources-link').unlink()
        self.leaf.unlink()

        def refuse_unsigned_host(argv, directory):
            if argv[0] == '/usr/bin/codesign' and argv[-1] == str(self.app):
                self.calls.append(argv)
                raise ValueError('fixture app has no signature')
            return self.tools(argv, directory)

        with self.assertRaisesRegex(ValueError, 'Source app failed Developer ID Application verification'):
            self.build(refuse_unsigned_host)
        self.assertFalse(list(self.release.iterdir()))
        self.assertFalse(any(argv[0] in ('/usr/bin/ditto', '/usr/bin/xcrun') for argv in self.calls))

    def test_wrong_source_extension_class_refuses_before_creating_an_archive(self):
        module = self.module_info.parent.parent

        def refuse_extension_class(argv, directory):
            if argv[0] == '/usr/bin/codesign' and argv[-1] == str(module) and '100.6.1.13' in argv[-2]:
                self.calls.append(argv)
                raise ValueError('fixture extension certificate has the wrong class')
            return self.tools(argv, directory)

        with self.assertRaisesRegex(ValueError, 'Source FSKit extension failed Developer ID Application verification'):
            self.build(refuse_extension_class)
        self.assertFalse(list(self.release.iterdir()))
        self.assertFalse(any(argv[0] in ('/usr/bin/ditto', '/usr/bin/xcrun') for argv in self.calls))

    def test_wrong_extracted_extension_class_refuses_before_ticket(self):
        module_path = self.module_info.parent.parent.relative_to(self.app)

        def refuse_extracted_extension_class(argv, directory):
            if (argv[0] == '/usr/bin/codesign' and '100.6.1.13' in argv[-2]
                    and argv[-1] == str(directory / '.verification' / self.app.name / module_path)):
                self.calls.append(argv)
                raise ValueError('fixture extracted extension certificate has the wrong class')
            return self.tools(argv, directory)

        with self.assertRaisesRegex(ValueError, 'Extracted FSKit extension failed Developer ID Application verification'):
            self.build(refuse_extracted_extension_class)
        self.assertTrue(any(argv[:3] == ['/usr/bin/ditto', '-x', '-k'] for argv in self.calls))
        self.assertFalse(any(argv[0] == '/usr/bin/xcrun' for argv in self.calls))
        self.assert_incomplete()

    def test_command_stages_exact_archive_and_verifies_the_extracted_app(self):
        argv = ['build_fskit_distribution.py', '--app', str(self.app),
                '--release-parent', str(self.release), '--publisher', self.publisher,
                '--module-profile-sha256', APPROVAL.profile_sha256,
                '--module-signer-sha256', APPROVAL.signer_sha256, '--module-app-id', APPROVAL.app_id]
        # Ordinary transport metadata is allowed; the archive excludes it.
        subprocess.run(['/usr/bin/xattr', '-w', 'com.apple.quarantine',
                        '0081;12345678;Fixture;', self.leaf], check=True, timeout=10)
        output = io.StringIO()
        with patch.object(sys, 'argv', argv), patch.object(builder.package, '_tool_output', side_effect=self.tools), \
                redirect_stdout(output):
            builder.main()
        staged = Path(output.getvalue().strip())
        self.assertEqual(staged.parent, self.release)
        self.assertEqual(sorted(path.name for path in staged.iterdir()), sorted([builder.ARCHIVE_NAME, builder.BINDINGS_NAME]))
        archive = (staged / builder.ARCHIVE_NAME).read_bytes()
        bindings = json.loads((staged / builder.BINDINGS_NAME).read_bytes())
        self.assertEqual(bindings['archive']['sha256'], hashlib.sha256(archive).hexdigest())
        self.assertEqual(bindings['inventory'], builder.package._runtime_inventory(self.app))
        builder.package.verify_maintenance_archive(archive, bindings['inventory'], self.app.name)
        create = next(argv for argv in self.calls if argv[:3] == ['/usr/bin/ditto', '-c', '-k'])
        extract = next(argv for argv in self.calls if argv[:3] == ['/usr/bin/ditto', '-x', '-k'])
        restored = Path(extract[-1]) / self.app.name
        dev_id = [argv for argv in self.calls if argv[0] == '/usr/bin/codesign' and '100.6.1.13' in argv[-2]]
        ticket, = [argv for argv in self.calls if argv[:3] == ['/usr/bin/xcrun', 'stapler', 'validate']]
        module_path = self.module_info.parent.parent.relative_to(self.app)
        requirements = [
            '=anchor apple generic and identifier "' + identifier + '" and certificate leaf[subject.OU] = "'
            + self.publisher + '" and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
            + ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
            for identifier in ('com.alvinhhh.stallionfs', 'com.alvinhhh.stallionfs.module')
        ]
        self.assertEqual(dev_id, [
            ['/usr/bin/codesign', '--verify', '--strict', '-R', requirement, str(path)]
            for app in (self.app, restored) for requirement, path in zip(requirements, (app, app / module_path))
        ])
        for app in (self.app, restored):
            for name in (*EXECUTABLES, *EXTENSIONS):
                self.assertEqual([args[2].kind for args, _ in self.security.inspect.call_args_list
                                  if args[0] == app / name], [8 if name in EXTENSIONS else 2])
            for name in ('.hidden', 'plugin.so', 'unexpected.data'):
                observed = [args[2].kind for args, _ in self.security.inspect.call_args_list
                            if args[0] == app / 'Contents/Resources' / name]
                self.assertEqual(observed, {'.hidden': [6], 'plugin.so': [8], 'unexpected.data': [2, 2]}[name])
        self.assertFalse(any('100.6.1.13' in row['requirement'] for row in bindings['signing_roles']))
        self.assertEqual(ticket[-1], str(restored))
        order = [self.calls.index(argv) for argv in (*dev_id[:2], create, extract, *dev_id[2:], ticket)]
        self.assertEqual(order, sorted(order))
        self.assertFalse(restored.exists())
        self.assertEqual(subprocess.check_output(['/usr/bin/xattr', '-p', 'com.apple.quarantine', self.leaf],
                                                 timeout=10).strip(), b'0081;12345678;Fixture;')

    def test_mismatched_extension_build_refuses_before_archive(self):
        module = plistlib.loads(self.module_info.read_bytes())
        module['CFBundleVersion'] = '8'
        self.module_info.write_bytes(plistlib.dumps(module))
        with self.assertRaisesRegex(ValueError, 'product versions and build numbers must match'):
            self.build()
        self.assertFalse(any(argv[0] == '/usr/bin/ditto' for argv in self.calls))
        self.assertFalse(list(self.release.iterdir()))

    def test_malformed_extension_metadata_refuses_before_archive(self):
        self.module_info.write_bytes(b'<?xml version="1.0"?><plist><date>invalid</date></plist>')
        with self.assertRaisesRegex(ValueError, 'Invalid app metadata'):
            self.build()
        self.assertFalse(any(argv[0] == '/usr/bin/ditto' for argv in self.calls))
        self.assertFalse(list(self.release.iterdir()))

    def test_fails_closed_on_metadata_absent_from_exact_zip(self):
        subprocess.run(['/usr/bin/xattr', '-w', 'com.apple.ResourceFork', 'fixture', self.leaf],
                       check=True, timeout=10)
        with self.assertRaisesRegex(ValueError, 'extended attributes'):
            self.build()
        subprocess.run(['/usr/bin/xattr', '-d', 'com.apple.ResourceFork', self.leaf], check=True, timeout=10)
        subprocess.run(['/bin/chmod', '+a', 'everyone allow read', self.leaf], check=True, timeout=10)
        with self.assertRaisesRegex(ValueError, 'has an ACL'):
            self.build()
        self.assert_incomplete()
        self.assertFalse(any(argv[0] == '/usr/bin/ditto' for argv in self.calls))

    def test_failed_identity_or_ticket_has_no_final_binding(self):
        def refuse_identity(argv, directory):
            if any('100.6.1.13' in arg for arg in argv):
                raise ValueError('fixture signature failure')
            return self.tools(argv, directory)
        with self.assertRaisesRegex(ValueError, 'Developer ID Application'):
            self.build(refuse_identity)
        self.assert_incomplete()
        def refuse_ticket(argv, directory):
            if argv[:3] == ['/usr/bin/xcrun', 'stapler', 'validate']:
                raise ValueError('fixture ticket failure')
            return self.tools(argv, directory)
        argv = ['build_fskit_distribution.py', '--app', str(self.app),
                '--release-parent', str(self.release), '--publisher', self.publisher,
                '--module-profile-sha256', APPROVAL.profile_sha256,
                '--module-signer-sha256', APPROVAL.signer_sha256, '--module-app-id', APPROVAL.app_id]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', argv), patch.object(builder.package, '_tool_output', side_effect=refuse_ticket), \
                redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as failure:
            builder.main()
        self.assertEqual(failure.exception.code, 1)
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('stapled notarization ticket', stderr.getvalue())
        staged = Path(stderr.getvalue().split('Private staging path: ', 1)[1].strip())
        self.assertEqual(staged.parent, self.release)
        self.assertTrue((staged / '.verification' / builder.APP_NAME).is_dir())
        self.assert_incomplete()

    def test_successful_ticket_check_cannot_mask_a_changed_extracted_app(self):
        def change_after_ticket(argv, directory):
            result = self.tools(argv, directory)
            if argv[:3] == ['/usr/bin/xcrun', 'stapler', 'validate']:
                (Path(argv[-1]) / 'Contents/Info.plist').write_bytes(b'changed after binding')
            return result
        with self.assertRaisesRegex(ValueError, 'changed during distribution checks'):
            self.build(change_after_ticket)
        self.assert_incomplete()

    def test_zip_changed_after_binding_is_never_extracted(self):
        bind = builder.package.final_maintenance_bindings
        def replace_zip(app, archive, *, expected_publisher):
            record = bind(app, archive, expected_publisher=expected_publisher)
            with archive.open('ab') as changed:
                changed.write(b'after source verification')
            return record
        with patch.object(builder.package, 'final_maintenance_bindings', side_effect=replace_zip), \
                self.assertRaisesRegex(ValueError, 'ZIP changed before extraction'):
            self.build()
        self.assert_incomplete()
        self.assertFalse(any(argv[:3] == ['/usr/bin/ditto', '-x', '-k'] for argv in self.calls))

    def test_extracted_tree_must_match_and_named_source_must_stay_held(self):
        def mutate_extraction(argv, directory):
            result = self.tools(argv, directory)
            if argv[:3] == ['/usr/bin/ditto', '-x', '-k']:
                (Path(argv[-1]) / self.app.name / 'extra').write_text('extra')
            return result
        with self.assertRaisesRegex(ValueError, 'ZIP is incomplete'):
            self.build(mutate_extraction)
        self.assert_incomplete()
        def move_source(argv, directory):
            result = self.tools(argv, directory)
            if argv[:3] == ['/usr/bin/ditto', '-c', '-k']:
                self.app.rename(self.app.with_name('retained.app'))
                self.app.mkdir(mode=0o755)
            return result
        with self.assertRaisesRegex(ValueError, 'Directory changed during staging'):
            self.build(move_source)
        self.assert_incomplete()
