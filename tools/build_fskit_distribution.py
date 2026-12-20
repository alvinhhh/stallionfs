"""Stage the final app ZIP from an already sealed and stapled StallionFS app."""

import argparse
from contextlib import contextmanager
import ctypes
import json
import math
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import NamedTuple
from xml.parsers.expat import ExpatError
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fskit_distribution_code as code
import package_fskit as package


APP_NAME = 'StallionFS.app'
HOST_IDENTIFIER = 'com.alvinhhh.stallionfs'
MODULE_IDENTIFIER = 'com.alvinhhh.stallionfs.module'
MODULE_PATH = 'Contents/Extensions/StallionFS.appex'
MODULE_CONTENTS = MODULE_PATH + '/Contents'
HOST_MAIN = 'Contents/MacOS/StallionFS'
MODULE_MAIN = MODULE_CONTENTS + '/MacOS/StallionFS'
MODULE_PROFILE = MODULE_CONTENTS + '/embedded.provisionprofile'
ARCHIVE_NAME = 'StallionFS.zip'
BINDINGS_NAME = 'final-maintenance-bindings.json'
DITTO_OPTIONS = ('--norsrc', '--noextattr', '--noacl', '--noqtn')
TRANSPORT_XATTRS = {b'com.apple.quarantine', b'com.apple.provenance'}
XATTR_NOFOLLOW = 0x0001
DEVELOPER_ID_APPLICATION = (
    'certificate 1[field.1.2.840.113635.100.6.2.6] exists and '
    'certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
)


@contextmanager
def held_directory(path):
    descriptor = package._runtime_directory(path)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def require_named(path, descriptor):
    with held_directory(path) as current:
        if not os.path.samestat(os.fstat(current), os.fstat(descriptor)):
            raise ValueError(f'Directory changed during staging: {path}')


@contextmanager
def private_staging(release_parent):
    staging = Path(tempfile.mkdtemp(prefix='stallionfs-distribution-', dir=release_parent))
    try:
        yield staging
    except BaseException as error:
        error.add_note(f'Private staging path: {staging}')
        raise


def verify_bundle_pair(descriptor, rows, contract):
    inventory = {row['path']: row for row in rows}

    def metadata(path, decode):
        row = inventory.get(path)
        if row is None or row['type'] != 'file' or not 0 < row['size'] <= 64 * 1024:
            raise ValueError(f'Invalid app metadata file: {path}')
        data = package._runtime_read_at(descriptor, path)
        if len(data) != row['size'] or package._runtime_sha(data) != row['sha256']:
            raise ValueError(f'App metadata changed during staging: {path}')
        try:
            value = decode(data)
        except (AttributeError, IndexError, ValueError, ExpatError) as error:
            raise ValueError(f'Invalid app metadata: {path}') from error
        if not isinstance(value, dict):
            raise ValueError(f'Invalid app metadata: {path}')
        return value

    host = metadata('Contents/Info.plist', plistlib.loads)
    module = metadata(MODULE_CONTENTS + '/Info.plist', plistlib.loads)
    bundle = package._runtime_bundle()
    runtime = metadata(bundle.DESCRIPTOR, lambda data: json.loads(data, object_pairs_hook=package._unique_json_object))
    if (type(runtime.get('schema')) is not int or runtime['schema'] != 2
            or runtime.get('paths') != bundle.RELATIVE_PATHS
            or runtime.get('python_version') != contract['python_version']
            or runtime.get('soabi') != contract['soabi']):
        raise ValueError('Unexpected bundled runtime metadata')
    if (host.get('CFBundleIdentifier') != HOST_IDENTIFIER
            or host.get('CFBundleExecutable') != 'StallionFS'
            or module.get('CFBundleIdentifier') != MODULE_IDENTIFIER
            or module.get('CFBundleExecutable') != 'StallionFS'):
        raise ValueError('Unexpected app or FSKit extension identity')
    for path in (HOST_MAIN, MODULE_MAIN):
        executable = inventory.get(path)
        if (executable is None or executable['type'] != 'file'
                or not int(executable['mode'], 8) & stat.S_IXUSR):
            raise ValueError(f'Missing or unusable bundle executable: {path}')
    versions = (runtime.get('package_version'), runtime.get('bundle_version'))
    if (not all(isinstance(value, str) and value.strip() for value in versions)
            or (host.get('CFBundleShortVersionString'), host.get('CFBundleVersion')) != versions
            or (module.get('CFBundleShortVersionString'), module.get('CFBundleVersion')) != versions):
        raise ValueError('App and FSKit extension product versions and build numbers must match the runtime')
    return bundle.RELATIVE_PATHS


def inspect_metadata(app, rows, staging):
    if package._tool_output(['/usr/bin/find', '-P', str(app), '-acl', '-print', '-quit'], staging):
        raise ValueError('App has an ACL the exact ZIP cannot carry')
    # Darwin returns NUL-separated names directly, including on a symlink itself.
    listxattr = ctypes.CDLL(None, use_errno=True).listxattr
    listxattr.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
    listxattr.restype = ctypes.c_ssize_t
    buffer = ctypes.create_string_buffer(64 * 1024)
    flags = {}
    for relative in ('.', *(row['path'] for row in rows)):
        path = app / relative
        if entry_flags := path.lstat().st_flags:
            flags[relative] = entry_flags
        length = listxattr(os.fsencode(path), buffer, len(buffer), XATTR_NOFOLLOW)
        if not 0 <= length <= len(buffer):
            error = ctypes.get_errno()
            raise OSError(error, f'Could not inspect app extended attributes: {relative}')
        if length:
            raw = buffer[:length]
            if not raw.endswith(b'\x00') or set(raw[:-1].split(b'\x00')) - TRANSPORT_XATTRS:
                raise ValueError(f'App has extended attributes the exact ZIP cannot carry: {relative}')
    return flags


class ModuleApproval(NamedTuple):
    profile_sha256: str
    signer_sha256: str
    app_id: str

    def validate(self, rows):
        if (not all(re.fullmatch('[a-f0-9]{64}', digest) for digest in (self.profile_sha256, self.signer_sha256))
                or not re.fullmatch(r'[A-Z0-9]{10}\.' + re.escape(MODULE_IDENTIFIER), self.app_id)):
            raise ValueError('Invalid extension distribution approval')
        profile = next((row for row in rows if row['path'] == MODULE_PROFILE), None)
        if (not profile or profile['type'] != 'file' or not profile['size']
                or profile['sha256'] != self.profile_sha256):
            raise ValueError('Missing or unapproved embedded extension profile')


def check_signature(signature, path, item, publisher, identifier, approval):
    if (not isinstance(signature, code.Signature) or signature.main != os.fsencode(path)
            or signature.team != publisher or type(signature.identifier) is not str or not signature.identifier
            or type(signature.signer) is not str or not re.fullmatch('[a-f0-9]{64}', signature.signer)
            or identifier is not None and signature.identifier != identifier
            or type(signature.timestamp) is not float or not math.isfinite(signature.timestamp)
            or type(signature.flags) is not int or not 0 <= signature.flags <= 0xffffffff
            or signature.flags & 0x20002  # ad hoc or linker signed
            or item.kind == code.MH_EXECUTE and not signature.flags & 0x10000
            or type(signature.cdhash) is not bytes or len(signature.cdhash) != 20):
        raise ValueError('Unexpected executable identity, timestamp or runtime flags')
    expected = {}
    if identifier == MODULE_IDENTIFIER:
        if signature.signer != approval.signer_sha256:
            raise ValueError('Unapproved extension signing certificate')
        expected = {'com.apple.developer.fskit.fsmodule': True,
                    'com.apple.security.app-sandbox': True,
                    'com.apple.application-identifier': approval.app_id,
                    'com.apple.developer.team-identifier': publisher}
    actual = signature.entitlements
    if (type(actual) is not dict or actual.keys() != expected.keys()
            or any(type(actual[key]) is not type(value) or actual[key] != value
                   for key, value in expected.items())):
        raise ValueError('Unexpected signed entitlements')


def verify_roles(app, descriptor, rows, maintenance, paths, approval, stage):
    publisher = maintenance['PUBLISHER_TEAM']
    fixed = maintenance['FIXED_SIGNERS']
    native = maintenance['RESOURCE_ROLES']['native']
    mains = {HOST_MAIN: '.', MODULE_MAIN: MODULE_PATH, native: native}
    contract = maintenance['RUNTIME_CONTRACT']
    architecture = contract['architecture']
    wheel = {str(Path(paths['helper']).with_name(name)): code.MH_EXECUTE for name in ('sfs', 'stallionfs')}
    for name in ('_scan', '_image'):
        wheel[f"{paths['site_packages']}/stallionfs/{name}.{contract['soabi']}.so"] = code.MH_BUNDLE
    required = dict.fromkeys((*mains, paths['python'], paths['git']), code.MH_EXECUTE)
    required.update(wheel)
    bundle_arches = {}
    security = code.Security()
    for row in rows:
        if row['type'] != 'file':
            continue
        name = row['path']
        data = package._runtime_read_at(descriptor, name)
        if len(data) != row['size'] or package._runtime_sha(data) != row['sha256']:
            raise ValueError(f'{stage} file changed during admission: {name}')
        try:
            items = code.slices(data)
            if name in required:
                kind = required.pop(name)
                if (not items or any(item.kind != kind for item in items)
                        or kind == code.MH_EXECUTE and not int(row['mode'], 8) & stat.S_IXUSR):
                    raise ValueError('Missing or incorrect Mach-O role')
            if not items:
                continue
            arches = {code.ARCHITECTURES[item.cpu, item.subtype] for item in items}
            if (name in mains or name.startswith('Contents/Resources/Runtime/')) and architecture not in arches:
                raise ValueError(f'Missing {architecture} slice')
            if name in wheel and arches != {architecture}:
                raise ValueError('Unexpected wheel architecture')
            if name in (HOST_MAIN, MODULE_MAIN):
                bundle_arches[name] = arches
            target = mains.get(name, name)
            identifier = fixed[target] if name in mains else None
            base = (maintenance['publisher_requirement'](identifier, publisher) if identifier
                    else maintenance['team_requirement'](publisher))
            requirement = base + ' and ' + DEVELOPER_ID_APPLICATION
            observed = set()
            require_named(app, descriptor)
            for item in items:
                signature = security.inspect(app / target, target != name, item, requirement)
                check_signature(signature, app / name, item, publisher, identifier, approval)
                if signature.cdhash in observed:
                    raise ValueError('Repeated architecture observation')
                observed.add(signature.cdhash)
            require_named(app, descriptor)
        except ValueError as error:
            raise ValueError(f'{stage} code verification failed for {name}: {error}') from error
    if required:
        raise ValueError(f'{stage} missing required Mach-O file: {min(required)}')
    if bundle_arches[HOST_MAIN] != bundle_arches[MODULE_MAIN]:
        raise ValueError(f'{stage} host and extension architectures differ')


def verify_developer_id(app, descriptor, rows, maintenance, approval, scratch, scratch_fd, stage):
    paths = verify_bundle_pair(descriptor, rows, maintenance['RUNTIME_CONTRACT'])
    approval.validate(rows)
    for relative, role in (('.', 'app'), (MODULE_PATH, 'FSKit extension')):
        identifier = maintenance['FIXED_SIGNERS'][relative]
        base = maintenance['publisher_requirement'](identifier, maintenance['PUBLISHER_TEAM'])
        requirement = '=' + base + ' and ' + DEVELOPER_ID_APPLICATION
        target = app / relative
        require_named(app, descriptor)
        with held_directory(target) as target_fd:
            require_named(target, target_fd)
            require_named(scratch, scratch_fd)
            try:
                package._tool_output(['/usr/bin/codesign', '--verify', '--strict', '-R',
                                      requirement, str(target)], scratch)
            except (ValueError, subprocess.TimeoutExpired) as error:
                raise ValueError(f'{stage} {role} failed Developer ID Application verification') from error
            require_named(target, target_fd)
            require_named(app, descriptor)
            require_named(scratch, scratch_fd)
    verify_roles(app, descriptor, rows, maintenance, paths, approval, stage)
    if package._runtime_inventory(app, descriptor) != rows:
        raise ValueError(f'{stage} app changed during code verification')
    require_named(app, descriptor)
    require_named(scratch, scratch_fd)


def verify_ticket(app, descriptor, staging):
    require_named(app, descriptor)
    try:
        package._tool_output(['/usr/bin/xcrun', 'stapler', 'validate', str(app)], staging)
    except (ValueError, subprocess.TimeoutExpired) as error:
        raise ValueError('Extracted app failed stapled notarization ticket validation') from error


def build_distribution(app, release_parent, publisher, approval):
    if app.name != APP_NAME:
        raise ValueError(f'App must be named {APP_NAME}')
    with held_directory(app) as source_fd, held_directory(release_parent) as parent_fd:
        if stat.S_IMODE(os.fstat(parent_fd).st_mode) != 0o700:
            raise ValueError('Release parent must be owned and private (0700)')
        source = os.fstat(source_fd)
        if any(os.path.samestat(source, path.lstat()) for path in (release_parent, *release_parent.parents)):
            raise ValueError('Release parent must be outside the input app')
        require_named(app, source_fd)
        require_named(release_parent, parent_fd)
        if package._tool_output(['/usr/bin/find', '-P', str(release_parent), '-maxdepth', '0',
                                 '-acl', '-print', '-quit'], release_parent):
            raise ValueError('Release parent must have no ACL')
        require_named(release_parent, parent_fd)
        source_rows = package._runtime_inventory(app, source_fd)
        _, _, maintenance = package._maintenance_source()
        if publisher != maintenance['PUBLISHER_TEAM']:
            raise ValueError('Unexpected maintenance publisher')
        verify_developer_id(app, source_fd, source_rows, maintenance, approval, release_parent, parent_fd, 'Source')
        with private_staging(release_parent) as staging, held_directory(staging) as staging_fd:
            def require_staging():
                require_named(release_parent, parent_fd)
                require_named(staging, staging_fd)

            source_flags = inspect_metadata(app, source_rows, staging)
            if package._runtime_inventory(app, source_fd) != source_rows:
                raise ValueError('Source app changed before archive creation')
            require_named(app, source_fd)
            require_staging()
            archive = staging / ARCHIVE_NAME
            package._tool_output(['/usr/bin/ditto', '-c', '-k', '--keepParent', *DITTO_OPTIONS,
                                  str(app), str(archive)], staging)
            require_named(app, source_fd)
            require_staging()
            archive_identity = package._runtime_identity(archive.lstat())
            source_bindings = package.final_maintenance_bindings(app, archive, expected_publisher=publisher)
            if source_bindings['inventory'] != source_rows:
                raise ValueError('Source app changed during archive staging')
            require_named(app, source_fd)
            require_staging()
            archive_digest = package._runtime_sha(package._runtime_read_at(staging_fd, ARCHIVE_NAME))
            if archive_digest != source_bindings['archive']['sha256']:
                raise ValueError('Verified ZIP changed before extraction')

            def require_archive():
                if package._runtime_identity(archive.lstat()) != archive_identity:
                    raise ValueError('Verified ZIP changed during staging')

            extracted = staging / '.verification'
            os.mkdir(extracted.name, 0o700, dir_fd=staging_fd)
            with held_directory(extracted) as extract_fd:
                require_staging()
                require_named(extracted, extract_fd)
                require_archive()
                package._tool_output(['/usr/bin/ditto', '-x', '-k', str(archive), str(extracted)], staging)
                require_staging()
                require_named(extracted, extract_fd)
                require_archive()
                if os.listdir(extract_fd) != [APP_NAME]:
                    raise ValueError('ZIP extraction must contain only StallionFS.app')
                restored = extracted / APP_NAME
                with held_directory(restored) as restored_fd:
                    if package.final_maintenance_bindings(restored, archive, expected_publisher=publisher) != source_bindings:
                        raise ValueError('Extracted app does not match source bindings')
                    require_named(restored, restored_fd)
                    verify_developer_id(restored, restored_fd, source_rows, maintenance, approval,
                                        staging, staging_fd, 'Extracted')
                    verify_ticket(restored, restored_fd, staging)
                    require_named(restored, restored_fd)
                    if package._runtime_inventory(restored, restored_fd) != source_rows:
                        raise ValueError('Extracted app changed during distribution checks')
                    if inspect_metadata(restored, source_rows, staging) != source_flags:
                        raise ValueError('Extracted app filesystem flags differ from the source')
                    require_named(restored, restored_fd)
                require_staging()
                require_named(extracted, extract_fd)
                if os.listdir(extract_fd) != [APP_NAME]:
                    raise ValueError('Verification directory changed after extraction')
                shutil.rmtree(extracted.name, dir_fd=staging_fd)

            require_staging()
            require_named(app, source_fd)
            if (package._runtime_inventory(app, source_fd) != source_rows
                    or inspect_metadata(app, source_rows, staging) != source_flags):
                raise ValueError('Source app changed during distribution checks')
            require_named(app, source_fd)
            require_staging()
            require_archive()
            data = (json.dumps(source_bindings, sort_keys=True, indent=2) + '\n').encode()
            package._runtime_write_at(staging_fd, '.bindings', data, 0o600)
            os.rename('.bindings', BINDINGS_NAME, src_dir_fd=staging_fd, dst_dir_fd=staging_fd)
            require_staging()
    return staging


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', required=True, type=Path, help='Admitted sealed and stapled StallionFS.app')
    parser.add_argument('--release-parent', required=True, type=Path, help='Owned private output parent (0700)')
    parser.add_argument('--publisher', required=True, help='Independently selected Apple Developer team ID')
    parser.add_argument('--module-profile-sha256', required=True, help='Approved embedded profile SHA-256')
    parser.add_argument('--module-signer-sha256', required=True, help='Approved module leaf certificate DER SHA-256')
    parser.add_argument('--module-app-id', required=True, help='Approved full application identifier with prefix')
    args = parser.parse_args()
    if sys.platform != 'darwin':
        parser.error('macOS is required')
    try:
        approval = ModuleApproval(args.module_profile_sha256, args.module_signer_sha256, args.module_app_id)
        staging = build_distribution(args.app, args.release_parent, args.publisher, approval)
    except (OSError, ValueError, subprocess.TimeoutExpired, zipfile.BadZipFile) as error:
        lines = [f'Distribution ZIP staging failed: {error}', *getattr(error, '__notes__', [])]
        parser.exit(1, '\n'.join(lines) + '\n')
    print(staging)


if __name__ == '__main__':
    main()
