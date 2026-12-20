"""Owned inert fixtures for maintenance acquisition and software/STORE boundaries."""
import copy
from contextlib import ExitStack, contextmanager, redirect_stdout
import hashlib
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import plistlib
import shutil
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('maintenance_workflow',SOURCE/'filesystem/fskit/maintenance_observer.py')
o = importlib.util.module_from_spec(spec); spec.loader.exec_module(o)
INSTALLED_VALIDATORS = o.installed_validators
ACQUIRE_ATTACHMENTS = o.acquire_attachments
ACQUIRE_NATIVE = o.acquire_native
INERT_PREDECESSOR_OBSERVER = b'# inert predecessor observer\n'
package_spec = importlib.util.spec_from_file_location(
    'maintenance_workflow_packager', SOURCE/'tools/package_fskit.py')
package = importlib.util.module_from_spec(package_spec)
package_spec.loader.exec_module(package)


PREDECESSOR_CREATE_BUDGET = {
    'policy': 'finite-traversal-v2-derived',
    'header_sha256': '9e4d18292efc23bda796609d9c4a0e695fca921d859562096eac6440fcad868c',
    'implementation_sha256': 'a9d2934ba3b2b21f184dc67148892d9fbc9e52f62a670d624218dec2b46460a1',
}
PREVIOUS_CREATE_BUDGET = dict(PREDECESSOR_CREATE_BUDGET,
    implementation_sha256='bad196d30359ca5410cf3474771ccb3ebad9b874507a6cbb63ab59d700af9841')
CANDIDATE_CREATE_BUDGET = {
    'policy': 'finite-traversal-v2-derived',
    'header_sha256': 'fdc0e99ed384381bd60ef0058e1bcab2b7c33e7a50a2cc18aaede9cf01f8c30b',
    'implementation_sha256': 'eda139bb114542b03d9736a182b4144368ebe649988e3b9836f0a5a1f792df05',
}
# Exact fd655b9609296329978356582ce0404fa1e86363 Python validator closure.
# Only changed modules need frozen data files; shared checkout sources are pinned too.
PREDECESSOR_VALIDATOR_SHA256 = {
    '__init__': '38d09b41655bb9e0c7dfe74e49e10b00f518d626f7d4d92e047341c094b61dbd',
    'core': 'c765f636d387d3abb0e16eef3de5797d3b5a3249d5f9833dbb01c627cfca5cef',
    'lifecycle': '69d84df8ac9cc31a09780870fee7dca98cc4bd952405cbfca6092084bf366719',
    '_native': 'c031aea8f384570a98819caa5e8dca57414ffe0498ec168d17687aa14dd2ca9e',
    '_native_create_recovery': 'a03a4cab12609e984c93901d59b1ddfde41f7cfbe568268f5e8ed4116685cce8',
    '_native_binding': '2511ed28822526adc78afbae8a5f2940d4bb2b866f57f81e0431c7374e98b5a5',
    '_native_interval': 'f841dbb1a37193c84e9b32f122cea19c95305bd36d465ff0fdd7dfc4e6531d69',
    '_native_reconcile': 'b156fa3264ab37d9552a41a5c7b6543b53b6ea73703ea39eb71a14df2a329d56',
    '_native_recovery': 'effb15a8c534ae99568b2595649028731fcbbdcd024008eec29b14f60b86f057',
    '_bundle': 'bfc3689082c9564bd052438c747bbf4c641fe6b094ecce5695499f1122a6ff46',
    '_native_activation': 'df6f50bb586279f920707798b340fee256d918327d2e113307f490d11aa378b2',
    '_native_create_authority': '32747e78b7962bf503203239c99507cf91be894e26af650dae09076bb3f4dd28',
    '_native_create_request': '1feb7ada6745f06d3c91c910333259f0a4536540da7fb03bcb386bf6736656a5',
    '_native_create_retry': '0130796faf9693dca0689f69235d0fe6aa3b4f59cbad5d36f343c49a8e6b3884',
    '_native_create_git': '7c55bdcff4f53cd6e0cc2ec2a58e7b8cced1c3a6b64e8279a6d5020ce4f97dbf',
}
PREDECESSOR_FROZEN_SOURCES = (
    'core', '_native',
    '_native_binding', '_native_create_request', '_native_create_authority',
    '_native_create_recovery', '_native_create_retry',
)
PREDECESSOR_FIXTURES = SOURCE/'tests/fixtures/native_validator_fd655b9'
VALIDATOR_PACKAGE = Path('Contents/Resources/Runtime/CLI/lib/python3.13/site-packages/stallionfs')


@contextmanager
def fresh_stallionfs_namespace():
    """Give a synthetic controller its own package namespace and restore its caller."""
    saved = {name: module for name, module in list(sys.modules.items())
             if name == 'stallionfs' or name.startswith('stallionfs.')}
    for name in saved:
        del sys.modules[name]
    try:
        yield
    finally:
        for name in list(sys.modules):
            if name == 'stallionfs' or name.startswith('stallionfs.'):
                del sys.modules[name]
        sys.modules.update(saved)


def authority(home):
    artifact = dict(id='a'*64, descriptor_sha256='b'*64, observer_sha256='c'*64,
                    native_sha256='d'*64, compatibility_sha256='e'*64)
    return dict(schema=1,artifact=artifact,archive=dict(path='/retained/exact.zip',sha256='f'*64),
        home=str(home),store_runtime=dict(o.GIT_CONTRACT,input_inventory_sha256='1'*64,payload_entries=1,
            payload_sha256='2'*64,descriptor_sha256=artifact['descriptor_sha256'],executable_sha256='3'*64,
            source_build_id='4'*64,publisher=o.PUBLISHER_TEAM),runtime=copy.deepcopy(o.RUNTIME_CONTRACT),roles=dict(o.RESOURCE_ROLES),publisher=o.PUBLISHER_TEAM,
        inventory=[dict(path='Contents',type='dir',size=0,mode='0o755')],last_installed=artifact['id'],
        executable_history=[artifact['id']],store_history=dict(runtime=artifact['id'],mutation='known-same-artifact'),
        cooperation=dict(scope='all-possible-users-cooperative',users=[os.getuid()],confirmed_ns=1,boot_id='boot'))


def idle():
    return dict(cooperative_downtime=True,mounts=[],helpers=[],descendants=[],uncertainties=[])


class Workflow(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='maintenance-workflow-',dir=SOURCE.parent)
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name).resolve();self.base.chmod(0o700)
        self.authority=authority(self.base)

    def test_independent_authority_and_hostile_resource(self):
        data=o.json_bytes(self.authority)
        import hashlib
        pin=hashlib.sha256(data).hexdigest()
        self.assertEqual(o.validate_authorization(data,pin,o.PUBLISHER_TEAM),self.authority)
        for changed in (dict(publisher='BADTEAM000'),dict(roles={}),dict(runtime={}),dict(cooperation={}),
                        dict(artifact={}),dict(inventory=[]),dict(schema=True),dict(extra=True)):
            value={**self.authority,**changed};raw=o.json_bytes(value)
            with self.subTest(changed=changed),self.assertRaises(o.Refusal):
                o.validate_authorization(raw,hashlib.sha256(raw).hexdigest(),o.PUBLISHER_TEAM)
        with self.assertRaises(o.Refusal):o.validate_authorization(data,'0'*64,o.PUBLISHER_TEAM)
        with self.assertRaises(o.Refusal):o.validate_authorization(data,pin,'OTHERTEAM0')

    def test_real_request_acquisition_preserves_all_literal_denominators(self):
        fake=type('User',(),dict(pw_dir=str(self.base)))()
        with patch.object(pwd,'getpwuid',return_value=fake),patch.dict(os.environ,{'STALLIONFS_HOME':'relative/hostile'},clear=True):
            request=o.original_request('remove',['/custom/one','/custom/two'],self.authority)
        self.assertEqual(request['roots'],[dict(literal=str(self.base)+'/Library/Application Support/stallionfs',reason='default'),
            dict(literal='relative/hostile',reason='environment'),dict(literal='/custom/one',reason='explicit'),
            dict(literal='/custom/two',reason='explicit')])
        self.assertEqual(request['environment'],dict(STALLIONFS_HOME='relative/hostile'))
        self.assertNotIn('activity',request)
        with self.assertRaises(o.Refusal):o.original_request('restore',[],self.authority)

    def test_retention_exclusive_nofollow_modes_readback(self):
        directory=self.base/'controls';directory.mkdir(mode=0o700)
        retained=o.Retention(directory);self.addCleanup(retained.close)
        retained.write('request.json',b'original\n')
        self.assertEqual((directory/'request.json').stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError):retained.write('request.json',b'changed')
        (directory/'alias').symlink_to(directory/'request.json')
        with self.assertRaises(OSError):o.retained_read(directory/'alias',private=True)
        (directory/'request.json').chmod(0o644)
        with self.assertRaises(o.Refusal):o.retained_read(directory/'request.json',private=True)
        alias=self.base/'alias';alias.symlink_to(directory,target_is_directory=True)
        with self.assertRaises(OSError):o.retained_read(alias/'request.json')
        directory.chmod(0o755)
        with self.assertRaises(o.Refusal):retained.check()
        with self.assertRaises(o.Refusal):retained.close()
        self.assertEqual(retained.access.fds,{})

    def test_software_only_state_matrix_preserves_store_scope(self):
        for state in ('absent','partial','intact-wrong','intact-exact'):
            result=o.software_plan(self.authority,idle(),state,request_retained=True,leaf_available=True)
            self.assertTrue(result['software_only_eligible']);self.assertFalse(result['store_access_eligible'])
            for changes in (dict(last_installed=None),dict(last_installed='b'*64),dict(executable_history=None),
                            dict(executable_history=['a'*64,'b'*64])):
                self.assertFalse(o.software_plan({**self.authority,**changes},idle(),state,
                    request_retained=True,leaf_available=True)['software_only_eligible'])
            for key in ('mounts','helpers','descendants','uncertainties'):
                self.assertFalse(o.software_plan(self.authority,{**idle(),key:[{'unknown':True}]},state,
                    request_retained=True,leaf_available=True)['software_only_eligible'])
        result=o.software_plan({**self.authority,'store_history':None},idle(),'absent',request_retained=False,leaf_available=True)
        self.assertTrue(result['software_only_eligible'])
        self.assertEqual(result['store_blockers'],['unknown-or-mixed-store-history','original-root-request-unavailable-preserve-scope'])
        self.assertIn('separate-qualified-recovery',result['pending_requests'])
        self.assertFalse(o.software_plan(self.authority,idle(),'absent',request_retained=True,leaf_available=False)['software_only_eligible'])

    def test_native_binding_unknown_paths_pid_reuse_descendants_mounts_sessions(self):
        request=dict(acquisition=dict(acquired_ns=10),cooperation=self.authority['cooperation'])
        completion=dict(complete=True,reaped=True,streams_eof=True,output_durable=True,directory_bound=True,
                        output_bound=True,cleanup_complete=True,io_error=False,close_errors=False,worker_pid=9,
                        output_readback=True,returncode=0,outcome='success')
        native=dict(schema=1,scope='global-kernel-snapshot',complete=True,uncertainties=[],boot_id='boot',
                    started_ns=11,finished_ns=12,mounts=[],processes=[dict(pid=0,ppid=0,uid=0,start_sec=0,start_usec=0,
                        path=None,path_errno=2,stable=True,kernel=True)],sessions=[])
        def check(n=native,c=completion):return o.native_activity(n,c,request,leaf_path='/external/leaf',collector_pid=8)
        self.assertEqual(check()['uncertainties'],[])
        for changed in (dict(complete=False),dict(uncertainties=['denial']),dict(started_ns=9),dict(boot_id='')):
            with self.assertRaises(o.Refusal):check({**native,**changed})
        for key in ('complete','reaped','streams_eof','output_durable','directory_bound','output_bound','cleanup_complete'):
            with self.assertRaises(o.Refusal):check(c={**completion,key:False})
        with self.assertRaises(o.Refusal):check(c={**completion,'io_error':True})
        row=dict(pid=100,ppid=1,uid=os.getuid(),start_sec=1,start_usec=0,path='',path_errno=2,stable=True)
        self.assertEqual(check({**native,'processes':[row]})['uncertainties'],[row])
        with self.assertRaises(o.Refusal):check({**native,'processes':[{**row,'stable':False}]})
        known={**row,'path':o.APP+'/Contents/MacOS/StallionFS','path_errno':0}
        child={**known,'pid':101,'ppid':100,'path':'/bin/sleep'}
        result=check({**native,'processes':[known,child]})
        self.assertEqual(result['helpers'],[known]);self.assertEqual(result['descendants'],[child])
        self.assertTrue(check({**native,'mounts':[dict(source='x',target='/x',type='fskit')]})['uncertainties'])
        self.assertTrue(check({**native,'sessions':[dict(user='not-a-real-maintenance-user')]})['uncertainties'])

    def test_runtime_independent_search_path_and_flags(self):
        with self.assertRaises(o.Refusal):o.actual_runtime(o.RUNTIME_CONTRACT)
        with self.assertRaises(o.Refusal):o.actual_runtime({**o.RUNTIME_CONTRACT,'initial_paths':list(sys.path)})
        self.assertEqual(o.publisher_requirement('com.alvinhhh.stallionfs',o.PUBLISHER_TEAM),
            'anchor apple generic and identifier "com.alvinhhh.stallionfs" and certificate leaf[subject.OU] = "'+o.PUBLISHER_TEAM+'"')

    def test_packager_exec_remains_inert(self):
        source=(SOURCE/'filesystem/fskit/maintenance_observer.py').read_bytes()
        with patch.object(o.os,'open',side_effect=AssertionError('import opened path')):
            namespace={'__name__':'maintenance_observer_resource','__file__':'/unused/observer.py'}
            exec(compile(source,'observer.py','exec'),namespace)
        self.assertIn('main',namespace);self.assertNotIn('site',namespace)

    def test_app_inventory_no_follow_and_exact_rows(self):
        app=self.base/'fixture.app';app.mkdir(mode=0o755)
        (app/'Contents').mkdir(mode=0o755);path=app/'Contents/fixture';path.write_bytes(b'abc');path.chmod(0o644)
        (app/'Contents/alias').symlink_to('fixture')
        rows=o.app_inventory(app)
        self.assertEqual({r['path'] for r in rows},{'Contents','Contents/fixture','Contents/alias'})
        (app/'Contents/alias').unlink();(app/'Contents/alias').symlink_to('../../outside')
        with self.assertRaises(o.Refusal):o.app_inventory(app)


class Upgrade(unittest.TestCase):
    """Real retained controls and inert app/store bytes; no executable app input."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='maintenance-upgrade-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve(); self.base.chmod(0o700)
        self.home = self.base/'home'; self.home.mkdir(mode=0o700)
        (self.home/'Library').mkdir(mode=0o700)
        (self.home/'Library/Application Support').mkdir(mode=0o700)
        self.store = self.base/'store'; self.store.mkdir(mode=0o700)
        for name in o.COLLECTIONS: (self.store/name).mkdir(mode=0o700)
        for name, data in (('.lock', b''), ('store.json', b'{"format":1,"application":"stallionfs"}')):
            path = self.store/name; path.write_bytes(data); path.chmod(0o600)
        self.controller = self.base/'observer.py'
        self.controller.write_bytes((SOURCE/'filesystem/fskit/maintenance_observer.py').read_bytes())
        self.controller.chmod(0o600)
        self.old_path = self.base/'Old.app'; self.candidate_path = self.base/'Candidate.app'
        old = self.release(self.old_path, 'a', INERT_PREDECESSOR_OBSERVER)
        declaration = dict(predecessor_artifact_id=old['artifact']['id'],
                           predecessor_descriptor_sha256=old['artifact']['descriptor_sha256'])
        candidate = self.release(self.candidate_path, 'b', self.controller.read_bytes(), [declaration])
        self.installed = self.base/'Installed.app'; shutil.copytree(self.old_path, self.installed)
        self.controls = self.base/'controls'; self.controls.mkdir(mode=0o700)
        self.session = dict(schema=2, kind='upgrade-session', old=old, candidate=candidate,
            runtime_artifact_id=old['artifact']['id'],
            controller=dict(artifact_id=candidate['artifact']['id'], observer_sha256=candidate['artifact']['observer_sha256']),
            home=str(self.home), cooperation=dict(scope='single-user-controlled', users=[os.getuid()], confirmed_ns=1, boot_id='boot'),
            history=dict(request_sha256=None, previous_step_sha256=None, last_installed=old['artifact']['id'],
                         candidate_access='none', continuous_downtime=True))
        self.last = None
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        for context in (patch.object(o, 'APP', str(self.installed)), patch.object(o, '__file__', str(self.controller)),
                        patch.object(pwd, 'getpwuid', return_value=type('User', (), dict(pw_dir=str(self.home)))()),
                        patch.dict(os.environ, {}, clear=True),
                        patch('subprocess.Popen', side_effect=AssertionError('unexpected execution'))):
            self.stack.enter_context(context)
        self.signatures = self.stack.enter_context(patch.object(o, 'static_signature', side_effect=self.signature))
        self.runtime = self.stack.enter_context(patch.object(o, 'actual_runtime', return_value=o.RUNTIME_CONTRACT))
        self.native = self.stack.enter_context(patch.object(o, 'acquire_native', side_effect=self.activity))
        import contextlib
        self.validators = self.stack.enter_context(patch.object(o, 'installed_validators',
            side_effect=lambda release: contextlib.nullcontext(None)))

    def release(self, app, source, observer, predecessors=None, *, git_input_inventory='1'*64,
                extension_info=b'inert extension', git_executable=b'inert git'):
        app.mkdir(mode=0o755)
        def write(name, data, mode=0o644):
            path = app/name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data); path.chmod(mode)
            for parent in path.parents:
                if parent == app: break
                parent.chmod(0o755)
            return path
        build = dict(bundle_id='com.alvinhhh.stallionfs', bundle_version='1' if source == 'a' else '2',
                     package_version='0.7.0', source_build_id=source*64)
        write('Contents/Info.plist', plistlib.dumps(dict(CFBundleIdentifier=build['bundle_id'], CFBundleVersion=build['bundle_version'])))
        write('Contents/Extensions/StallionFS.appex/Contents/Info.plist', extension_info)
        write('Contents/Resources/Runtime/CPython/bin/python3.13', b'inert python', 0o755)
        write('Contents/Resources/Runtime/Git/bin/git', git_executable, 0o755)
        git = dict(o.GIT_CONTRACT, input_inventory_sha256=git_input_inventory, payload_entries=1, payload_sha256='2'*64)
        write(o.DESCRIPTOR, o.json_bytes(dict(schema=2, git=git, source_build_id=build['source_build_id'],
             package_version=build['package_version'], bundle_version=build['bundle_version'])))
        write(o.RESOURCE_ROLES['observer'], observer)
        write(o.RESOURCE_ROLES['native'], b'inert native leaf', 0o755)
        compatibility = package.create_compatibility(observer, build, predecessors, maintenance=vars(o))
        write(o.RESOURCE_ROLES['compatibility'], compatibility)
        rows = o.app_inventory(app)
        sha = lambda data: hashlib.sha256(data).hexdigest()
        artifact = dict(id=sha(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()))
        for name, key in ((o.DESCRIPTOR, 'descriptor_sha256'), (o.RESOURCE_ROLES['observer'], 'observer_sha256'),
                          (o.RESOURCE_ROLES['native'], 'native_sha256'), (o.RESOURCE_ROLES['compatibility'], 'compatibility_sha256')):
            artifact[key] = sha((app/name).read_bytes())
        archive = self.base/(source+'.zip'); archive.write_bytes(b'inert retained archive '+source.encode()); archive.chmod(0o600)
        roles = {'.':'com.alvinhhh.stallionfs', 'Contents/Extensions/StallionFS.appex':'com.alvinhhh.stallionfs.module',
                 o.RESOURCE_ROLES['native']:'com.alvinhhh.stallionfs.maintenance'}
        return dict(schema=1, kind='final-maintenance-artifact-bindings', publisher=o.PUBLISHER_TEAM,
            artifact=artifact, inventory=rows, archive=dict(path=str(archive), sha256=sha(archive.read_bytes())),
            roles=dict(o.RESOURCE_ROLES), runtime=copy.deepcopy(o.RUNTIME_CONTRACT), build=build,
            store_runtime=dict(git, descriptor_sha256=artifact['descriptor_sha256'], executable_sha256=sha(git_executable),
                               source_build_id=build['source_build_id'], publisher=o.PUBLISHER_TEAM),
            public_upgrade_support=json.loads(compatibility)['public_upgrade_support'],
            signing_roles=[dict(path=name, requirement='='+o.publisher_requirement(identity,o.PUBLISHER_TEAM))
                           for name, identity in roles.items()])

    def signature(self, path, requirement, retention, label):
        self.assertTrue(requirement.startswith('anchor apple generic and '))
        retention.write(label+'.json', o.json_bytes(dict(inert=True)))
        return {}

    def activity(self, retention, leaf, authority, request):
        self.assertTrue((self.controls/'request.json').exists())
        self.assertEqual(leaf.read_bytes(), b'inert native leaf')
        return dict(idle(), boot_id='boot', observed_ns=request['acquisition']['acquired_ns'])

    def authority_now(self, **history):
        session = copy.deepcopy(self.session)
        if self.last:
            session['history'].update(request_sha256=self.last['request_sha256'], previous_step_sha256=self.last['step_sha256'])
        session['history'].update(history)
        return session

    def invoke(self, phase, session=None, roots=None):
        session = session or self.authority_now()
        raw = o.json_bytes(session)
        admitted = o.validate_upgrade_authorization(raw, hashlib.sha256(raw).hexdigest(), o.PUBLISHER_TEAM)
        retention = o.Retention(self.controls)
        primary = None
        try:
            result = o.upgrade_acquisition(phase, [str(self.store)] if roots is None else roots,
                                           str(self.candidate_path), admitted, retention)
        except BaseException as error:
            primary = error
            if hasattr(error, 'expected_stamp') or hasattr(error, 'observations'):
                print(json.dumps(o.diagnostic(error, 'inert-upgrade-fixture')))
            raise
        finally:
            try: retention.close()
            except BaseException as error:
                if primary is None: raise
                primary.cleanup_failures = o.merge_cleanup(getattr(primary,'cleanup_failures',[]),
                                                          getattr(error,'cleanup_failures',[]))
        self.last = result
        return result

    def retain_cli_stdout(self, directory, name, stdout):
        data = stdout.getvalue().encode('utf-8')
        self.assertTrue(data.endswith(b'\n'))
        retention = o.Retention(directory)
        try:
            retention.write(name, data)
        finally:
            retention.close()

    def invoke_upgrade_cli(self, phase, session=None, *, retain_result=False, roots=None, pretty=False):
        authority = self.authority_now() if session is None else session
        raw = (json.dumps(authority, indent=2).encode() + b'\n'
               if pretty else o.json_bytes(authority))
        authorization = self.base/('cli-'+phase+'.json')
        authorization.write_bytes(raw)
        authorization.chmod(0o600)
        args = ['upgrade', '--phase', phase, '--candidate-app', str(self.candidate_path),
                '--retain', str(self.controls), '--authorization', str(authorization),
                '--authorization-sha256', hashlib.sha256(raw).hexdigest(), '--publisher', o.PUBLISHER_TEAM]
        for root in [str(self.store)] if roots is None else roots:
            args += ['--root', root]
        output = io.StringIO()
        with redirect_stdout(output):
            status = o.main(args)
        result = json.loads(output.getvalue())
        self.assertEqual(result['exit_code'], status)
        if status == 0:
            if retain_result:
                self.retain_cli_stdout(self.controls, phase+'-result.json', output)
            self.last = result
        return result

    def install_candidate(self):
        shutil.rmtree(self.installed); shutil.copytree(self.candidate_path, self.installed)

    def verification_session(self, **history):
        candidate_id = self.session['candidate']['artifact']['id']
        session = self.authority_now(last_installed=candidate_id, **history)
        session['runtime_artifact_id'] = candidate_id
        return session

    def upgrade_roots(self):
        return [dict(literal=str(self.home/'Library/Application Support/stallionfs'), reason='default'),
                dict(literal=str(self.store), reason='explicit')]

    def test_prepare_publish_resume_verifies_actual_candidate_and_retains_scope(self):
        result = self.invoke_upgrade_cli('prepare')
        self.assertEqual(result['next_action'], 'prepared-request-publication')
        request = json.loads((self.controls/'request.json').read_bytes())
        self.assertEqual(request['roots'], self.upgrade_roots())
        before = (self.controls/'request.json').read_bytes()
        result = self.invoke_upgrade_cli('publish')
        self.assertEqual(result['candidate_access'], 'possible')
        step = json.loads((self.controls/'step-0001.json').read_bytes())
        self.assertEqual(o.retained_digest(step), result['step_sha256'])
        self.install_candidate()
        result = self.invoke_upgrade_cli('verify', self.verification_session())
        self.assertEqual(result['next_action'], 'verify-settings-discovery-and-command-link')
        self.assertFalse(result['store_access_eligible'])
        self.assertEqual((self.controls/'request.json').read_bytes(), before)
        self.assertEqual(o.app_inventory(self.old_path), self.session['old']['inventory'])

    def test_cli_preserves_reaped_native_cleanup_evidence(self):
        signature = self.signature
        for operation in ('upgrade', 'remove', 'restore'):
            if operation == 'remove':
                self.install_candidate()
            authorized = self.session if operation == 'upgrade' else o.upgrade_authority(self.session, 'candidate')
            raw = o.json_bytes(authorized)
            authorization = self.base/(operation+'.json')
            authorization.write_bytes(raw)
            authorization.chmod(0o600)
            for case, complete, prior_fault in (('clean', True, False), ('native', False, False),
                                                ('combined', False, True)):
                with self.subTest(operation=operation, case=case):
                    controls = self.base/(operation+'-'+case)
                    controls.mkdir(mode=0o700)
                    earlier = dict(code='close-failed', path=str(controls/'earlier-control'))
                    process = Mock(pid=12346)
                    process.wait.return_value = 0 if complete else 1

                    def sign(path, requirement, retention, label):
                        if prior_fault and label == 'external-leaf-signature':
                            retention.cleanup_failures.append(earlier)
                        return signature(path, requirement, retention, label)

                    def launch(argv, **kwargs):
                        leaf, verb, directory = argv
                        directory = Path(directory)
                        self.assertEqual(verb, 'retain')
                        self.assertEqual(Path(leaf).read_bytes(), b'inert native leaf')
                        started = o.time.time_ns()
                        kernel = dict(pid=0, ppid=0, uid=0, start_sec=0, start_usec=0,
                                      path=None, path_errno=2, stable=True, kernel=True)
                        native = o.json_bytes(dict(schema=1, scope='global-kernel-snapshot', complete=True,
                            uncertainties=[], boot_id='boot', started_ns=started, finished_ns=started+1,
                            mounts=[], processes=[kernel], sessions=[]))
                        receipt = dict(schema=1, worker_pid=12347, complete=complete, reaped=True, returncode=0,
                            outcome='success' if complete else 'io-error', streams_eof=True,
                            output_durable=True, output_readback=True, directory_bound=True,
                            output_bound=True, cleanup_complete=complete, io_error=not complete,
                            close_errors=not complete, output_bytes=len(native),
                            output_sha256=hashlib.sha256(native).hexdigest())
                        for name, data in (('native.json', native), ('native-completion.json', o.json_bytes(receipt))):
                            path = directory/name
                            path.write_bytes(data)
                            path.chmod(0o600)
                        return process

                    args = [operation, '--root', str(self.store), '--retain', str(controls),
                            '--authorization', str(authorization),
                            '--authorization-sha256', hashlib.sha256(raw).hexdigest(), '--publisher', o.PUBLISHER_TEAM]
                    if operation == 'upgrade':
                        args.extend(['--phase', 'prepare', '--candidate-app', str(self.candidate_path)])
                    output = io.StringIO()
                    with patch.object(o, 'acquire_native', ACQUIRE_NATIVE), \
                         patch.object(o, 'static_signature', side_effect=sign), \
                         patch.object(o, '_UNRESOLVED_TOOLS', []) as unresolved, \
                         patch('subprocess.Popen', side_effect=launch), redirect_stdout(output):
                        status = o.main(args)
                        self.assertEqual(unresolved, [])
                    result = json.loads(output.getvalue())
                    process.wait.assert_called_once_with(timeout=10)
                    self.assertEqual(status, 0 if complete else 1, result)
                    self.assertEqual(result['exit_code'], status)
                    self.assertIs(result['cleanup_complete'], complete)
                    self.assertIs(result['maintenance_clearance'], False)
                    failure = controls/'failure.json'
                    if complete:
                        self.assertFalse(failure.exists())
                        self.assertEqual(result.get('cleanup_failures', []), [])
                        continue
                    receipt, = controls.rglob('native-completion.json')
                    launch_receipt = receipt.parent.parent/'native-launch.json'
                    self.assertEqual(json.loads(launch_receipt.read_bytes()),
                                     dict(pid=process.pid, reaped=True, returncode=1))
                    expected = [dict(code='native-cleanup-incomplete', path=str(receipt))]
                    if prior_fault:
                        expected.append(earlier)
                    for report in (result, json.loads(failure.read_bytes())):
                        self.assertEqual(report['status'], 'blocked')
                        self.assertEqual(report['exit_code'], 1)
                        self.assertEqual(report['error']['code'], 'native-controller-refused')
                        self.assertIs(report['cleanup_complete'], False)
                        self.assertIs(report['maintenance_clearance'], False)
                        self.assertNotIn('owned_helpers_unresolved', report)
                        self.assertNotIn('next_action', report)
                        self.assertCountEqual(report['cleanup_failures'], expected)
                    self.assertFalse(any(controls.rglob('observation.json')))
                    self.assertFalse((controls/'step-0000.json').exists())

    def test_authority_pair_controller_source_runtime_and_publisher_refuse(self):
        paths = (('controller','observer_sha256'), ('controller','artifact_id'),
                 ('candidate','build','source_build_id'), ('candidate','publisher'),
                 ('old','artifact','id'), ('candidate','store_runtime','descriptor_sha256'))
        for path in paths:
            session = copy.deepcopy(self.session); row = session
            for key in path[:-1]: row = row[key]
            row[path[-1]] = 'f'*64
            with self.subTest(path=path), self.assertRaises(o.Refusal): self.invoke('prepare',session)
        session = copy.deepcopy(self.session); session['candidate']['runtime']['flags'] = ['-S']
        with self.assertRaises(o.Refusal): self.invoke('prepare',session)
        self.assertEqual(list(self.controls.iterdir()), [])
        self.native.assert_not_called(); self.signatures.assert_not_called(); self.runtime.assert_not_called()
        data = (self.candidate_path/o.RESOURCE_ROLES['compatibility']).read_bytes()
        wrong = copy.deepcopy(self.session); wrong['old']['artifact']['id'] = 'f'*64
        with self.assertRaisesRegex(o.Refusal, 'unsupported-predecessor'):
            o.upgrade_pair(wrong, data, self.controller.read_bytes())

    def test_controller_or_candidate_tamper_refuses_before_native_or_store_reads(self):
        original = self.controller.read_bytes()
        tampered = bytes([original[0] ^ 1]) + original[1:]
        self.assertEqual(len(tampered), len(original))
        self.assertNotEqual(tampered, original)
        self.controller.write_bytes(tampered)
        with patch.object(o,'observe',side_effect=AssertionError('store read before admission')):
            with self.assertRaisesRegex(o.Refusal, 'controller-digest'): self.invoke('prepare')
        self.native.assert_not_called(); self.runtime.assert_not_called()
        self.assertFalse((self.controls/'step-0000.json').exists())

    def test_separate_candidate_controller_with_old_then_candidate_fixed_runtime(self):
        # The controller is the new admitted observer; its installed runtime starts old.
        self.assertNotEqual(self.session['controller']['observer_sha256'], self.session['old']['artifact']['observer_sha256'])
        wrong = self.authority_now(); wrong['runtime_artifact_id'] = wrong['candidate']['artifact']['id']
        with self.assertRaisesRegex(o.Refusal, 'runtime-pairing'):
            self.invoke('prepare', wrong)
        self.runtime.assert_not_called(); self.native.assert_not_called()
        # Retain the failed transaction; use a fresh explicitly owned output for a new request.
        self.controls = self.base/'second-controls'; self.controls.mkdir(mode=0o700)
        self.invoke('prepare'); self.invoke('publish'); self.install_candidate()
        self.runtime.reset_mock(); self.native.reset_mock()
        with self.assertRaisesRegex(o.Refusal, 'runtime-pairing'): self.invoke('verify')
        self.runtime.assert_not_called(); self.native.assert_not_called()
        session = self.authority_now(last_installed=self.session['candidate']['artifact']['id'])
        session['runtime_artifact_id'] = session['candidate']['artifact']['id']
        self.invoke('verify', session)
        self.runtime.assert_called_once_with(session['candidate']['runtime'])

    def test_scope_changes_and_original_baseline_identity_are_not_rebased(self):
        self.invoke('prepare')
        with self.assertRaisesRegex(o.Refusal, 'root-scope-changed'): self.invoke('publish', roots=[])
        with patch.dict(os.environ, {'STALLIONFS_HOME':str(self.store)}):
            with self.assertRaisesRegex(o.Refusal, 'root-scope-changed'): self.invoke('resume')
        old = self.base/'preserved-store'; self.store.rename(old)
        shutil.copytree(old, self.store)
        with self.assertRaisesRegex(o.Refusal, 'root-identity-changed'): self.invoke('publish')
        self.assertFalse((self.controls/'step-0001.json').exists())

    def test_unknown_activity_and_pending_state_do_not_issue_publication(self):
        self.invoke('prepare')
        self.native.side_effect = lambda *a, **k: dict(idle(), uncertainties=[{'unresolved':True}])
        with self.assertRaisesRegex(o.Refusal, 'root-coverage'): self.invoke('publish')
        self.native.side_effect = self.activity
        pending = self.store/'journals'/('.'+'1'*32+'.json.'+'2'*32)
        pending.write_bytes(b'inert unresolved publication'); pending.chmod(0o600)
        with self.assertRaises(o.Refusal): self.invoke('publish')
        self.assertFalse((self.controls/'step-0001.json').exists())

    def test_rollback_requires_positive_unbroken_history_and_no_handoff(self):
        self.invoke('prepare')
        result = self.invoke('rollback')
        self.assertEqual(result['next_action'], 'keep-exact-predecessor')
        for history in (dict(candidate_access='unknown'), dict(continuous_downtime=False)):
            with self.subTest(history=history), self.assertRaisesRegex(o.Refusal, 'rollback-refused'):
                self.invoke('rollback', self.authority_now(**history))
        session = self.authority_now(); session['cooperation']['boot_id'] = 'new-boot'
        with self.assertRaisesRegex(o.Refusal, 'rollback-refused'): self.invoke('rollback',session)
        # Failed attempts remain preserved and invalidate continuity in that transaction.
        self.controls = self.base/'new-window'; self.controls.mkdir(mode=0o700); self.last = None
        self.invoke('prepare')
        self.invoke('publish')
        with self.assertRaisesRegex(o.Refusal, 'rollback-refused'): self.invoke('rollback')
        result = self.invoke('resume')
        self.assertEqual(result['next_action'], 'finder-repair-exact-candidate-at-fixed-path')

    def test_journal_truncation_and_baseline_change_refuse(self):
        self.invoke('prepare'); self.invoke('publish')
        preserved = (self.controls/'step-0001.json').read_bytes()
        (self.controls/'step-0001.json').unlink()
        with self.assertRaisesRegex(o.Refusal, 'journal-history-binding'): self.invoke('resume')
        (self.controls/'step-0001.json').write_bytes(preserved); (self.controls/'step-0001.json').chmod(0o600)
        baseline = json.loads((self.controls/'baseline.json').read_bytes())
        baseline['roots'][1]['physical_identity'] = [99,99]
        (self.controls/'baseline.json').write_bytes(o.json_bytes(baseline))
        with self.assertRaisesRegex(o.Refusal, 'baseline-binding'): self.invoke('resume')

    def test_intent_failure_before_and_after_durable_write_cannot_grant_rollback(self):
        self.invoke('prepare')
        real = o.Retention.write
        def fail_before(retention, name, *args, **kwargs):
            if name == 'step-0001.json': raise OSError('disk full before intent')
            return real(retention,name,*args,**kwargs)
        with patch.object(o.Retention,'write',fail_before), self.assertRaises(OSError): self.invoke('publish')
        self.assertFalse((self.controls/'step-0001.json').exists())
        with self.assertRaisesRegex(o.Refusal,'rollback-refused'): self.invoke('rollback')
        result = self.invoke('resume')
        self.assertEqual(result['candidate_access'],'unknown')
        self.assertEqual(result['next_action'],'finder-repair-exact-candidate-at-fixed-path')
        self.controls = self.base/'after-intent'; self.controls.mkdir(mode=0o700); self.last = None
        self.invoke('prepare')
        def fail_after(retention, name, *args, **kwargs):
            result = real(retention,name,*args,**kwargs)
            if name == 'step-0001.json': raise KeyboardInterrupt('controller stopped after durable intent')
            return result
        with patch.object(o.Retention,'write',fail_after), self.assertRaises(KeyboardInterrupt): self.invoke('publish')
        step = json.loads((self.controls/'step-0001.json').read_bytes())
        self.assertEqual(step['candidate_access'], 'possible')
        # A stale external continuation pin must stop rather than discard the unreported step.
        with self.assertRaisesRegex(o.Refusal, 'journal-history-binding'): self.invoke('rollback')
        session = self.authority_now(previous_step_sha256=o.retained_digest(step))
        with self.assertRaisesRegex(o.Refusal, 'rollback-refused'): self.invoke('rollback',session)
        result = self.invoke('resume',session)
        self.assertEqual(result['next_action'], 'finder-repair-exact-candidate-at-fixed-path')

    def test_partial_intent_is_retained_and_never_skipped(self):
        self.invoke('prepare')
        path = self.controls/'step-0001.json'; path.write_bytes(b'{'); path.chmod(0o600)
        with self.assertRaises(ValueError): self.invoke('resume')
        self.assertEqual(path.read_bytes(),b'{')

    def test_real_intent_write_fsync_readback_and_close_failures_return_no_action(self, faults=None):
        for fault in faults or ('write', 'file-fsync', 'directory-fsync', 'readback', 'close'):
            with self.subTest(fault=fault):
                self.controls = self.base/('controls-'+fault); self.controls.mkdir(mode=0o700)
                self.last = None; self.invoke('prepare')
                state = dict(fd=None, created=False, hits=0)
                real_open, real_write, real_sync, real_close, real_read = os.open, os.write, os.fsync, os.close, o.retained_read
                def opened(name, flags, *args, **kwargs):
                    fd = real_open(name, flags, *args, **kwargs)
                    if name == 'step-0001.json' and flags & os.O_CREAT:
                        state.update(fd=fd, created=True)
                    return fd
                def written(fd, data):
                    if fault == 'write' and fd == state['fd']:
                        state['hits'] += 1
                        return 0
                    return real_write(fd,data)
                def synced(fd):
                    if state['created'] and ((fault == 'file-fsync' and fd == state['fd'])
                            or (fault == 'directory-fsync' and fd != state['fd'])):
                        state['hits'] += 1
                        raise OSError('injected intent durability failure:'+fault)
                    return real_sync(fd)
                def read(path, *args, **kwargs):
                    if fault == 'readback' and Path(path) == self.controls/'step-0001.json':
                        state['hits'] += 1
                        return b'wrong readback'
                    return real_read(path,*args,**kwargs)
                def closed(fd):
                    real_close(fd)
                    if fault == 'close' and fd == state['fd']:
                        state['fd'] = None
                        state['hits'] += 1
                        raise OSError('injected consumed intent close')
                with patch.object(os,'open',side_effect=opened), patch.object(os,'write',side_effect=written), \
                     patch.object(os,'fsync',side_effect=synced), patch.object(os,'close',side_effect=closed), \
                     patch.object(o,'retained_read',side_effect=read), self.assertRaises((OSError,o.Refusal)) as caught:
                    self.invoke('publish')
                self.assertEqual(state['hits'],1, 'Selected fault must be exercised exactly once')
                error = caught.exception
                if fault in ('file-fsync','directory-fsync'):
                    self.assertIs(type(error),OSError)
                    self.assertEqual(str(error),'injected intent durability failure:'+fault)
                else:
                    self.assertIs(type(error),o.Refusal)
                    self.assertEqual(error.code, {'write':'retention-short-write',
                        'readback':'retention-readback','close':'close-failed'}[fault])
                    if fault == 'close':
                        self.assertTrue(any(row['detail']=='injected consumed intent close'
                                            for row in error.cleanup_failures))
                path = self.controls/'step-0001.json'
                self.assertTrue(path.exists())
                if fault == 'write': self.assertEqual(path.read_bytes(),b'')
                else: self.assertEqual(json.loads(path.read_bytes())['candidate_access'],'possible')
                self.assertEqual(o.app_inventory(self.installed),self.session['old']['inventory'])

    def test_failed_final_control_close_does_not_print_manual_action(self):
        import contextlib
        import io
        raw = o.json_bytes(self.session)
        auth = self.base/'session.json'; auth.write_bytes(raw); auth.chmod(0o600)
        close = o.Retention.close
        def uncertain(retention):
            close(retention)
            if retention.path == self.controls: raise OSError('injected final close uncertainty')
        output = io.StringIO()
        args = ['upgrade','--phase','prepare','--candidate-app',str(self.candidate_path),
                '--authorization',str(auth),'--authorization-sha256',hashlib.sha256(raw).hexdigest(),
                '--publisher',o.PUBLISHER_TEAM,'--retain',str(self.controls),'--root',str(self.store)]
        with patch.object(o.Retention,'close',uncertain),contextlib.redirect_stdout(output):
            self.assertEqual(o.main(args),1)
        result = json.loads(output.getvalue())
        self.assertEqual(result['status'],'blocked'); self.assertNotIn('next_action',result)
        self.assertTrue((self.controls/'step-0000.json').exists())

    def test_candidate_signature_and_archive_failure_preserve_apps_and_store(self):
        before = (self.store/'store.json').read_bytes()
        self.signatures.side_effect = o.Refusal('publisher-or-signature-refused')
        with patch.object(o,'observe',side_effect=AssertionError('store read before signature admission')):
            with self.assertRaisesRegex(o.Refusal,'publisher-or-signature-refused'): self.invoke('prepare')
        self.native.assert_not_called(); self.runtime.assert_not_called()
        self.assertEqual((self.store/'store.json').read_bytes(),before)
        self.assertEqual(o.app_inventory(self.installed),self.session['old']['inventory'])
        self.controls = self.base/'archive-controls'; self.controls.mkdir(mode=0o700)
        self.signatures.side_effect = self.signature
        Path(self.session['candidate']['archive']['path']).write_bytes(b'wrong archive')
        with patch.object(o,'observe',side_effect=AssertionError('store read before archive admission')):
            with self.assertRaisesRegex(o.Refusal,'archive-digest'): self.invoke('prepare')
        self.native.assert_not_called(); self.runtime.assert_not_called()

    def test_actual_installed_state_and_missing_runtime_do_not_launch_fallback(self):
        self.assertEqual(o.upgrade_installed_state(self.session),'old')
        self.install_candidate(); self.assertEqual(o.upgrade_installed_state(self.session),'candidate')
        (self.installed/'Contents/extra').write_bytes(b'foreign')
        self.assertEqual(o.upgrade_installed_state(self.session),'foreign')
        shutil.rmtree(self.installed); self.assertEqual(o.upgrade_installed_state(self.session),'absent')
        for state in ('absent','partial','old','candidate'):
            policy = o.upgrade_recovery(self.session,state,[],runtime_available=False)
            self.assertEqual(policy['next_action'],'native-static-exact-candidate-repair-only')
            self.assertFalse(policy['store_access_eligible'])
        for state in ('foreign','unresolved'):
            self.assertEqual(o.upgrade_recovery(self.session,state,[],runtime_available=False)['next_action'], 'stop-preserve-all')
        with self.assertRaisesRegex(o.Refusal, 'fixed-runtime-unavailable'): self.invoke('prepare')
        self.runtime.assert_not_called(); self.native.assert_not_called()

    def test_unknown_last_installed_never_publishes_or_regains_normal_verification(self):
        self.invoke('prepare')
        session = self.authority_now(last_installed=None)
        with self.assertRaisesRegex(o.Refusal,'publication-already-exposed-or-uncertain'):
            self.invoke('publish',session)
        self.assertFalse((self.controls/'step-0001.json').exists())
        result = self.invoke('resume',session)
        self.assertEqual(result['next_action'],'finder-repair-exact-candidate-at-fixed-path')
        self.assertEqual(result['candidate_access'],'unknown')
        self.assertFalse(result['store_access_eligible'])
        self.install_candidate()
        session = self.authority_now(last_installed=None)
        session['runtime_artifact_id'] = session['candidate']['artifact']['id']
        result = self.invoke('verify',session)
        self.assertEqual(result['next_action'],'verify-exact-candidate-software-only')
        self.assertFalse(result['store_access_eligible'])

    def test_historical_candidate_with_actual_old_cannot_restore_unexposed_state(self):
        self.invoke('prepare')
        result = self.invoke('resume',self.authority_now(last_installed=self.session['candidate']['artifact']['id']))
        self.assertEqual(result['candidate_access'],'possible')
        self.assertEqual(result['next_action'],'finder-repair-exact-candidate-at-fixed-path')
        with self.assertRaisesRegex(o.Refusal,'rollback-refused'): self.invoke('rollback')

    def test_terminal_recovery_stop_cannot_be_overwritten_by_phase(self):
        self.invoke('prepare')
        with patch.object(o,'upgrade_recovery',return_value=dict(candidate_access='none',next_action='stop-preserve-all')) as policy:
            with self.assertRaisesRegex(o.Refusal,'history-unresolved'): self.invoke('publish')
        policy.assert_called_once()
        self.assertFalse((self.controls/'step-0001.json').exists())

    def test_unreferenced_attempt_after_controller_death_blocks_rollback_before_intent(self):
        self.invoke('prepare')
        original = o.Retention.__init__; hits = []
        def interrupted(retention, directory):
            if Path(directory).name.startswith('attempt-'):
                hits.append(str(directory))
                raise KeyboardInterrupt('injected death after durable attempt directory')
            return original(retention,directory)
        with patch.object(o.Retention,'__init__',interrupted):
            with self.assertRaisesRegex(KeyboardInterrupt,'death after durable attempt'): self.invoke('publish')
        self.assertEqual(len(hits),1); self.assertTrue(Path(hits[0]).is_dir())
        self.assertFalse((self.controls/'step-0001.json').exists())
        with self.assertRaisesRegex(o.Refusal,'rollback-refused'): self.invoke('rollback')
        result = self.invoke('resume')
        self.assertEqual(result['candidate_access'],'unknown')
        self.assertEqual(result['next_action'],'finder-repair-exact-candidate-at-fixed-path')
        self.assertTrue(Path(hits[0]).is_dir())

    def test_actual_legacy_predecessor_mapping_derives_build_without_changing_mapping(self):
        expected_build = self.session['old'].pop('build')
        original = copy.deepcopy(self.session['old'])
        self.invoke('prepare')
        self.assertEqual(self.session['old'],original)
        request = json.loads((self.controls/'request.json').read_bytes())
        self.assertEqual(request['authority']['old'],original)
        admitted_builds = list(self.controls.glob('attempt-*/installed-build.json'))
        self.assertEqual(len(admitted_builds),1)
        self.assertEqual(json.loads(admitted_builds[0].read_bytes()),
                         dict(artifact_id=original['artifact']['id'],build=expected_build))
        self.invoke('publish'); self.install_candidate()
        session = self.authority_now(last_installed=self.session['candidate']['artifact']['id'])
        session['runtime_artifact_id'] = session['candidate']['artifact']['id']
        result = self.invoke('verify',session)
        self.assertEqual(result['next_action'],'verify-settings-discovery-and-command-link')
        self.assertEqual(o.app_inventory(self.old_path),original['inventory'])

    def test_legacy_build_requires_bound_old_metadata_and_candidate_build_stays_required(self):
        for fault in ('bundle-version','source','malformed-plist'):
            with self.subTest(fault=fault):
                app = self.base/('bad-'+fault+'.app'); shutil.copytree(self.old_path,app)
                release = copy.deepcopy(self.session['old']); release.pop('build')
                if fault == 'source':
                    path = app/o.DESCRIPTOR; metadata = json.loads(path.read_bytes())
                    metadata['source_build_id'] = 'c'*64; path.write_bytes(o.json_bytes(metadata))
                else:
                    path = app/'Contents/Info.plist'
                    if fault == 'malformed-plist': path.write_bytes(b'invalid plist')
                    else:
                        info = plistlib.loads(path.read_bytes()); info['CFBundleVersion'] = '999'
                        path.write_bytes(plistlib.dumps(info))
                release['inventory'] = o.app_inventory(app)
                release['artifact']['id'] = hashlib.sha256(json.dumps(release['inventory'],sort_keys=True,separators=(',',':')).encode()).hexdigest()
                release['artifact']['descriptor_sha256'] = hashlib.sha256((app/o.DESCRIPTOR).read_bytes()).hexdigest()
                release['store_runtime']['descriptor_sha256'] = release['artifact']['descriptor_sha256']
                controls = self.base/('bad-controls-'+fault); controls.mkdir(mode=0o700)
                retained = o.Retention(controls)
                try:
                    with self.assertRaises((o.Refusal,ValueError)):
                        o.admit_upgrade_app(app,release,retained,'old',allow_legacy_build=True)
                finally: retained.close()
        session = copy.deepcopy(self.session); session['candidate'].pop('build')
        raw = o.json_bytes(session)
        with self.assertRaisesRegex(o.Refusal,'release-schema'):
            o.validate_upgrade_authorization(raw,hashlib.sha256(raw).hexdigest(),o.PUBLISHER_TEAM)
        self.runtime.assert_not_called(); self.native.assert_not_called()

    def test_final_inventory_refusal_retains_original_path_stamps_and_classification(self):
        original_state, original_inventory = o.upgrade_installed_state, o.app_inventory
        capture = dict(state_calls=0,in_state=False,hits=0)
        failure = o.Refusal('app-directory-changed','Contents')
        failure.expected_stamp = [1,2,3,4,5,6,7,8,9]
        failure.observed_stamp = [1,2,3,4,5,6,7,8,10]
        def inventory(path):
            if capture['in_state'] and capture['state_calls'] == 2:
                capture['hits'] += 1
                raise failure
            return original_inventory(path)
        def state(session,errors=None):
            capture['state_calls'] += 1; capture['in_state'] = True
            try: return original_state(session,errors)
            finally: capture['in_state'] = False
        with patch.object(o,'app_inventory',side_effect=inventory),patch.object(o,'upgrade_installed_state',side_effect=state):
            with self.assertRaisesRegex(o.Refusal,'upgrade-installed-state-changed') as caught: self.invoke('prepare')
        self.assertEqual(capture['hits'],1); self.assertEqual(capture['state_calls'],2)
        observed = caught.exception.observations
        self.assertEqual(observed['expected_state'],'old'); self.assertEqual(observed['observed_state'],'unresolved')
        self.assertEqual(observed['errors'],[dict(code='app-directory-changed',path='Contents',detail='app-directory-changed',
                         expected_stamp=failure.expected_stamp,observed_stamp=failure.observed_stamp)])
        self.assertEqual(o.diagnostic(caught.exception,'controller')['observations'],observed)
        self.assertFalse((self.controls/'step-0000.json').exists())


class AcquisitionIntegration(unittest.TestCase):
    setUp = Workflow.setUp
    def test_actual_retained_request_precedes_store_reads_and_denominator_survives(self):
        import hashlib
        home=self.base/'home';home.mkdir(mode=0o700)
        store=home/'Library/Application Support/stallionfs';store.mkdir(parents=True,mode=0o700)
        for parent in (home/'Library',home/'Library/Application Support'):parent.chmod(0o700)
        for name in o.COLLECTIONS:(store/name).mkdir(mode=0o700)
        for name,data in (('.lock',b''),('store.json',b'{"format":1,"application":"stallionfs"}')):
            (store/name).write_bytes(data);(store/name).chmod(0o600)
        controls=self.base/'controls';controls.mkdir(mode=0o700)
        external=self.base/'observer.py';external.write_bytes(b'inert external observation fixture');external.chmod(0o600)
        authorization=authority(home)
        payload={o.DESCRIPTOR:b'descriptor',o.RESOURCE_ROLES['observer']:b'observer',
                 o.RESOURCE_ROLES['compatibility']:b'compatibility',o.RESOURCE_ROLES['native']:b'native'}
        for name,key in ((o.DESCRIPTOR,'descriptor_sha256'),(o.RESOURCE_ROLES['compatibility'],'compatibility_sha256'),
                         (o.RESOURCE_ROLES['native'],'native_sha256')):
            authorization['artifact'][key]=hashlib.sha256(payload[name]).hexdigest()
        authorization['artifact']['observer_sha256']=hashlib.sha256(external.read_bytes()).hexdigest()
        authorization['store_runtime']['descriptor_sha256']=authorization['artifact']['descriptor_sha256']
        payload[o.RESOURCE_ROLES['observer']]=external.read_bytes()
        original_read=o.retained_read
        def read(path,*args,**kwargs):
            if str(path).startswith(o.APP+'/'):return payload[str(path)[len(o.APP)+1:]]
            return original_read(path,*args,**kwargs)
        def native(retention,leaf,auth,request):
            self.assertTrue((controls/'request.json').exists())
            self.assertEqual(leaf.read_bytes(),b'native');self.assertEqual(leaf.stat().st_mode&0o777,0o700)
            self.assertNotIn('activity',json.loads((controls/'request.json').read_bytes()))
            self.assertEqual(request['runtime'],auth['store_runtime'])
            self.assertNotEqual(request['runtime'],auth['runtime'])
            return idle()
        original_observe=o.observe
        def observe(request, **kwargs):
            self.assertTrue((controls/'request.json').exists())
            return original_observe(request, **kwargs)
        retention=o.Retention(controls)
        try:
            with patch.object(pwd,'getpwuid',return_value=type('User',(),dict(pw_dir=str(home)))()), \
                patch.dict(os.environ,{},clear=True),patch.object(o,'__file__',str(external)), \
                patch.object(o,'retained_read',side_effect=read),patch.object(o,'actual_runtime',return_value=o.RUNTIME_CONTRACT), \
                patch.object(o,'app_inventory',return_value=authorization['inventory']), \
                patch.object(o,'static_signature',return_value={}),patch.object(o,'acquire_native',side_effect=native), \
                patch.object(o,'observe',side_effect=observe):
                report=o.acquisition('remove',[str(self.base/'missing-explicit')],authorization,retention)
            self.assertEqual(report['exit_code'],1);self.assertFalse(report['maintenance_clearance'])
            retained=json.loads((controls/'request.json').read_bytes())
            self.assertEqual(report['declared_roots'],retained['roots'])
            self.assertEqual(len(report['roots']),2);self.assertEqual(report['roots'][0]['blockers'],[])
            self.assertTrue(report['roots'][1]['blockers'])
            self.assertEqual(json.loads((controls/'observation.json').read_bytes()),report)
        finally:retention.close()

    def test_signature_timeout_retains_uncertain_child_without_signalling(self):
        directory=self.base/'controls';directory.mkdir(mode=0o700);retention=o.Retention(directory)
        self.addCleanup(retention.close)
        from unittest.mock import Mock
        process=Mock(pid=987654321);process.poll.return_value=None
        with patch('subprocess.Popen',return_value=process),patch.object(o.os,'set_blocking'), \
            patch.object(o.time,'monotonic',side_effect=[0,31]):
            with self.assertRaisesRegex(o.Refusal,'signature-helper-lifetime'):
                o.static_signature(self.base/'fixture','anchor apple generic and identifier "fixture"',retention,'signature')
        process.kill.assert_not_called();process.terminate.assert_not_called();process.stdout.close.assert_not_called()
        self.assertFalse(json.loads((directory/'signature.json').read_bytes())['complete'])
        o._UNRESOLVED_TOOLS.remove(process)


class OutputBoundary(unittest.TestCase):
    setUp = Workflow.setUp
    def test_app_or_requested_store_retention_rejected_before_writes(self):
        controls=self.base/'controls';controls.mkdir(mode=0o700);retention=o.Retention(controls)
        self.addCleanup(retention.close)
        fake=type('User',(),dict(pw_dir=str(self.base)))()
        with patch.object(pwd,'getpwuid',return_value=fake),patch.dict(os.environ,{},clear=True):
            with self.assertRaisesRegex(o.Refusal,'overlaps'):
                o.acquisition('remove',[str(controls)],self.authority,retention)
            self.assertEqual(list(controls.iterdir()),[])
            with patch.object(o,'APP',str(controls.parent)):
                with self.assertRaisesRegex(o.Refusal,'overlaps'):
                    o.acquisition('remove',[],self.authority,retention)
            self.assertEqual(list(controls.iterdir()),[])

    def test_oversized_denominator_retained_without_reading_stores(self):
        controls=self.base/'controls';controls.mkdir(mode=0o700);retention=o.Retention(controls)
        self.addCleanup(retention.close)
        fake=type('User',(),dict(pw_dir=str(self.base)))()
        with patch.object(pwd,'getpwuid',return_value=fake),patch.dict(os.environ,{},clear=True), \
             patch.object(o,'observe',side_effect=AssertionError('store read before request limit')):
            with self.assertRaisesRegex(o.Refusal,'request-root-budget'):
                o.acquisition('remove',['/explicit/'+str(i) for i in range(65)],self.authority,retention)
        request=json.loads((controls/'request.json').read_bytes())
        self.assertEqual(len(request['roots']),66)

    def test_app_inventory_closes_each_member(self):
        app=self.base/'fixture.app';app.mkdir(mode=0o755)
        for i in range(300):(app/str(i)).write_bytes(b'x')
        opened=set();peak=[0];realopen=os.open;realclose=os.close
        def track(*args,**kwargs):
            fd=realopen(*args,**kwargs);opened.add(fd);peak[0]=max(peak[0],len(opened));return fd
        def close(fd):opened.discard(fd);return realclose(fd)
        with patch.object(o.os,'open',side_effect=track),patch.object(o.os,'close',side_effect=close):
            self.assertEqual(len(o.app_inventory(app)),300)
        self.assertLess(peak[0],20);self.assertEqual(opened,set())


    def test_full_cli_rejected_output_never_receives_failure_json(self):
        import contextlib
        import io
        controls=self.base/'controls';controls.mkdir(mode=0o700)
        auth=self.base/'authorization.json';auth.write_bytes(b'{}');auth.chmod(0o600)
        fake=type('User',(),dict(pw_dir=str(self.base)))()
        args=['remove','--authorization',str(auth),'--authorization-sha256','a'*64,
              '--publisher',o.PUBLISHER_TEAM,'--retain',str(controls)]
        aliases=[str(controls),str(self.base/'not-present/../controls'),
                 '/system/volumes/data'+str(controls)]
        for literal in aliases:
            output=io.StringIO()
            with patch.object(o,'validate_authorization',return_value=self.authority), \
                 patch.object(pwd,'getpwuid',return_value=fake),patch.dict(os.environ,{},clear=True), \
                 contextlib.redirect_stdout(output):
                self.assertEqual(o.main([*args,'--root',literal]),1)
            self.assertEqual(list(controls.iterdir()),[])
            self.assertIn('overlap',json.loads(output.getvalue())['error']['code'])
        with patch.object(o,'APP',str(self.base)),patch.object(o,'validate_authorization',return_value=self.authority), \
             patch.object(pwd,'getpwuid',return_value=fake),patch.dict(os.environ,{},clear=True), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(o.main(args),1)
        self.assertEqual(list(controls.iterdir()),[])

    def test_main_reports_close_uncertainty_after_attempting_every_descriptor(self):
        import contextlib
        import io
        controls=self.base/'controls';controls.mkdir(mode=0o700)
        auth=self.base/'authorization.json';auth.write_bytes(b'{}');auth.chmod(0o600)
        args=['remove','--authorization',str(auth),'--authorization-sha256','a'*64,
              '--publisher',o.PUBLISHER_TEAM,'--retain',str(controls)]
        realclose=os.close;calls=[]
        def close(fd):
            realclose(fd);calls.append(fd)
            if len(calls)==1:raise OSError('injected close uncertainty')
        output=io.StringIO()
        with patch.object(o,'validate_authorization',return_value=self.authority), \
             patch.object(o,'acquisition',return_value=dict(status='no-known-blockers-at-observation',exit_code=0)), \
             patch.object(o.os,'close',side_effect=close),patch.object(o,'retained_read',return_value=b'{}'), \
             contextlib.redirect_stdout(output):
            self.assertEqual(o.main(args),1)
        result=json.loads(output.getvalue())
        self.assertEqual(result['exit_code'],1);self.assertFalse(result['cleanup_complete'])
        self.assertEqual(result['error']['code'],'retention-close-uncertainty')
        self.assertGreater(len(calls),1)


class CollectorFailures(unittest.TestCase):
    setUp = Workflow.setUp
    def test_verifier_collection_and_stream_close_uncertainty_retained(self):
        from unittest.mock import Mock
        for mode in ('collector','stream-close'):
            directory=self.base/mode;directory.mkdir(mode=0o700);retention=o.Retention(directory)
            process=Mock(pid=987654321);process.poll.return_value=0
            process.stdout.fileno.return_value=123
            if mode=='stream-close':process.stdout.close.side_effect=OSError('close uncertainty')
            try:
                with patch('subprocess.Popen',return_value=process), \
                     patch.object(o.os,'set_blocking',side_effect=OSError('collector uncertainty') if mode=='collector' else None), \
                     patch('select.select',return_value=([process.stdout],[],[])),patch.object(o.os,'read',return_value=b''):
                    with self.assertRaisesRegex(o.Refusal,'signature-helper-lifetime'):
                        o.static_signature(self.base/'fixture','anchor apple generic and identifier "fixture"',retention,'verify')
                receipt=json.loads((directory/'verify.json').read_bytes())
                self.assertEqual(receipt['pid'],process.pid);self.assertFalse(receipt['complete'])
                self.assertFalse(receipt['cleanup_complete']);self.assertIsNotNone(receipt['collector_error'])
            finally:
                if process in o._UNRESOLVED_TOOLS:o._UNRESOLVED_TOOLS.remove(process)
                retention.close()


class BoundNativeConsumer(unittest.TestCase):
    setUp = Workflow.setUp
    def test_raw_native_output_count_digest_and_outcome_are_bound(self):
        import hashlib
        from unittest.mock import Mock
        authorization=authority(self.base)
        native=dict(schema=1,scope='global-kernel-snapshot',complete=True,uncertainties=[],boot_id='boot',
                    started_ns=11,finished_ns=12,mounts=[],processes=[dict(pid=0,ppid=0,uid=0,start_sec=0,start_usec=0,
                        path=None,path_errno=2,stable=True,kernel=True)],sessions=[])
        raw=o.json_bytes(native)
        receipt=dict(schema=1,worker_pid=9,complete=True,reaped=True,returncode=0,outcome='success',
            streams_eof=True,output_durable=True,output_readback=True,directory_bound=True,
            output_bound=True,cleanup_complete=True,io_error=False,close_errors=False,
            output_bytes=len(raw),output_sha256=hashlib.sha256(raw).hexdigest())
        request=dict(acquisition=dict(acquired_ns=10),cooperation=authorization['cooperation'])
        authorization['artifact']['native_sha256']=hashlib.sha256(b'leaf').hexdigest()
        for index,changed in enumerate(({},dict(output_bytes=1),dict(output_sha256='0'*64),
                                       dict(returncode=1),dict(outcome='error'),dict(output_readback=False))):
            directory=self.base/str(index);directory.mkdir(mode=0o700);retention=o.Retention(directory)
            leaf=directory/'leaf';leaf.write_bytes(b'leaf');leaf.chmod(0o700)
            process=Mock(pid=8);process.wait.return_value=0
            def launch(*args,**kwargs):
                for name,data in (('native.json',raw),('native-completion.json',o.json_bytes({**receipt,**changed}))):
                    path=directory/'native'/name;path.write_bytes(data);path.chmod(0o600)
                return process
            try:
                with patch.object(o,'static_signature',return_value={}),patch('subprocess.Popen',side_effect=launch):
                    if changed:
                        with self.assertRaises(o.Refusal):o.acquire_native(retention,leaf,authorization,request)
                    else:self.assertEqual(o.acquire_native(retention,leaf,authorization,request)['uncertainties'],[])
            finally:retention.close()

    def test_acquired_store_runtime_matches_exact_dormant_pending_request(self):
        pending_spec=importlib.util.spec_from_file_location('pending_fixture',SOURCE/'tests/test_maintenance_observer.py')
        module=importlib.util.module_from_spec(pending_spec);pending_spec.loader.exec_module(module)
        fixture=module.Inert(methodName='test_O1_empty_actual_store');fixture.setUp()
        try:
            fields,record,journal,stage=fixture.creation()
            authorization=authority(fixture.base);authorization['store_runtime']=fields['runtime']
            home=fixture.base
            (home/'Library/Application Support').mkdir(parents=True,mode=0o700)
            (home/'Library').chmod(0o700)
            fake=type('User',(),dict(pw_dir=str(home)))()
            with patch.object(pwd,'getpwuid',return_value=fake),patch.dict(os.environ,{},clear=True):
                request=o.original_request('reinstall',[str(fixture.root)],authorization)
            request['activity']=idle()
            report=o.observe(request)
            entry=next(row for root in report['roots'] for row in root['entries'] if row.get('operation')=='native-create')
            self.assertTrue(entry['runtime_matches']);self.assertEqual(entry['status'],'pending')
            self.assertTrue(entry['blocking']);self.assertFalse(report['maintenance_clearance'])
        finally:fixture.doCleanups()


class PopulatedUpgrade(Upgrade):
    """Real parser sources and controls; extension loading/hosting identity are inert doubles."""
    volume_uuid = '12345678-1234-1234-1234-123456789abc'
    native_workspace = '1'*32
    extension_member = Path('Contents/Extensions/StallionFS.appex/Contents/Info.plist')
    qualified_git_input = '9b9401eaea9d2f2b3e88c8c87509b52414b5522016c505718c050cd562725700'

    def release(self, app, source, observer, predecessors=None, **fixture):
        import importlib.machinery
        result = super().release(app, source, observer, predecessors, **fixture)
        package = app/VALIDATOR_PACKAGE
        package.mkdir(parents=True)
        sources = {}
        if source == 'a':
            self.assertEqual(set(o.VALIDATOR_SOURCES), set(PREDECESSOR_VALIDATOR_SHA256))
        for name in o.VALIDATOR_SOURCES:
            path = (PREDECESSOR_FIXTURES/(name+'.py.txt')
                    if source == 'a' and name in PREDECESSOR_FROZEN_SOURCES
                    else SOURCE/'stallionfs'/(name+'.py'))
            sources[name] = path.read_bytes()
            if source == 'a':
                self.assertEqual(hashlib.sha256(sources[name]).hexdigest(),
                                 PREDECESSOR_VALIDATOR_SHA256[name], name)
        # Check every historical source before copying or loading any of the closure.
        for name, data in sources.items():
            (package/(name+'.py')).write_bytes(data)
        if source == 'b':
            history = SOURCE/'stallionfs/_maintenance_history.py'
            if history.is_file():
                (package/history.name).write_bytes(history.read_bytes())
        for name in ('_scan', '_image'):
            (package/(name+importlib.machinery.EXTENSION_SUFFIXES[0])).write_bytes(b'inert extension input')
        result['inventory'] = o.app_inventory(app)
        result['artifact']['id'] = hashlib.sha256(json.dumps(result['inventory'],sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return result

    def setUp(self):
        self.enterContext(fresh_stallionfs_namespace())
        super().setUp()
        self.hosting_calls = []
        self.validators.side_effect = self.loaded
        def attachments(retention,request):
            data=plistlib.dumps({'images':[]})
            receipt=dict(argv=['/usr/bin/hdiutil','info','-plist'],complete=True,cleanup_complete=True,
                reaped=True,streams_eof=True,returncode=0,collector_error=None,started_ns=request['acquisition']['acquired_ns'],
                finished_ns=request['acquisition']['acquired_ns']+1,output_bytes=len(data),output_sha256=hashlib.sha256(data).hexdigest())
            return o.attachment_inventory(data,receipt,request)
        self.attachments=self.stack.enter_context(patch.object(o,'acquire_attachments',side_effect=attachments))

    @__import__('contextlib').contextmanager
    def loaded(self, release):
        real_spec = importlib.util.spec_from_file_location
        owner = self
        class InertExtension:
            def create_module(self, spec): return None
            def exec_module(self, module):
                module.__file__ = module.__spec__.origin
                if module.__name__.endswith('._scan'):
                    module._private_directory = lambda *args: (_ for _ in ()).throw(AssertionError('native directory action'))
                    def hosting(fd):
                        owner.hosting_calls.append(fd)
                        return dict(volume_uuid=owner.volume_uuid,file_id=os.fstat(fd).st_ino)
                    module.hosting_identity = hosting
        def spec(name, location, *args, **kwargs):
            if name in ('stallionfs._scan','stallionfs._image'):
                return importlib.util.spec_from_loader(name,InertExtension(),origin=str(location))
            return real_spec(name,location,*args,**kwargs)
        site = str(self.installed/'Contents/Resources/Runtime/CLI/lib/python3.13/site-packages')
        with patch.dict(o.RUNTIME_CONTRACT, {'site_packages':site}), patch.object(importlib.util,'spec_from_file_location',side_effect=spec):
            with INSTALLED_VALIDATORS(release) as validators:
                yield validators

    def save(self, path, value):
        path.write_bytes(o.json_bytes(dict(format=1, **value))); path.chmod(0o600)

    def ident(self, path): return o.pair(path.stat())

    def lifecycle(self, path, payload):
        self.save(self.store/'lifecycle'/(path.name+'.json'),dict(id=path.name,generation='f'*32,
            status='open',enrolled=False,object=self.ident(path),payload=self.ident(payload)))

    def ordinary(self, backend):
        spec = dict(source='/inert/source',commit='6'*40,origin='/inert/origin',key='inert',command=[],
                    system='Darwin',release='inert',machine='arm64')
        if backend == 'image': spec.update(backend='image',capacity_gib=1)
        seed = hashlib.sha256(json.dumps(dict(format=1,**spec),sort_keys=True).encode()).hexdigest()
        spath = self.store/'seeds'/seed; spath.mkdir(mode=0o700)
        self.save(spath/'meta.json',dict(id=seed,created=123.0,**spec))
        workspace = ('a' if backend == 'folder' else 'b')*32
        path = self.store/'workspaces'/workspace; path.mkdir(mode=0o700)
        meta = dict(id=workspace,seed=seed,name='',branch='stallionfs/'+workspace,commit=spec['commit'],created=124.0)
        for directory in (spath,path):
            if backend == 'folder':
                payload = directory/'repo'; payload.mkdir(mode=0o755)
                (payload/'payload.txt').write_bytes(b'preserved contents\n'); (payload/'payload.txt').chmod(0o640)
            else:
                payload = directory/'workspace.sparseimage'; payload.write_bytes(b'opaque image payload\x00'); payload.chmod(0o600)
        if backend == 'image':
            meta.update(backend='image',capacity_gib=1); (path/'volume').mkdir(mode=0o700)
            self.save(path/'ready.json',dict(id=workspace))
        self.save(path/'meta.json',meta); self.lifecycle(path,path/('repo' if backend == 'folder' else 'workspace.sparseimage'))
        return path, seed

    def native_object(self, seed, *, workspace=native_workspace, transaction='2'*32, modern=True,
                      stage=None, stage_authority=None, discovery_fault=None, budget=None):
        path = self.store/'workspaces'/workspace; path.mkdir(mode=0o700)
        (path/'volume').mkdir(mode=0o700)
        image = path/'image.sfs'; image.write_bytes(b'opaque native contents\x00preserved'); image.chmod(0o600)
        anchor = dict(generation=2,root_digest='4'*64,committed_end=16384)
        uuid = '5'*32 if workspace == self.native_workspace else hashlib.sha256(workspace.encode()).hexdigest()[:32]
        target = dict(component='image.sfs',parent=[1,2],object=self.ident(path),file=self.ident(image),uuid=uuid,anchor=anchor)
        if stage is not None:
            target['parent'] = self.ident(stage)
        receipt = dict(status=0,uuid=target['uuid'],device=target['file'][0],inode=target['file'][1],
            poisoned=False,transaction_active=False,phase=0,system_errno=0,coverage=0,incomplete_reason=0,
            limit_reason=0,fence_attempted=0,fence_succeeded=0,physical_end=16384,**anchor)
        budget_keys = ('raw_cells','metadata_read_bytes','metadata_hash_bytes','checks','auxiliary_bytes','auxiliary_io_bytes')
        result = dict(identity=dict(file=target['file'],uuid=target['uuid']),anchor=anchor,candidate_complete=True,
            import_committed=True,verified=True,creation_disposition='known_created',outcome='candidate-created',ok=True,
            creation_attempted=True,reason='none',error_code=0,local_error=0,descriptor_close_error=0,
            failed_record=(1<<64)-1,observed_file=target['file'],resources=dict(entries=1,scratch_bytes=4096,
            xattr_memory_high_water=0,policy='finite-traversal-v2',budget={k:4096 for k in budget_keys}),
            budget_explicit=False,budget_saturated=False,parent_steps=0,abort=None,failure_path_error=0,
            xattr_names_scratch_high_water=0,failure_path=None)
        for key in ('creation','original','commit','verify','close','reopen','reopen_close'): result[key]=dict(receipt)
        result['creation']['generation']=1; result['commit'].update(fence_attempted=3,fence_succeeded=3);result['verify']['coverage']=1
        origin = dict(id=path.name,seed=seed,transaction=transaction,name='',branch='stallionfs/'+path.name,commit='6'*40,
            created=123.5,backend='native-image',ownership='store-created',state='candidate',capacity_gib=1,
            native_image=target,creation_proof='native-create.json')
        created = dict(operation='native-create',id=path.name,transaction=origin['transaction'],seed=seed,
                       native_image=target,import_contract='prepared-tree-v1',result=result)
        release = self.session['old'] if stage is None else stage_authority
        with self.loaded(release) as validators:
            from stallionfs import _native_create_recovery as recovery, _native, _native_interval as interval
            if stage is not None:
                created['writer'] = self.completed_create_writer(
                    origin, stage, release['store_runtime'], discovery_fault=discovery_fault,
                    budget=(budget if budget is not None else
                            PREDECESSOR_CREATE_BUDGET if release['artifact']['id'] == self.session['old']['artifact']['id']
                            else CANDIDATE_CREATE_BUDGET))
                declared = created['writer']['spec']['budget']
                result['budget_explicit'] = 'explicit' in declared
                if result['budget_explicit']:
                    result['resources']['budget'] = copy.deepcopy(declared['explicit'])
            metadata = dict(recovery.installed_metadata(origin,self.ident(path.parent),'production',str(_native.HOST)),state='installed')
            live = validators.binding.historical_target(path,metadata)
            guard = dict(receipt,core_consumed=True,parent_close_errno=0)
            proof = dict(operation='native-install',id=path.name,transaction=origin['transaction'],target=metadata['native_image'],
                complete=True,guard=guard,previous_installation=dict(metadata=dict(metadata,state='installed-unconfirmed'),
                first_mount_attempted=False,rename_attempted=True),first_mount_attempted=True,
                first_use=dict(accepted=True,operation='7'*32,write_probe=dict(complete=True,path=str(path/'volume/repo'/('.stallionfs-write-'+'9'*32)))))
            self.save(path/'meta.json',metadata);self.save(path/'native-create.json',created);self.save(path/'native-install.json',proof)
            operations=path/'native-operations';operations.mkdir(mode=0o700)
            mount=dict(path=str(path/'volume'),filesystem='stallionfs',owner=os.getuid(),flags=0,fsid=[11,22],readonly=False,ignore_ownership=False)
            token=interval.token('7'*32,path,metadata,live,mount)
            for name,action,labels,argv in (('7'*32,'native-mount',('verify-package','discover','mount'),
                    (_native.package_argv(_native.HOST),[str(_native.HOST),'--discover-json'],['/sbin/mount','-F','-t','stallionfs',str(path),str(path/'volume')])),
                    ('8'*32,'native-unmount',('unmount',),(['/sbin/umount',str(path/'volume')],))):
                directory=operations/name;directory.mkdir(mode=0o700);helpers=[]
                for index,(label,arguments) in enumerate(zip(labels,argv)):
                    output=directory/(str(index).zfill(2)+'-'+label);output.mkdir(mode=0o700)
                    for stream in ('stdout','stderr'):(output/stream).touch(mode=0o600)
                    helpers.append(dict(label=label,argv=arguments,child_pending=False,pid=123,reaped=True,returncode=0,
                        outcome='success',stdout=str(output/'stdout'),stderr=str(output/'stderr')))
                record=dict(operation=action,workspace=path.name,id=name,target=live,outcome='complete',child_pending=False,
                    helpers=helpers,previous_unresolved=None,current_guard=guard,lifecycle_version=1,ordinary_interval=token)
                if action=='native-mount':record.update(mount_attempted=True,observed_mount=mount,interval_seed=interval.seed(name,path,live),write_probe=proof['first_use']['write_probe'])
                else:record.update(before_mount=mount,observed_mount=None)
                if modern and action=='native-mount':
                    activation=dict(version=1,operation=name,action=action,transaction=origin['transaction'],workspace=path.name,
                        nonce='d'*32,parent=live['parent'],file=live['file'],uuid=live['uuid'],physical_end=16384,**anchor)
                    record['activation_protocol']=1
                    helpers[-1].update(activation_version=1,activation=activation,
                        argv=validators.activation.argv(activation,'stallionfs',path))
                    attempt=directory/('activation-'+activation['nonce']);attempt.mkdir(mode=0o700)
                    for control in ('gate','lease','claim'):(attempt/control).touch(mode=0o600)
                    (attempt/'request').write_bytes(validators.activation.encode(activation));(attempt/'request').chmod(0o600)
                self.save(directory/'record.json',record)
            self.save(path/'native-mount.json',dict(state='absent',target=live,operation='8'*32,current_guard=guard,lifecycle_version=1,ordinary_interval=token))
            binding_path=path/'native-binding.json';binding_path.touch(mode=0o600)
            binding=dict(schema=1,epoch='9'*32,authority='installation',workspace=path.name,transaction=origin['transaction'],
                historical=validators.binding.fingerprint(origin,created,proof),origin_target=metadata['native_image'],
                stable=dict(volume_uuid=self.volume_uuid,collection=path.parent.stat().st_ino,object=path.stat().st_ino,file=image.stat().st_ino),
                admitted_target=live,anchor=anchor,guard=guard,complete=True,publication_file_id=binding_path.stat().st_ino)
            self.save(binding_path,binding)
        self.lifecycle(path,image)
        return path

    def snapshot(self, root):
        return {str(path.relative_to(root)): (o.stamp(path.stat()),
                hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)
                for path in (root, *root.rglob('*'))}

    def test_store_snapshot_detects_descendant_ctime_change(self):
        from types import SimpleNamespace

        payload = self.store/'workspaces'/'payload.txt'
        payload.write_bytes(b'inert descendant')
        before = self.snapshot(self.store)

        class CtimeChangedPath(type(self.store)):
            def stat(self, *, follow_symlinks=True):
                info = super().stat(follow_symlinks=follow_symlinks)
                if self != payload:
                    return info
                fields = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                fields['st_ctime_ns'] += 1
                return SimpleNamespace(**fields)

        after = self.snapshot(CtimeChangedPath(self.store))

        self.assertEqual(after.keys(), before.keys())
        name = str(payload.relative_to(self.store))
        self.assertEqual([key for key in after if after[key] != before[key]], [name])
        self.assertEqual(after[name][1], before[name][1])

    def same_artifact_authority(self):
        release = self.session['candidate']
        result = authority(self.home)
        for key in ('artifact', 'archive', 'inventory', 'store_runtime'):
            result[key] = copy.deepcopy(release[key])
        artifact = result['artifact']['id']
        result.update(last_installed=artifact, executable_history=[artifact],
                      store_history=dict(runtime=artifact, mutation='known-same-artifact'))
        return result

    def folder_with_locks(self):
        folder, seed = self.ordinary('folder')
        (self.store/'locks'/('seed-'+seed)).touch(mode=0o600, exist_ok=False)
        self.create_workspace_locks(folder.name)
        return folder, seed

    def create_workspace_locks(self, workspace):
        for prefix in ('use-', 'workspace-'):
            (self.store/'locks'/(prefix+workspace)).touch(mode=0o600, exist_ok=False)

    def existing_native_store(self):
        folder, seed = self.folder_with_locks()
        self.create_workspace_locks(self.native_workspace)
        return folder, self.native_object(seed)

    def completed_create_writer(self, origin, stage, runtime, *, discovery_fault=None, budget=None):
        from runpy import run_path
        from stallionfs import _bundle, _native, _native_create_git as git
        from stallionfs import _native_create_authority as authority, _native_create_request as request

        # Load the existing inert builder against this test's exact package namespace.
        packet = run_path(str(SOURCE/'tests/native_writer_fixture.py'))['writer'](origin, stage, budget=budget)
        spec = packet['spec']
        locks = self.store/'locks'
        workspace, seed = origin['id'], origin['seed']
        lease = locks/('use-'+workspace)
        spec.update(install=True, runtime=runtime, store_lock=self.ident(self.store/'.lock'),
                    workspace_lock=self.ident(locks/('workspace-'+workspace)), seed_lock=self.ident(locks/('seed-'+seed)),
                    seed_identity=self.ident(self.store/'seeds'/seed))
        retired_input = stage/'input'
        repo = retired_input/'repo'
        (repo/'.git').mkdir(parents=True, mode=0o700)
        (repo/'.git/config').write_bytes(b'[core]\n\trepositoryformatversion = 0\n')
        spec['input_identity'] = self.ident(retired_input)
        actor_input = git.bindings(repo)
        shutil.rmtree(retired_input)
        spec['lease']['file'] = self.ident(lease)
        generation = request.generation(None, workspace, origin['transaction'])
        self.assertEqual(spec['lease']['generation'], generation)
        lease.write_bytes((generation+'\n').encode())
        self.assertEqual(self.ident(lease), spec['lease']['file'])

        def streams(row, stdout=b'', stderr=b''):
            Path(row['stdout']).parent.mkdir(mode=0o700)
            for key, data in (('stdout', stdout), ('stderr', stderr)):
                path = Path(row[key])
                path.touch(mode=0o600)
                path.write_bytes(data)
            row['output_bytes'] = len(stdout) + len(stderr)

        app = _native.HOST.parents[2]
        executable = str(app/_bundle.RELATIVE_PATHS['git'])
        (stage/'actors').mkdir(mode=0o700)
        environment = stage/'actors/environment'
        environment.mkdir(mode=0o700)
        for name in ('home', 'xdg', 'tmp', 'inspect'):
            (environment/name).mkdir(mode=0o700)
        (environment/'empty-config').touch(mode=0o600)
        outputs = [(b'core.repositoryformatversion\n0\0', b''), (b'HEAD\n', b''),
                   ((origin['commit']+'\n').encode(), b''), (b'', b''),
                   (b'', f"Switched to a new branch '{spec['branch']}'\n".encode())]
        for actor, (stdout, stderr) in zip(packet['actors'], outputs, strict=True):
            actor.update(input=actor_input, runtime=runtime, executable=dict(path=executable, sha256=runtime['executable_sha256']))
            actor['argv'][0] = executable
            streams(actor, stdout, stderr)

        discovery = stage/'discovery'
        discovery.mkdir(mode=0o700)
        profile = _native.PROFILES[spec['profile']]
        module_path = app/self.extension_member.parents[1]
        info = plistlib.loads((self.installed/self.extension_member).read_bytes())
        module = dict(bundle_id=profile['bundle'], signing_identifier=profile['bundle'], short_name=profile['type'],
                      url=str(module_path), enabled=True, signature_status=0, team_identifier=_bundle.PUBLISHER_TEAM,
                      access_policy='contextual-writes', version=info['CFBundleVersion'],
                      minimum_os=info['LSMinimumSystemVersion'])
        other = dict(module, bundle_id='com.example.other', signing_identifier='com.example.other',
                     url='/inert/Other.appex', enabled=False, short_name='other')
        inventory = dict(protocol=1, ok=True, modules=[module, other])
        if discovery_fault == 'empty-inventory':
            inventory['modules'] = []
        elif discovery_fault == 'wrong-module-path':
            module['url'] = '/Other.app/Contents/Extensions/StallionFS.appex'
        elif discovery_fault == 'missing-minimum-os':
            del module['minimum_os']
        elif discovery_fault == 'mismatched-minimum-os':
            module['minimum_os'] = '27.0'
        elif discovery_fault == 'mismatched-version':
            module['version'] = '2'
        elif discovery_fault == 'unrelated-module-field-type':
            other['short_name'] = 7
        elif discovery_fault == 'boolean-protocol':
            inventory['protocol'] = True
        elif discovery_fault == 'float-protocol':
            inventory['protocol'] = 1.0
        verify, = packet['preflight']['helpers']
        discover = dict(verify, label='discover', argv=[spec['host'], '--discover-json'],
                        stdout=str(discovery/'01-discover/stdout'), stderr=str(discovery/'01-discover/stderr'))
        stdout = o.json_bytes(inventory)
        stderr = b''
        if discovery_fault in ('stdout-at-limit', 'oversized-stdout'):
            # JSON whitespace makes the two stream sizes differ by a single byte.
            limit = _native.DISCOVERY_BYTES + (discovery_fault == 'oversized-stdout')
            stdout += b' ' * (limit - len(stdout))
            stderr = b'inert diagnostic\n'
        streams(verify)
        streams(discover, stdout, stderr)
        marker = request.marker(dict(spec, operation='native-create', final=str(self.store/'workspaces'/workspace),
                                     candidate=str(stage/'owned'), spec_digest=request.digest(spec)))
        for name, value in (('create-spec.json', spec), ('native-create', marker)):
            member = stage/name
            member.touch(mode=0o600)
            member.write_bytes(request.encoded(value))
        record = dict(marker, helpers=[verify, discover], discovery=inventory, child_pending=False,
                      creation_attempted=False, outcome='preparing', actors=[], phase='preflight',
                      native_image=dict(component='image.sfs', file=None, uuid=None, anchor=None))
        self.save(discovery/'record.json', record)
        return authority.packet(spec, dict(record, actors=packet['actors']))

    def extension_info(self, version, minimum_os):
        return plistlib.dumps(dict(CFBundleIdentifier='com.alvinhhh.stallionfs.module', CFBundleVersion=version,
                                  LSMinimumSystemVersion=minimum_os, EXAppExtensionAttributes=dict(FSShortName='stallionfs'),
                                  StallionFSAccessPolicy='contextual-writes'))

    def completed_create_store(self, *, stage_authority=None, discovery_fault=None, budget=None):
        if stage_authority is None:
            self.candidate_path = self.base/'Create.app'
            self.session['candidate'] = self.release(
                self.candidate_path, 'c', self.controller.read_bytes(), extension_info=self.extension_info('9', '27.1'),
                git_input_inventory=self.qualified_git_input)
            self.install_candidate()
            stage_authority = self.same_artifact_authority()
        _, seed = self.folder_with_locks()
        native, stage = self.add_completed_create(seed, stage_authority, discovery_fault=discovery_fault, budget=budget)
        return native, stage, stage_authority

    def add_completed_create(self, seed, stage_authority, *, workspace=native_workspace,
                             transaction='2'*32, discovery_fault=None, budget=None):
        stage = self.store/'staging'/('native-create-'+transaction)
        stage.mkdir(mode=0o700)
        self.create_workspace_locks(workspace)
        native = self.native_object(seed, workspace=workspace, transaction=transaction, stage=stage,
                                    stage_authority=stage_authority, discovery_fault=discovery_fault, budget=budget)
        return native, stage

    def observe_same_artifact(self, operation, authorized, *, explicit=True, activity=None):
        return self.observe_maintenance(operation, authorized, explicit=explicit, activity=activity)

    def observe_maintenance(self, operation, authorized, *, explicit=True, activity=None,
                            retain_result=False, controls=None, roots=None):
        if controls is None:
            controls = Path(tempfile.mkdtemp(prefix='maintenance-', dir=self.base))
        authorization = self.base/(controls.name+'.json')
        raw = o.json_bytes(authorized)
        authorization.write_bytes(raw)
        authorization.chmod(0o600)
        leaf = controls/'stallionfs-maintenance'
        directory = controls/'native'

        def launch(argv, **kwargs):
            self.assertEqual(argv, [str(leaf), 'retain', str(directory)])
            self.assertEqual(leaf.read_bytes(), b'inert native leaf')
            self.assertEqual(leaf.stat().st_mode & 0o777, 0o700)
            retained = json.loads((controls/'request.json').read_bytes())
            self.assertNotIn('activity', retained)
            acquired_ns = retained['acquisition']['acquired_ns']
            kernel = dict(pid=0, ppid=0, uid=0, start_sec=0, start_usec=0,
                          path=None, path_errno=2, stable=True, kernel=True)
            native = dict(schema=1, scope='global-kernel-snapshot', complete=True, uncertainties=[],
                          boot_id=authorized['cooperation']['boot_id'], started_ns=acquired_ns,
                          finished_ns=acquired_ns+1, mounts=[], processes=[kernel], sessions=[])
            if activity == 'mounted':
                native['mounts'].append(dict(source=str(self.store/'workspaces'/('1'*32)),
                                             target=str(self.store/'workspaces'/('1'*32)/'volume'),
                                             type='stallionfs'))
            elif activity == 'unattributed':
                native['processes'].append(dict(pid=12345, ppid=1, uid=os.getuid(), start_sec=1,
                                                start_usec=0, path=None, path_errno=13, stable=True))
            data = o.json_bytes(native)
            receipt = dict(schema=1, worker_pid=12347, complete=True, reaped=True, returncode=0,
                           outcome='success', streams_eof=True, output_durable=True, output_readback=True,
                           directory_bound=True, output_bound=True, cleanup_complete=True,
                           io_error=False, close_errors=False, output_bytes=len(data),
                           output_sha256=hashlib.sha256(data).hexdigest())
            for name, contents in (('native.json', data), ('native-completion.json', o.json_bytes(receipt))):
                path = directory/name
                path.write_bytes(contents)
                path.chmod(0o600)
            process = Mock(pid=12346)
            process.wait.return_value = 0
            return process

        args = [operation, '--authorization', str(authorization), '--authorization-sha256',
                hashlib.sha256(raw).hexdigest(), '--publisher', o.PUBLISHER_TEAM, '--retain', str(controls)]
        if explicit:
            for root in [str(self.store)] if roots is None else roots:
                args += ['--root', root]
        before = self.snapshot(self.store)
        output = io.StringIO()
        with patch.object(o, 'acquire_native', ACQUIRE_NATIVE), patch('subprocess.Popen', side_effect=launch), \
                redirect_stdout(output):
            exit_code = o.main(args)
        self.assertEqual(self.snapshot(self.store), before)
        result = json.loads(output.getvalue())
        self.assertEqual(result['exit_code'], exit_code)
        if retain_result and exit_code == 0:
            self.retain_cli_stdout(controls, 'result.json', output)
        self.assertFalse(result['maintenance_clearance'])
        self.assertFalse(result.get('store_access_eligible', False))
        self.assertNotIn('next_action', result)
        report_path = controls/'observation.json'
        report = json.loads(report_path.read_bytes()) if report_path.exists() else None
        if report is not None:
            self.assertEqual(result['status'], report['status'])
            self.assertEqual(exit_code, report['exit_code'])
            self.assertFalse(report['maintenance_clearance'])
            if authorized.get('schema') != 3:
                self.assertFalse(report['software_plan']['store_access_eligible'])
            self.assertNotIn('next_action', report)
        return result, report, controls

    def test_same_artifact_remove_and_post_restore_recognize_retained_native_workspace(self):
        folder, native = self.existing_native_store()
        self.install_candidate()
        authorized = self.same_artifact_authority()
        default = self.home/'Library/Application Support/stallionfs'
        roots = [dict(literal=str(default), reason='default'), dict(literal=str(self.store), reason='explicit')]
        for operation in ('remove', 'restore', 'reinstall'):
            with self.subTest(operation=operation):
                if operation != 'remove':
                    saved_app = self.base/(operation+'-previous.app')
                    self.installed.rename(saved_app)
                    self.assertFalse(self.installed.exists())
                    shutil.copytree(saved_app, self.installed)
                result, report, controls = self.observe_same_artifact(operation, authorized)
                self.assertEqual(result['exit_code'], 0, (result, report))
                self.assertEqual(result['status'], 'no-known-blockers-at-observation')
                self.assertEqual(result['retained'], str(controls))
                self.assertTrue(result['cleanup_complete'])
                self.assertEqual(result['cleanup_failures'], [])
                self.assertTrue(report['cleanup_complete'])
                self.assertEqual(report['cleanup_failures'], [])
                self.assertTrue(report['complete'])
                self.assertTrue(report['declaration_complete'])
                self.assertEqual(report['blockers'], [])
                self.assertEqual(report['operation'], operation)
                self.assertEqual(report['old'], authorized['artifact'])
                self.assertEqual(report['archives'], authorized['archive'])
                self.assertEqual(report['runtime'], authorized['store_runtime'])
                self.assertEqual(report['declared_roots'], roots)
                missing, store = report['roots']
                self.assertEqual([missing['input'], store['input']], roots)
                self.assertEqual(missing['status'], 'absent-default')
                self.assertEqual(missing['blockers'], [])
                self.assertFalse(default.exists())
                self.assertEqual(store['physical_identity'], self.ident(self.store))
                self.assertEqual(store['blockers'], [])
                self.assertEqual(store['omitted'], [])
                self.assertEqual(set(store['coverage']), set(o.COLLECTIONS)|{'.lock', 'store.json', 'cleanup.json:absent'})
                entries = {row['path']: row for row in store['entries']}
                self.assertEqual(entries[str(folder)]['status'], 'recognized-offline-folder')
                for lock in (self.store/'locks').iterdir():
                    self.assertEqual(entries[str(lock)]['status'], 'idle-at-observation')
                retained_native = entries[str(native)]
                self.assertEqual(retained_native['status'], 'recognized-offline-native')
                self.assertFalse(retained_native['blocking'])
                self.assertNotIn('next_action', retained_native)
                self.assertEqual(retained_native['identity'], self.ident(native))
                self.assertEqual(retained_native['payload_identity'], self.ident(native/'image.sfs'))
                for name in ('meta.json', 'native-binding.json', 'native-mount.json',
                             'native-operations/'+('8'*32)+'/record.json'):
                    path = native/name
                    self.assertEqual(retained_native['control_hashes'][str(path.relative_to(self.store))],
                                     hashlib.sha256(path.read_bytes()).hexdigest())
                raw = (controls/'request.json').read_bytes()
                request = json.loads(raw)
                self.assertEqual(request['roots'], roots)
                self.assertEqual(report['original_request_sha256'], hashlib.sha256(raw).hexdigest())
                self.assertEqual(json.loads((controls/'authorization.json').read_bytes()), authorized)
                activity = json.loads((controls/'activity.json').read_bytes())
                self.assertEqual(report['activity'], activity)
                self.assertEqual(report['request_binding'], o.digest(dict(request, activity=activity)))
                self.assertEqual(activity['native_sha256'], o.digest(json.loads((controls/report['native_evidence']).read_bytes())))
                self.assertTrue(json.loads((controls/'native-launch.json').read_bytes())['reaped'])
        self.assertGreaterEqual(self.validators.call_count, 2)

    def test_same_artifact_remove_recognizes_completed_create_stage(self):
        native, stage, authorized = self.completed_create_store(discovery_fault='stdout-at-limit')
        inventory = self.assert_completed_create_discovery_streams(native, 1024 * 1024)
        self.assertIs(type(inventory['protocol']), int)
        self.assertEqual(inventory['protocol'], 1)
        module, other = inventory['modules']
        self.assertEqual((module['version'], module['minimum_os']), ('9', '27.1'))
        self.assertEqual(other['bundle_id'], 'com.example.other')
        self.assertIs(other['enabled'], False)
        result, report, controls = self.observe_same_artifact('remove', authorized)
        self.assertEqual(result['exit_code'], 0, (result, report))
        self.assertEqual(result['status'], 'no-known-blockers-at-observation')
        self.assertTrue(report['complete'])
        self.assertEqual(report['blockers'], [])
        store = report['roots'][-1]
        self.assertEqual(store['blockers'], [])
        self.assertEqual(store['omitted'], [])
        entries = {row['path']: row for row in store['entries']}
        self.assertEqual(entries[str(native)]['status'], 'recognized-offline-native')
        expected_stage = dict(path=str(stage), status='recognized-completed-create',
                              blocking=False, workspace=native.name, identity=self.ident(stage))
        self.assertEqual(entries[str(stage)], expected_stage)
        for member in (native/'native-create.json', native/'native-mount.json'):
            self.assertEqual(entries[str(native)]['control_hashes'][str(member.relative_to(self.store))],
                             hashlib.sha256(member.read_bytes()).hexdigest())
        self.assertEqual(result['retained'], str(controls))
        self.assertTrue((controls/report['native_evidence']).is_file())

    def test_same_artifact_remove_blocks_invalid_completed_create_stage(self):
        native, stage, authorized = self.completed_create_store()
        lease = self.store/'locks'/('use-'+native.name)
        archive = stage/'discovery/record.json'
        stream = stage/'actors/02-head/stdout'
        cases = (
            ('input', 'creation-stage-layout'), ('sidecar', 'creation-stage-layout'),
            ('stream', 'creation-stage-layout'), ('length', 'creation-stage-log-length'),
            ('lease', 'creation-stage-lease'), ('stage', 'creation-stage-identity'),
            ('marker', 'creation-stage-marker'), ('discovery', 'archive-journal-disagreement'),
            ('orphan', 'creation-stage-owner'),
        )
        for fault, code in cases:
            with self.subTest(fault=fault), ExitStack() as rollback:
                if fault == 'input':
                    (stage/'input').mkdir(mode=0o700)
                    rollback.callback((stage/'input').rmdir)
                elif fault == 'sidecar':
                    extra = stage/'actors/environment/inspect/sidecar'
                    extra.touch(mode=0o600)
                    rollback.callback(extra.unlink)
                elif fault in ('stream', 'stage', 'orphan'):
                    path = {'stream': stream, 'stage': stage, 'orphan': native}[fault]
                    saved = self.base/'original'
                    path.rename(saved)
                    rollback.callback(saved.rename, path)
                    if fault == 'stage':
                        shutil.copytree(saved, stage)
                        rollback.callback(shutil.rmtree, stage)
                else:
                    path = {'length': stream, 'lease': lease, 'marker': stage/'native-create', 'discovery': archive}[fault]
                    raw = path.read_bytes()
                    rollback.callback(path.write_bytes, raw)
                    if fault == 'length':
                        path.write_bytes(raw + b'x')
                    elif fault == 'lease':
                        path.write_bytes(b'0'*64 + b'\n')
                    else:
                        record = json.loads(raw)
                        if fault == 'marker':
                            record['spec_digest'] = '0'*64
                        else:
                            record['discovery']['modules'][0]['enabled'] = False
                        path.write_bytes(o.json_bytes(record))
                result, report, controls = self.observe_same_artifact('remove', authorized)
                self.assertEqual(result['exit_code'], 1, (result, report))
                self.assertEqual(result['status'], 'blocked')
                store = report['roots'][-1]
                self.assertIn(code, {item['code'] for item in store['blockers']})
                self.assertIn(str(stage), store['omitted'])
                self.assertNotIn(str(stage), [row['path'] for row in store['entries']])
                self.assertTrue((controls/report['native_evidence']).is_file())

    def assert_completed_create_discovery_blocked(self, native, stage, authorized, code):
        result, report, _ = self.observe_same_artifact('remove', authorized)
        self.assertEqual(result['exit_code'], 1, (result, report))
        self.assertEqual(result['status'], 'blocked')
        store = report['roots'][-1]
        self.assertEqual([item['code'] for item in store['blockers']], [code], store['blockers'])
        self.assertEqual(store['omitted'], [str(stage)])
        entries = {row['path']: row for row in store['entries']}
        self.assertNotIn(str(stage), entries)
        self.assertEqual(entries[str(native)]['status'], 'recognized-offline-native')
        self.assertFalse(entries[str(native)]['blocking'])

    def test_same_artifact_remove_blocks_completed_create_empty_inventory(self):
        fixture = self.completed_create_store(discovery_fault='empty-inventory')
        self.assert_completed_create_discovery_blocked(*fixture, 'unverified-writer')

    def test_same_artifact_remove_blocks_completed_create_wrong_module_path(self):
        fixture = self.completed_create_store(discovery_fault='wrong-module-path')
        self.assert_completed_create_discovery_blocked(*fixture, 'unverified-writer')

    def test_same_artifact_remove_blocks_completed_create_missing_discovery_minimum_os(self):
        fixture = self.completed_create_store(discovery_fault='missing-minimum-os')
        self.assert_completed_create_discovery_blocked(*fixture, 'unverified-writer')

    def test_same_artifact_remove_blocks_completed_create_mismatched_discovery_minimum_os(self):
        fixture = self.completed_create_store(discovery_fault='mismatched-minimum-os')
        self.assert_completed_create_discovery_blocked(*fixture, 'creation-stage-discovery')

    def test_same_artifact_remove_blocks_completed_create_mismatched_discovery_version(self):
        fixture = self.completed_create_store(discovery_fault='mismatched-version')
        self.assert_completed_create_discovery_blocked(*fixture, 'creation-stage-discovery')

    def test_same_artifact_remove_blocks_completed_create_invalid_unrelated_discovery_module(self):
        fixture = self.completed_create_store(discovery_fault='unrelated-module-field-type')
        self.assert_completed_create_discovery_blocked(*fixture, 'unverified-writer')

    def test_same_artifact_remove_blocks_completed_create_boolean_discovery_protocol(self):
        fixture = self.completed_create_store(discovery_fault='boolean-protocol')
        self.assert_completed_create_discovery_blocked(*fixture, 'unverified-writer')

    def test_same_artifact_remove_blocks_completed_create_float_discovery_protocol(self):
        fixture = self.completed_create_store(discovery_fault='float-protocol')
        self.assert_completed_create_discovery_blocked(*fixture, 'unverified-writer')

    def assert_completed_create_discovery_streams(self, native, stdout_size):
        created = json.loads((native/'native-create.json').read_bytes())
        preflight = created['writer']['preflight']
        discover = preflight['helpers'][1]
        stdout = Path(discover['stdout']).read_bytes()
        stderr_bytes = Path(discover['stderr']).stat().st_size
        self.assertEqual(len(stdout), stdout_size)
        self.assertGreater(stderr_bytes, 0)
        self.assertEqual(discover['output_bytes'], len(stdout) + stderr_bytes)
        self.assertLess(discover['output_bytes'], 2 * 1024 * 1024)
        inventory = json.loads(stdout)
        self.assertEqual(inventory, preflight['discovery'])
        return inventory

    def test_same_artifact_remove_blocks_completed_create_oversized_discovery_stdout(self):
        native, stage, authorized = self.completed_create_store(discovery_fault='oversized-stdout')
        self.assert_completed_create_discovery_streams(native, 1024 * 1024 + 1)
        self.assert_completed_create_discovery_blocked(native, stage, authorized, 'creation-stage-discovery-length')

    def test_same_artifact_remove_blocks_overflowing_seed_created(self):
        folder, _ = self.existing_native_store()
        self.install_candidate()
        seed_id = json.loads((folder/'meta.json').read_bytes())['seed']
        seed = self.store/'seeds'/seed_id
        metadata = seed/'meta.json'
        raw = metadata.read_bytes()
        self.assertEqual(raw.count(b'"created":123.0'), 1)
        raw = raw.replace(b'"created":123.0', b'"created":1e400')
        metadata.write_bytes(raw)

        result, report, _ = self.observe_same_artifact('remove', self.same_artifact_authority())
        self.assertEqual(result['exit_code'], 1, (result, report))
        self.assertEqual(result['status'], 'blocked')
        store = report['roots'][-1]
        self.assertEqual([(item['code'], item['path']) for item in store['blockers']],
                         [('nonfinite-json', str(seed))])
        self.assertEqual(store['omitted'], [str(seed)])
        self.assertNotIn(str(seed), [row['path'] for row in store['entries']])
        self.assertEqual(metadata.read_bytes(), raw)

    def test_same_artifact_retained_native_refuses_activity_and_invalid_history(self):
        _, native = self.existing_native_store()
        self.install_candidate()
        authorized = self.same_artifact_authority()
        cases = (
            ('mounted', None, 'activity-busy-or-unresolved'),
            ('unattributed', None, 'activity-busy-or-unresolved'),
            ('pending', native/'native-operations'/('8'*32)/'record.json', 'interval-owner-conflict'),
            ('interval', native/'native-mount.json', 'interval-schema'),
            ('marker', native/'native-mount.json', 'binding-resolution-marker'),
            ('binding', native/'native-binding.json', 'invalid-native-binding'),
            ('hosting', None, 'native-hosting-binding'),
        )
        for fault, changed, expected in cases:
            with self.subTest(fault=fault), ExitStack() as rollback:
                if changed is not None:
                    raw = changed.read_bytes()
                    rollback.callback(changed.write_bytes, raw)
                    value = json.loads(raw)
                    if fault == 'pending':
                        value.update(outcome='prepared', child_pending=True)
                    elif fault == 'interval':
                        value['ordinary_interval']['workspace'] = '0'*32
                    elif fault == 'marker':
                        value['operation'] = '0'*32
                    else:
                        value['historical'] = '0'*64
                    changed.write_bytes(o.json_bytes(value))
                if fault == 'hosting':
                    rollback.enter_context(patch.object(self, 'volume_uuid', '98765432-1234-1234-1234-123456789abc'))
                activity = fault if fault in ('mounted', 'unattributed') else None
                loads = self.validators.call_count
                result, report, _ = self.observe_same_artifact('remove', authorized, activity=activity)
                if activity is None:
                    self.assertGreater(self.validators.call_count, loads)
                else:
                    self.assertEqual(self.validators.call_count, loads)
                self.assertEqual(result['exit_code'], 1)
                self.assertEqual(result['status'], 'blocked')
                self.assertIsNotNone(report, result)
                blockers = report['blockers'] + [blocker for root in report['roots'] for blocker in root['blockers']]
                self.assertIn(expected, {blocker['code'] for blocker in blockers})
                if activity is not None:
                    key = 'mounts' if activity == 'mounted' else 'uncertainties'
                    self.assertTrue(report['activity'][key])

    def test_same_artifact_retained_native_refuses_missing_validator_source(self):
        self.existing_native_store()
        self.install_candidate()
        package = self.installed/'Contents/Resources/Runtime/CLI/lib/python3.13/site-packages/stallionfs'
        (package/'_native_binding.py').unlink()
        authorized = self.same_artifact_authority()
        authorized['inventory'] = o.app_inventory(self.installed)
        artifact = o.digest(authorized['inventory'])
        authorized['artifact']['id'] = artifact
        authorized.update(last_installed=artifact, executable_history=[artifact],
                          store_history=dict(runtime=artifact, mutation='known-same-artifact'))
        result, report, _ = self.observe_same_artifact('remove', authorized)
        self.assertGreaterEqual(self.validators.call_count, 1)
        self.assertEqual(result['exit_code'], 1)
        self.assertEqual(result['status'], 'blocked')
        self.assertIsNotNone(report, result)
        missing, store = report['roots']
        self.assertEqual(missing['status'], 'absent-default')
        self.assertEqual(store['input'], dict(literal=str(self.store), reason='explicit'))
        self.assertFalse(store['complete'])
        self.assertIn('validator-module-missing-or-ambiguous', {b['code'] for b in store['blockers']})
        self.assertIn(str(self.store/'seeds')+'/*', store['omitted'])

    def test_same_artifact_retained_native_refuses_absent_or_wrong_app(self):
        self.existing_native_store()
        self.install_candidate()
        authorized = self.same_artifact_authority()
        self.installed.rename(self.base/'Removed.app')
        for expected in ('FileNotFoundError', 'installed-inventory-mismatch'):
            with self.subTest(expected=expected):
                if expected == 'installed-inventory-mismatch':
                    shutil.copytree(self.old_path, self.installed)
                result, report, controls = self.observe_same_artifact('restore', authorized)
                self.assertEqual(result['exit_code'], 1)
                self.assertEqual(result['status'], 'blocked')
                self.assertEqual(result['error']['code'], expected)
                self.assertIsNone(report)
                self.assertFalse((controls/'native').exists())
        self.validators.assert_not_called()

    def test_same_artifact_empty_and_absent_default_never_load_validators(self):
        self.install_candidate()
        authorized = self.same_artifact_authority()
        default = self.home/'Library/Application Support/stallionfs'
        self.validators.side_effect = AssertionError('default observation loaded product validators')
        for present in (False, True):
            with self.subTest(present=present):
                if present:
                    self.store.rename(default)
                    self.store = default
                result, report, _ = self.observe_same_artifact('remove', authorized, explicit=False)
                self.assertEqual(result['exit_code'], 0, (result, report))
                self.assertEqual(result['status'], 'no-known-blockers-at-observation')
                root, = report['roots']
                self.assertEqual(root['input'], dict(literal=str(default), reason='default'))
                self.assertEqual(root['entries'], [])
                self.assertEqual(root['blockers'], [])
                self.assertEqual(default.exists(), present)
                if present:
                    self.assertEqual(root['physical_identity'], self.ident(default))
                else:
                    self.assertEqual(root['status'], 'absent-default')
        self.validators.assert_not_called()

    def test_same_artifact_empty_and_absent_default_block_unbound_authority(self):
        self.install_candidate()
        authorized = self.same_artifact_authority()
        self.assertEqual(o.app_inventory(self.installed), authorized['inventory'])
        artifact_id = authorized['artifact']['id']
        self.assertEqual(o.digest(authorized['inventory']), artifact_id)
        wrong_id = '0'*64
        self.assertNotEqual(artifact_id, wrong_id)
        default = self.home/'Library/Application Support/stallionfs'
        self.validators.side_effect = AssertionError('unbound observation loaded product validators')

        for present in (False, True):
            if present:
                self.store.rename(default)
                self.store = default
            self.assertEqual(default.exists(), present)
            for fault in ('last-installed', 'executable-history', 'store-history', 'artifact-id'):
                with self.subTest(present=present, fault=fault):
                    authority = copy.deepcopy(authorized)
                    if fault == 'last-installed':
                        authority['last_installed'] = None
                    elif fault == 'executable-history':
                        authority['executable_history'] = []
                    elif fault == 'store-history':
                        authority['store_history']['mutation'] = 'unknown'
                    else:
                        authority['artifact']['id'] = wrong_id
                        authority.update(last_installed=wrong_id, executable_history=[wrong_id])
                        authority['store_history']['runtime'] = wrong_id
                    result, report, _ = self.observe_same_artifact('remove', authority, explicit=False)
                    self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), (result, report))
        self.validators.assert_not_called()

    def test_same_artifact_refuses_folder_workspace_with_double_dot_branch(self):
        folder, seed = self.ordinary('folder')
        for lock in ('seed-'+seed, 'use-'+folder.name, 'workspace-'+folder.name):
            (self.store/'locks'/lock).touch(mode=0o600)
        self.install_candidate()
        authorized = self.same_artifact_authority()
        metadata = folder/'meta.json'
        value = json.loads(metadata.read_bytes())
        self.assertEqual((value['name'], value['branch']), ('', 'stallionfs/'+folder.name))
        result, report, _ = self.observe_same_artifact('remove', authorized)
        self.assertEqual(result['exit_code'], 0, (result, report))
        store = next(root for root in report['roots'] if root['input']['literal'] == str(self.store))
        entry = next(row for row in store['entries'] if row['path'] == str(folder))
        self.assertEqual(entry['status'], 'recognized-offline-folder')

        value.pop('format')
        value.update(name='bad..name', branch='stallionfs/bad..name-'+folder.name)
        self.save(metadata, value)
        result, report, _ = self.observe_same_artifact('remove', authorized)
        self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), (result, report))
        store = next(root for root in report['roots'] if root['input']['literal'] == str(self.store))
        self.assertTrue(any(row['path'] == str(folder) for row in store['blockers']))
        self.assertFalse(any(row['path'] == str(folder) and not row['blocking'] for row in store['entries']))

    def test_populated_folder_image_and_native_history_upgrade_preserves_data(self):
        _,seed=self.ordinary('folder');self.ordinary('image');self.native_object(seed)
        before=self.snapshot(self.store)
        self.invoke('prepare');self.invoke('publish');self.install_candidate()
        session=self.authority_now(last_installed=self.session['candidate']['artifact']['id'])
        session['runtime_artifact_id']=session['candidate']['artifact']['id']
        result=self.invoke('verify',session)
        self.assertEqual(result['next_action'],'verify-settings-discovery-and-command-link')
        self.assertEqual(before,self.snapshot(self.store));self.assertGreaterEqual(len(self.hosting_calls),18)

    def test_populated_unknown_lineage_activity_and_substitution_refuse(self):
        _,seed=self.ordinary('folder');path=self.native_object(seed)
        cases=('origin','pending','marker','backing','lifecycle','volume-uuid')
        for fault in cases:
            with self.subTest(fault=fault):
                target={'origin':path/'meta.json','pending':path/'native-operations'/('8'*32)/'record.json',
                    'marker':path/'native-mount.json','lifecycle':self.store/'lifecycle'/(path.name+'.json')}.get(fault)
                saved=target.read_bytes() if target else None
                if target:
                    value=json.loads(saved)
                    if fault=='origin':value['origin']['transaction']='0'*32
                    elif fault=='pending':value['outcome']='prepared';value['child_pending']=True
                    elif fault=='marker':value['operation']='0'*32
                    else:value['payload']=[1,2]
                    target.write_bytes(o.json_bytes(value))
                elif fault=='backing':
                    (path/'image.sfs').rename(self.base/'saved-image');(path/'image.sfs').write_bytes(b'foreign');(path/'image.sfs').chmod(0o600)
                else:self.volume_uuid='98765432-1234-1234-1234-123456789abc'
                before=self.snapshot(self.store)
                with self.assertRaisesRegex(o.Refusal,'root-coverage'):self.invoke('prepare')
                self.assertEqual(before,self.snapshot(self.store));self.assertFalse((self.controls/'step-0000.json').exists())
                if target:target.write_bytes(saved)
                elif fault=='backing':(path/'image.sfs').unlink();(self.base/'saved-image').rename(path/'image.sfs')
                else:self.volume_uuid=type(self).volume_uuid
                self.controls=self.base/('controls-'+fault);self.controls.mkdir(mode=0o700)

    def assert_completed_create_policy(self, workspace, stage, budget):
        created = json.loads((workspace/'native-create.json').read_bytes())
        writer = created['writer']
        spec = writer['spec']
        self.assertEqual(spec['budget'], budget)
        self.assertIsNot(spec['budget'], budget)
        self.assertIs(created['result']['budget_explicit'], 'explicit' in budget)
        if 'explicit' in budget:
            self.assertEqual(created['result']['resources']['budget'], budget['explicit'])
        digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':'),
                                          allow_nan=False).encode()).hexdigest()
        self.assertEqual(writer['spec_digest'], digest)
        encoded = lambda value: json.dumps(dict(format=1, **value), sort_keys=True,
                                           allow_nan=False).encode()+b'\n'
        self.assertEqual((stage/'create-spec.json').read_bytes(), encoded(spec))
        marker = dict(operation='native-create', workspace=spec['workspace'], transaction=spec['transaction'],
            seed=spec['seed'], stage=spec['stage'], stage_identity=spec['stage_identity'],
            candidate=str(stage/'owned'), object=spec['object'], final=str(workspace),
            protocol=spec['protocol'], spec_digest=digest)
        self.assertEqual((stage/'native-create').read_bytes(), encoded(marker))
        archived = json.loads((stage/'discovery/record.json').read_bytes())
        for key, value in {**marker, **writer['preflight']}.items():
            self.assertEqual(archived[key], value, key)
        for row in [*writer['actors'], *writer['preflight']['helpers']]:
            self.assertEqual(row['output_bytes'], sum(Path(row[key]).stat().st_size for key in ('stdout', 'stderr')))
        discovery = writer['preflight']['helpers'][1]
        self.assertEqual(json.loads(Path(discovery['stdout']).read_bytes()), writer['preflight']['discovery'])
        metadata = json.loads((workspace/'meta.json').read_bytes())
        installation = json.loads((workspace/'native-install.json').read_bytes())
        created.pop('format')
        evidence = dict(origin=metadata['origin'], creation=created,
            installation={key: installation[key] for key in
                          ('operation', 'id', 'transaction', 'target', 'complete', 'guard', 'previous_installation')})
        historical = hashlib.sha256(json.dumps(evidence, sort_keys=True, allow_nan=False).encode()).hexdigest()
        self.assertEqual(json.loads((workspace/'native-binding.json').read_bytes())['historical'], historical)
        return writer

    def test_staged_predecessor_validator_is_inventoried_strict_and_isolated(self):
        import inspect
        workspace, stage = self.staged_upgrade()
        self.assert_completed_create_policy(workspace, stage, PREDECESSOR_CREATE_BUDGET)
        digests = {}
        for role in ('old', 'candidate'):
            if role == 'candidate':
                self.install_candidate()
            release = self.session[role]
            self.assertEqual(o.app_inventory(self.installed), release['inventory'])
            self.assertFalse(any(name == 'stallionfs' or name.startswith('stallionfs.') for name in sys.modules))
            with self.loaded(release) as validators:
                validators.admit_writer()
                from stallionfs import _native_create_request as request
                self.assertEqual(request.DEFAULT_BUDGET,
                                 PREDECESSOR_CREATE_BUDGET if role == 'old' else CANDIDATE_CREATE_BUDGET)
                for name in PREDECESSOR_VALIDATOR_SHA256:
                    module = importlib.import_module(
                        'stallionfs' if name == '__init__' else 'stallionfs.'+name)
                    location = self.installed/VALIDATOR_PACKAGE/(name+'.py')
                    self.assertEqual(Path(module.__file__), location)
                    digest = self.file_digest(location)
                    inventoried, = [row for row in release['inventory']
                                   if row['path'] == str(VALIDATOR_PACKAGE/(name+'.py'))]
                    self.assertEqual(inventoried['sha256'], digest)
                    self.assertEqual(location.read_bytes(), ((self.old_path if role == 'old' else self.candidate_path)
                                                            /VALIDATOR_PACKAGE/(name+'.py')).read_bytes())
                    if role == 'old':
                        self.assertEqual(digest, PREDECESSOR_VALIDATOR_SHA256[name], name)
                    else:
                        self.assertEqual(location.read_bytes(), (SOURCE/'stallionfs'/(name+'.py')).read_bytes())
                    digests[role, name] = digest
                if role == 'old':
                    validate = validators.binding.validate_creation_stage
                    self.assertEqual(tuple(inspect.signature(validate).parameters),
                                     ('access', 'path', 'entries', 'runtime', 'version', 'minimum_os'))
                    self.assertEqual(Path(validate.__code__.co_filename), self.installed/VALIDATOR_PACKAGE/'_native_binding.py')
            self.assertFalse(any(name == 'stallionfs' or name.startswith('stallionfs.') for name in sys.modules))
        for name in PREDECESSOR_VALIDATOR_SHA256:
            if name in PREDECESSOR_FROZEN_SOURCES:
                self.assertNotEqual(digests['old', name], digests['candidate', name], name)
            else:
                self.assertEqual(digests['old', name], digests['candidate', name], name)

    def staged_upgrade(self, *, discovery_fault=None, missing_old_module=None, budget=None):
        self.old_path = self.base/'StagedOld.app'
        self.candidate_path = self.base/'StagedCandidate.app'
        controller = self.controller.read_bytes()
        old = self.release(self.old_path, 'a', INERT_PREDECESSOR_OBSERVER,
                           extension_info=self.extension_info('1', '26.0'),
                           git_input_inventory=self.qualified_git_input, git_executable=b'inert old git')
        self.session['old'] = old
        shutil.rmtree(self.installed)
        shutil.copytree(self.old_path, self.installed)
        native, stage, _ = self.completed_create_store(
            stage_authority=o.upgrade_authority(self.session, 'old'), discovery_fault=discovery_fault, budget=budget)
        if missing_old_module is not None:
            member = (Path('Contents/Resources/Runtime/CLI/lib/python3.13/site-packages/stallionfs')
                      / (missing_old_module+'.py'))
            for app in (self.old_path, self.installed):
                (app/member).unlink()
            old['inventory'] = o.app_inventory(self.installed)
            old['artifact']['id'] = o.digest(old['inventory'])
        declaration = dict(predecessor_artifact_id=old['artifact']['id'],
                           predecessor_descriptor_sha256=old['artifact']['descriptor_sha256'])
        candidate = self.release(self.candidate_path, 'b', controller, [declaration],
                                 extension_info=self.extension_info('2', '27.1'),
                                 git_input_inventory=self.qualified_git_input, git_executable=b'inert candidate git')
        self.session.update(candidate=candidate, runtime_artifact_id=old['artifact']['id'],
                            controller=dict(artifact_id=candidate['artifact']['id'],
                                            observer_sha256=candidate['artifact']['observer_sha256']))
        self.session['history']['last_installed'] = old['artifact']['id']
        return native, stage

    def upgrade_step(self, index):
        return json.loads((self.controls/f'step-{index:04d}.json').read_bytes())

    def assert_staged_observation(self, report, request, native, stage):
        self.assertEqual(report['declared_roots'], self.upgrade_roots())
        self.assertEqual(report['root_contract'], request['root_contract'])
        self.assertEqual(report['request_binding'], o.retained_digest(request))
        self.assertEqual(report['runtime'], self.session['old']['store_runtime'])
        self.assertEqual(report['blockers'], [])
        self.assertIs(report['declaration_complete'], True)
        self.assertIs(report['complete'], True)
        self.assertIs(report['cleanup_complete'], True)
        self.assertIs(report['maintenance_clearance'], False)
        missing, store = report['roots']
        self.assertEqual([missing['input'], store['input']], self.upgrade_roots())
        self.assertEqual(missing['status'], 'absent-default')
        for root in (missing, store):
            self.assertIs(root['complete'], True)
            self.assertEqual(root['blockers'], [])
            self.assertEqual(root['omitted'], [])
        self.assertEqual(store['physical_identity'], self.ident(self.store))
        entries = {row['path']: row for row in store['entries']}
        seed, = (self.store/'seeds').iterdir()
        self.assertEqual(entries[str(seed)]['status'], 'recognized-offline-folder')
        self.assertEqual(entries[str(seed)]['identity'], self.ident(seed))
        self.assertEqual(entries[str(native)]['status'], 'recognized-offline-native')
        self.assertEqual(entries[str(native)]['identity'], self.ident(native))
        self.assertEqual(entries[str(native)]['payload_identity'], self.ident(native/'image.sfs'))
        stage_rows = [row for row in store['entries'] if Path(row['path']).parent == stage.parent]
        controls = (native/'meta.json', native/'native-create.json', native/'native-install.json',
                    stage/'native-create', stage/'create-spec.json')
        self.assertEqual(stage_rows, [dict(path=str(stage), status='recognized-completed-create',
                                          blocking=False, workspace=native.name, identity=self.ident(stage),
                                          owner_identity=self.ident(native),
                                          payload_identity=self.ident(native/'image.sfs'),
                                          control_hashes={
                                              str(path.relative_to(self.store)): hashlib.sha256(path.read_bytes()).hexdigest()
                                              for path in controls
                                          })])

    def assert_staged_refusal(self, phase, code, session=None):
        before = self.snapshot(self.store)
        steps = {path.name: path.read_bytes() for path in self.controls.glob('step-*.json')}
        attempts = set(self.controls.glob('attempt-*'))
        result = self.invoke_upgrade_cli(phase, session)
        self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), result)
        self.assertEqual(result['error']['code'], code, result)
        self.assertIs(result['cleanup_complete'], True)
        self.assertIs(result['maintenance_clearance'], False)
        self.assertIs(result.get('store_access_eligible', False), False)
        self.assertNotIn('next_action', result)
        self.assertEqual({path.name: path.read_bytes() for path in self.controls.glob('step-*.json')}, steps)
        self.assertEqual(self.snapshot(self.store), before)
        return result, set(self.controls.glob('attempt-*')) - attempts

    def assert_staged_observer_refusal(self, phase, code, path, session=None):
        result, attempts = self.assert_staged_refusal(phase, 'upgrade-root-coverage', session)
        attempt, = attempts
        report = json.loads((attempt/'observation.json').read_bytes())
        self.assertEqual(report['declared_roots'], self.upgrade_roots())
        self.assertEqual(report['blockers'], [])
        missing, store = report['roots']
        self.assertEqual(missing['status'], 'absent-default')
        self.assertEqual(store['physical_identity'], self.ident(self.store))
        self.assertEqual(len(store['blockers']), 1, (result, store))
        blocker, = store['blockers']
        self.assertEqual(blocker['code'], code)
        self.assertEqual(blocker['path'], str(path))
        return store

    def test_staged_native_upgrade_recognizes_old_create_across_application_switch(self):
        native, stage = self.staged_upgrade()
        old, candidate = self.session['old'], self.session['candidate']
        old_runtime, candidate_runtime = old['store_runtime'], candidate['store_runtime']
        self.assertEqual(old_runtime['input_inventory_sha256'], candidate_runtime['input_inventory_sha256'])
        self.assertNotEqual(old_runtime['executable_sha256'], candidate_runtime['executable_sha256'])
        self.assertNotEqual(old_runtime['descriptor_sha256'], candidate_runtime['descriptor_sha256'])
        writer = self.assert_completed_create_policy(native, stage, PREDECESSOR_CREATE_BUDGET)
        self.assertEqual(writer['spec']['runtime'], old_runtime)
        extension = self.installed/self.extension_member
        old_plist = extension.read_bytes()
        old_info = plistlib.loads(old_plist)
        module = writer['preflight']['discovery']['modules'][0]
        self.assertEqual(module['url'], str(o.HOST.parents[2]/self.extension_member.parents[1]))
        self.assertEqual(module['version'], old_info['CFBundleVersion'])
        self.assertEqual(module['minimum_os'], old_info['LSMinimumSystemVersion'])
        self.assertEqual(old_info['CFBundleVersion'], old['build']['bundle_version'])
        before = self.snapshot(self.store)
        phases = (('prepare', 'old', 'none', 'prepared-request-publication'),
                  ('publish', 'old', 'possible', 'finder-preserve-predecessor-and-install-exact-candidate'),
                  ('verify', 'candidate', 'possible', 'verify-settings-discovery-and-command-link'))
        for index, (phase, role, exposure, action) in enumerate(phases):
            session = None
            if phase == 'verify':
                self.install_candidate()
                candidate_info = plistlib.loads(extension.read_bytes())
                self.assertEqual(candidate_info['CFBundleVersion'], candidate['build']['bundle_version'])
                self.assertNotEqual(candidate_info['CFBundleVersion'], module['version'])
                self.assertNotEqual(candidate_info['LSMinimumSystemVersion'], module['minimum_os'])
                session = self.verification_session(candidate_access='possible')
            self.assertEqual(o.app_inventory(self.installed), self.session[role]['inventory'])
            loads = self.validators.call_count
            result = self.invoke_upgrade_cli(phase, session)
            self.assertEqual((result['status'], result['exit_code']), ('manual-step-ready', 0), result)
            self.assertEqual(self.validators.call_count, loads+1)
            admitted, = self.validators.call_args.args
            self.assertEqual(admitted['artifact']['id'], self.session[role]['artifact']['id'])
            self.assertEqual(admitted['inventory'], self.session[role]['inventory'])
            self.assertEqual(result['next_action'], action)
            self.assertEqual(result['candidate_access'], exposure)
            self.assertIs(result['store_access_eligible'], False)
            self.assertIs(result['maintenance_clearance'], False)
            self.assertIs(result['cleanup_complete'], True)
            request_path = self.controls/'request.json'
            if phase == 'prepare':
                request_bytes = request_path.read_bytes()
                request = json.loads(request_bytes)
                previous = hashlib.sha256(request_bytes).hexdigest()
                baseline_bytes = (self.controls/'baseline.json').read_bytes()
                baseline_digest = hashlib.sha256(baseline_bytes).hexdigest()
                self.assertEqual(request['roots'], self.upgrade_roots())
                self.assertEqual(request['runtime'], old_runtime)
            self.assertEqual(request_path.read_bytes(), request_bytes)
            self.assertEqual((self.controls/'baseline.json').read_bytes(), baseline_bytes)
            step = self.upgrade_step(index)
            self.assertEqual(step, dict(schema=1, request_sha256=hashlib.sha256(request_bytes).hexdigest(),
                                        previous_sha256=previous, phase=phase, candidate_access=exposure,
                                        installed_state=role, attempt=step['attempt'], next_action=action,
                                        baseline_sha256=baseline_digest))
            self.assertEqual(result['request_sha256'], step['request_sha256'])
            step_bytes = (self.controls/f'step-{index:04d}.json').read_bytes()
            previous = hashlib.sha256(step_bytes).hexdigest()
            self.assertEqual(result['step_sha256'], previous)
            attempt = self.controls/step['attempt']
            report = json.loads((attempt/'observation.json').read_bytes())
            self.assert_staged_observation(report, request, native, stage)
            if phase == 'prepare':
                self.assertEqual(json.loads(baseline_bytes), report)
                witness = attempt/'predecessor-extension.plist'
            self.assertEqual(witness.read_bytes(), old_plist)
            self.assertEqual(self.snapshot(self.store), before)
            self.assertEqual(o.app_inventory(self.old_path), old['inventory'])
            self.assertEqual(o.app_inventory(self.candidate_path), candidate['inventory'])
            self.assertEqual(o.app_inventory(self.installed), self.session[role]['inventory'])
            self.assert_completed_create_policy(native, stage, PREDECESSOR_CREATE_BUDGET)
        self.assertEqual(sorted(path.name for path in self.controls.glob('step-*.json')),
                         ['step-0000.json', 'step-0001.json', 'step-0002.json'])

    def finish_upgrade_cli(self, *, roots=None, pretty=False):
        before = self.snapshot(self.store)
        for phase, action in (('prepare', o.PREPARED), ('publish', o.PUBLISH), ('verify', o.VERIFY)):
            session = None
            if phase == 'verify':
                self.install_candidate()
                session = self.verification_session(candidate_access='possible')
            result = self.invoke_upgrade_cli(phase, session, retain_result=True, roots=roots, pretty=pretty)
            self.assertEqual((result['status'], result['exit_code']), ('manual-step-ready', 0), result)
            self.assertEqual(result['next_action'], action)
            self.assertEqual(result['retained'], str(self.controls))
            self.assertIs(result['cleanup_complete'], True)
            self.assertIs(result['maintenance_clearance'], False)
            self.assertIs(result['store_access_eligible'], False)
            self.assertEqual(self.snapshot(self.store), before)

    def file_digest(self, path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def post_upgrade_authority(self, operation, *, removal=None):
        phases = []
        for index, phase in enumerate(('prepare', 'publish', 'verify')):
            step = self.controls/f'step-{index:04d}.json'
            attempt = self.controls/json.loads(step.read_bytes())['attempt']
            attempt_authority = attempt/'authorization.json'
            phases.append(dict(step_sha256=self.file_digest(step),
                               authorization_sha256=self.file_digest(attempt_authority),
                               observation_sha256=self.file_digest(attempt/'observation.json'),
                               result_sha256=self.file_digest(self.controls/(phase+'-result.json'))))
        # The final attempt holds the ordinary verify authorization before verify advanced the journal.
        session = json.loads(attempt_authority.read_bytes())
        request = self.controls/'request.json'
        old, candidate = (session[role]['artifact']['id'] for role in ('old', 'candidate'))
        nonce = {'remove': 'a', 'reinstall': 'b', 'restore': 'c'}[operation]*32
        return dict(schema=3, kind='post-upgrade-observation', operation=operation, nonce=nonce,
                    home=session['home'], cooperation=session['cooperation'], roots=json.loads(request.read_bytes())['roots'],
                    session=session, upgrade=dict(path=str(self.controls), identity=self.ident(self.controls),
                        request_sha256=self.file_digest(request), baseline_sha256=self.file_digest(self.controls/'baseline.json'),
                        phases=phases), lineage=dict(through_prepare=[old], handoff_writers=[],
                        since_verify_executables=[candidate], since_verify_writers=[candidate]), removal=removal)

    def post_upgrade_removal(self, controls):
        authorization = controls/'authorization.json'
        return dict(path=str(controls), identity=self.ident(controls),
                    nonce=json.loads(authorization.read_bytes())['nonce'],
                    request_sha256=self.file_digest(controls/'request.json'),
                    authorization_sha256=self.file_digest(authorization),
                    observation_sha256=self.file_digest(controls/'observation.json'),
                    result_sha256=self.file_digest(controls/'result.json'))

    def observe_paired_success(self, operation, stages, *, removal=None, roots=None, budgets=None):
        authorized = self.post_upgrade_authority(operation, removal=removal)
        upgrade_before = self.snapshot(self.controls)
        removal_before = self.snapshot(Path(removal['path'])) if removal else None
        store_before = self.snapshot(self.store)
        result, report, controls = self.observe_maintenance(
            operation, authorized, retain_result=True, roots=roots)
        self.assertEqual((result['status'], result['exit_code']), ('no-known-blockers-at-observation', 0), result)
        self.assertEqual(result['retained'], str(controls))
        self.assertEqual(self.snapshot(self.store), store_before)
        self.assertEqual(self.snapshot(self.controls), upgrade_before)
        if removal:
            self.assertEqual(self.snapshot(Path(removal['path'])), removal_before)

        authorization = controls/'authorization.json'
        self.assertEqual(authorization.read_bytes(), o.json_bytes(authorized))
        request_path = controls/'request.json'
        request = json.loads(request_path.read_bytes())
        self.assertEqual(request['operation'], operation)
        self.assertEqual(request['roots'], authorized['roots'])
        self.assertEqual(request['cooperation'], authorized['cooperation'])
        for evidence in (request, report, result):
            self.assertEqual(evidence['nonce'], authorized['nonce'])
        request_digest = self.file_digest(request_path)
        authority_digest = self.file_digest(authorization)
        self.assertEqual(result['request_sha256'], request_digest)
        self.assertEqual(report['original_request_sha256'], request_digest)
        self.assertEqual(result['observation_sha256'], self.file_digest(controls/'observation.json'))
        for evidence in (report, result):
            self.assertEqual(evidence['authorization_sha256'], authority_digest)
            self.assertIs(evidence['cleanup_complete'], True)
            self.assertIs(evidence['maintenance_clearance'], False)
            self.assertIs(evidence['store_access_eligible'], False)
        self.assertEqual(report['operation'], operation)
        self.assertEqual(report['runtime'], self.session['candidate']['store_runtime'])
        self.assertTrue(o.complete_roots(report, authorized['roots']))
        missing, store, *duplicates = report['roots']
        self.assertEqual(missing['status'], 'absent-default')
        if roots is not None:
            self.assertEqual(request['roots'][1:], [dict(literal=root, reason='explicit') for root in roots])
        self.assertEqual(duplicates, [dict(store, duplicate_of=str(self.store))] * (len(authorized['roots']) - 2))
        for row, root in zip(report['roots'], authorized['roots'], strict=True):
            self.assertTrue(o.complete_root(row, root))
        self.assertEqual(store['physical_identity'], self.ident(self.store))

        activity = json.loads((controls/'activity.json').read_bytes())
        self.assertEqual(report['native_evidence'], 'native/native.json')
        native = json.loads((controls/report['native_evidence']).read_bytes())
        self.assertEqual(report['activity'], activity)
        self.assertEqual(activity['native_sha256'], o.digest(native))
        self.assertEqual(native['started_ns'], request['acquisition']['acquired_ns'])
        self.assertEqual(activity['observed_ns'], native['finished_ns'])
        self.assertIs(activity['cooperative_downtime'], True)
        self.assertIs(json.loads((controls/'native-launch.json').read_bytes())['reaped'], True)

        expected = {}
        for workspace, stage, provenance in stages:
            budget = (budgets[str(stage)] if budgets is not None else
                      PREDECESSOR_CREATE_BUDGET if provenance == 'predecessor' else CANDIDATE_CREATE_BUDGET)
            self.assert_completed_create_policy(workspace, stage, budget)
            members = (workspace/'meta.json', workspace/'native-create.json', workspace/'native-install.json',
                       stage/'native-create', stage/'create-spec.json')
            expected[str(stage)] = dict(path=str(stage), status='recognized-completed-create',
                blocking=False, workspace=workspace.name, identity=self.ident(stage), provenance=provenance,
                owner_identity=self.ident(workspace), payload_identity=self.ident(workspace/'image.sfs'),
                control_hashes={str(path.relative_to(self.store)): self.file_digest(path) for path in members})
            entry = next(row for row in store['entries'] if row['path'] == str(workspace))
            self.assertEqual(entry['status'], 'recognized-offline-native')
            self.assertEqual(entry['identity'], self.ident(workspace))
            self.assertEqual(entry['payload_identity'], self.ident(workspace/'image.sfs'))
        self.assertEqual({row['path']: row for row in o.completed_stages(store)}, expected)
        lifecycle_hashes = {row['path']: row['sha256'] for row in store['entries']
                            if row['status'] == 'workspace-lifecycle'}
        self.assertEqual(lifecycle_hashes, {str(path): self.file_digest(path)
                                           for path in (self.store/'lifecycle').glob('*.json')})
        for role, path in (('old', self.old_path), ('candidate', self.candidate_path), ('candidate', self.installed)):
            self.assertEqual(o.app_inventory(path), self.session[role]['inventory'])
        return controls

    def test_post_upgrade_remove_and_exact_restore_recognize_mixed_completed_creates(self):
        old_workspace, old_stage = self.staged_upgrade()
        self.finish_upgrade_cli()
        seed, = (self.store/'seeds').iterdir()
        before = self.snapshot(self.store)
        locks = set((self.store/'locks').iterdir())
        candidate = o.upgrade_authority(self.session, 'candidate')
        new_workspace, new_stage = self.add_completed_create(seed.name, candidate, workspace='3'*32, transaction='4'*32)
        self.assertEqual(set((self.store/'locks').iterdir()) - locks,
                         {self.store/'locks'/(prefix+new_workspace.name) for prefix in ('use-', 'workspace-')})
        after = self.snapshot(self.store)
        for path, stamp in before.items():
            if path not in ('locks', 'staging', 'workspaces', 'lifecycle'):
                self.assertEqual(after[path], stamp, path)

        runtimes = []
        self.assertNotEqual(PREDECESSOR_CREATE_BUDGET, CANDIDATE_CREATE_BUDGET)
        for workspace, stage, role, version, budget in (
                (old_workspace, old_stage, 'old', ('1', '26.0'), PREDECESSOR_CREATE_BUDGET),
                (new_workspace, new_stage, 'candidate', ('2', '27.1'), CANDIDATE_CREATE_BUDGET)):
            writer = self.assert_completed_create_policy(workspace, stage, budget)
            runtime = self.session[role]['store_runtime']
            self.assertEqual(writer['spec']['runtime'], runtime)
            runtimes.append(runtime)
            module = writer['preflight']['discovery']['modules'][0]
            self.assertEqual((module['version'], module['minimum_os']), version)
        for field in ('executable_sha256', 'descriptor_sha256'):
            self.assertNotEqual(runtimes[0][field], runtimes[1][field])

        stages = ((old_workspace, old_stage, 'predecessor'), (new_workspace, new_stage, 'candidate'))
        removal = self.post_upgrade_removal(self.observe_paired_success('remove', stages))
        for operation in ('reinstall', 'restore'):
            with self.subTest(operation=operation):
                self.installed.rename(self.base/(operation+'-preserved.app'))
                self.assertFalse(self.installed.exists())
                shutil.copytree(self.candidate_path, self.installed)
                self.observe_paired_success(operation, stages, removal=removal)

    def test_post_upgrade_remove_and_exact_restore_preserve_explicit_create_limits(self):
        keys = ('raw_cells', 'metadata_read_bytes', 'metadata_hash_bytes', 'checks',
                'auxiliary_bytes', 'auxiliary_io_bytes')
        old_budget = {'explicit': {key: (index+1)*4096 for index, key in enumerate(keys)}}
        new_budget = {'explicit': {key: (index+1)*8192 for index, key in enumerate(keys)}}
        old_workspace, old_stage = self.staged_upgrade(budget=old_budget)
        self.assert_completed_create_policy(old_workspace, old_stage, old_budget)
        self.finish_upgrade_cli()
        seed, = (self.store/'seeds').iterdir()
        candidate = o.upgrade_authority(self.session, 'candidate')
        new_workspace, new_stage = self.add_completed_create(seed.name, candidate,
            workspace='3'*32, transaction='4'*32, budget=new_budget)
        self.assert_completed_create_policy(new_workspace, new_stage, new_budget)
        stages = ((old_workspace, old_stage, 'predecessor'), (new_workspace, new_stage, 'candidate'))
        budgets = {str(old_stage): old_budget, str(new_stage): new_budget}
        removal = self.post_upgrade_removal(self.observe_paired_success('remove', stages, budgets=budgets))
        for operation in ('reinstall', 'restore'):
            with self.subTest(operation=operation):
                self.installed.rename(self.base/(operation+'-preserved.app'))
                shutil.copytree(self.candidate_path, self.installed)
                self.observe_paired_success(operation, stages, removal=removal, budgets=budgets)

    def test_staged_old_installed_refuses_coherent_current_create_budget(self):
        native, stage = self.staged_upgrade(budget=CANDIDATE_CREATE_BUDGET)
        self.assert_completed_create_policy(native, stage, CANDIDATE_CREATE_BUDGET)
        self.assertEqual(o.app_inventory(self.installed), self.session['old']['inventory'])
        controls = self.snapshot(stage)
        store = self.assert_staged_observer_refusal('prepare', 'request-budget', stage)
        self.assertEqual(store['omitted'], [str(stage)])
        self.assertEqual(self.snapshot(stage), controls)
        self.assertFalse(list(self.controls.glob('step-*.json')))

    def test_post_upgrade_remove_refuses_coherent_old_budget_on_candidate_create(self):
        self.assert_candidate_budget_refused(PREDECESSOR_CREATE_BUDGET)

    def test_post_upgrade_remove_refuses_previous_default_on_candidate_create(self):
        self.assert_candidate_budget_refused(PREVIOUS_CREATE_BUDGET)

    def assert_candidate_budget_refused(self, budget):
        old_workspace, old_stage = self.staged_upgrade()
        self.finish_upgrade_cli()
        seed, = (self.store/'seeds').iterdir()
        candidate = o.upgrade_authority(self.session, 'candidate')
        workspace, stage = self.add_completed_create(seed.name, candidate, workspace='3'*32,
            transaction='4'*32, budget=budget)
        writer = self.assert_completed_create_policy(workspace, stage, budget)
        self.assertEqual(writer['spec']['runtime'], self.session['candidate']['store_runtime'])
        self.assert_completed_create_policy(old_workspace, old_stage, PREDECESSOR_CREATE_BUDGET)
        baseline = json.loads((self.controls/'baseline.json').read_bytes())
        inherited = o.completed_stages(baseline['roots'][-1])
        self.assertEqual([row['path'] for row in inherited], [str(old_stage)])
        self.assertNotIn(str(stage), [row['path'] for row in inherited])
        upgrade_before = self.snapshot(self.controls)
        controls_before = self.snapshot(stage)
        result, report, controls = self.observe_maintenance('remove', self.post_upgrade_authority('remove'))
        self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), (result, report))
        self.assertIs(result['cleanup_complete'], True)
        self.assertIsNotNone(report, result)
        self.assertIs(report['maintenance_clearance'], False)
        self.assertIs(report.get('store_access_eligible', False), False)
        store = report['roots'][-1]
        blocker, = store['blockers']
        self.assertEqual((blocker['code'], blocker['path']), ('creation-stage-budget', str(stage)))
        self.assertIn(str(stage), store['omitted'])
        recognized = o.completed_stages(store)
        self.assertEqual([row['path'] for row in recognized], [str(old_stage)])
        self.assertEqual(recognized[0]['provenance'], 'predecessor')
        self.assertEqual(self.snapshot(self.controls), upgrade_before)
        self.assertEqual(self.snapshot(stage), controls_before)
        self.assertFalse((controls/'result.json').exists())

    def test_post_upgrade_remove_recognizes_empty_stage_baseline(self):
        self.finish_upgrade_cli()
        baseline = json.loads((self.controls/'baseline.json').read_bytes())
        self.assertEqual(o.completed_stages(baseline['roots'][-1]), [])
        self.observe_paired_success('remove', ())

    def assert_paired_preflight_refusal(self, operation, authorized, controls, code):
        loads = self.validators.call_count
        with patch.object(o, 'fresh_activity', side_effect=AssertionError('unexpected activity')) as activity:
            result, report, _ = self.observe_maintenance(operation, authorized, controls=controls)
        self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), result)
        self.assertEqual(result['error']['code'], code, result)
        self.assertIsNone(report)
        activity.assert_not_called()
        self.assertEqual(self.validators.call_count, loads)

    def test_repeated_prepare_preserves_completed_upgrade_for_paired_removal(self):
        self.finish_upgrade_cli()
        completed = self.snapshot(self.controls)
        result = self.invoke_upgrade_cli('prepare', self.session)
        self.assertEqual((result['exit_code'], result['error']['code']), (1, 'retention-not-empty'))
        self.assertEqual(self.snapshot(self.controls), completed)
        self.observe_paired_success('remove', ())

    def test_paired_output_flock_precedes_listing_and_holds_through_commit(self):
        import errno
        import fcntl

        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        history_before = self.snapshot(self.controls)
        controls = self.base/'paired-output'
        controls.mkdir(mode=0o700)
        output_before = self.snapshot(controls)
        identity = self.ident(controls)
        flock = fcntl.flock
        listdir = os.listdir
        write = o.Retention.write
        close = o.Retention.close
        busy = True
        locked_fd = None
        events = []

        def output_flock(fd, operation):
            nonlocal locked_fd
            if o.fd_identity(fd) != identity:
                return flock(fd, operation)
            if operation == fcntl.LOCK_UN:
                self.assertEqual(fd, locked_fd)
                locked_fd = None
                return
            self.assertEqual(operation, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIsNone(locked_fd)
            events.append('lock')
            if busy:
                raise BlockingIOError(errno.EWOULDBLOCK, 'inert output contention')
            locked_fd = fd

        def output_listdir(path):
            if type(path) is int and o.fd_identity(path) == identity:
                self.assertEqual(path, locked_fd)
                events.append('listdir')
            return listdir(path)

        def output_write(retention, name, *args, **kwargs):
            if retention.path == controls:
                self.assertEqual(retention.fd, locked_fd)
            digest = write(retention, name, *args, **kwargs)
            if retention.path == controls and name == 'observation.json':
                self.assertEqual(retention.fd, locked_fd)
                events.append('commit')
            return digest

        def output_close(retention):
            nonlocal locked_fd
            close(retention)
            if retention.path == controls:
                locked_fd = None

        with patch.object(fcntl, 'flock', side_effect=output_flock), \
             patch.object(os, 'listdir', side_effect=output_listdir), \
             patch.object(o.Retention, 'write', output_write), \
             patch.object(o.Retention, 'close', output_close):
            for contender in (authorized, self.same_artifact_authority()):
                with self.subTest(schema=contender['schema']):
                    self.assert_paired_preflight_refusal('remove', contender, controls, 'upgrade-transaction-busy')
                    self.assertEqual(events, ['lock'])
                    self.assertFalse((controls/'failure.json').exists())
                    self.assertEqual(self.snapshot(controls), output_before)
                    events.clear()
            busy = False
            result, report, _ = self.observe_maintenance('remove', authorized, controls=controls)
        self.assertEqual((result['status'], result['exit_code']), ('no-known-blockers-at-observation', 0), result)
        self.assertEqual(result['observation_sha256'], self.file_digest(controls/'observation.json'))
        self.assertIsNotNone(report)
        self.assertIsNone(locked_fd)
        self.assertEqual(events.count('lock'), 1)
        self.assertEqual(events.count('commit'), 1)
        self.assertEqual(events[0], 'lock')
        self.assertLess(events.index('listdir'), events.index('commit'))
        self.assertEqual(self.snapshot(self.controls), history_before)

    def test_paired_output_within_upgrade_attempt_or_removal_refuses_before_writes(self):
        self.finish_upgrade_cli()
        removal_controls = self.observe_paired_success('remove', ())
        removal = self.post_upgrade_removal(removal_controls)
        attempt = self.controls/self.upgrade_step(1)['attempt']
        for operation, parent in (('remove', attempt), ('restore', removal_controls)):
            with self.subTest(operation=operation):
                controls = parent/'nested-output'
                controls.mkdir(mode=0o700)
                upgrade_before = self.snapshot(self.controls)
                removal_before = self.snapshot(removal_controls)
                authorized = self.post_upgrade_authority(
                    operation, removal=removal if operation == 'restore' else None)
                self.assert_paired_preflight_refusal(operation, authorized, controls, 'retention-overlaps-history')
                self.assertEqual(self.snapshot(self.controls), upgrade_before)
                self.assertEqual(self.snapshot(removal_controls), removal_before)
                controls.rmdir()

    def test_paired_installed_app_within_store_refuses_before_activity_or_validators(self):
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        installed = self.store/self.installed.name
        self.installed.rename(installed)
        controls = self.base/'paired-output'
        controls.mkdir(mode=0o700)
        history_before = self.snapshot(self.controls)
        store_before = self.snapshot(self.store)
        with patch.object(o, 'APP', str(installed)):
            self.assert_paired_preflight_refusal('remove', authorized, controls, 'upgrade-artifact-overlaps-store')
        self.assertEqual(self.snapshot(self.controls), history_before)
        self.assertEqual(self.snapshot(self.store), store_before)

    def test_post_upgrade_remove_accepts_exact_pretty_printed_upgrade_authorizations(self):
        self.finish_upgrade_cli(pretty=True)
        authorized = self.post_upgrade_authority('remove')
        for index, phase in enumerate(('prepare', 'publish', 'verify')):
            with self.subTest(phase=phase):
                raw = (self.base/('cli-'+phase+'.json')).read_bytes()
                self.assertNotEqual(raw, o.json_bytes(json.loads(raw)))
                attempt = self.controls/self.upgrade_step(index)['attempt']
                self.assertEqual((attempt/'authorization.json').read_bytes(), raw)
                self.assertEqual(authorized['upgrade']['phases'][index]['authorization_sha256'],
                                 hashlib.sha256(raw).hexdigest())
                if phase == 'prepare':
                    self.assertEqual((self.controls/'authorization.json').read_bytes(), raw)
        self.observe_paired_success('remove', ())

    def test_post_upgrade_remove_refuses_reformatted_attempt_activity(self):
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        attempt = self.controls/self.upgrade_step(1)['attempt']
        activity = attempt/'activity.json'
        original = activity.read_bytes()
        observation = json.loads((attempt/'observation.json').read_bytes())
        self.assertEqual(original, o.json_bytes(observation['activity']))
        activity.write_bytes(original+b'\n')
        self.assertEqual(json.loads(activity.read_bytes()), observation['activity'])
        history_before = self.snapshot(self.controls)
        result, report, _ = self.observe_maintenance('remove', authorized)
        self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), (result, report))
        self.assertEqual(result['error']['code'], 'post-upgrade-pin', result)
        self.assertEqual(result['error']['path'], str(activity))
        self.assertEqual(self.snapshot(self.controls), history_before)

    def test_post_upgrade_remove_and_restore_preserve_repeated_explicit_root_order(self):
        workspace, stage = self.staged_upgrade()
        roots = [str(self.store), str(self.store)]
        self.finish_upgrade_cli(roots=roots)
        stages = ((workspace, stage, 'predecessor'),)
        controls = self.observe_paired_success('remove', stages, roots=roots)
        removal = self.post_upgrade_removal(controls)
        self.installed.rename(self.base/'removed.app')
        shutil.copytree(self.candidate_path, self.installed)
        self.observe_paired_success('restore', stages, removal=removal, roots=roots)

    def test_post_upgrade_restore_refuses_changed_valid_lifecycle_after_removal(self):
        workspace, stage = self.staged_upgrade()
        self.finish_upgrade_cli()
        controls = self.observe_paired_success('remove', ((workspace, stage, 'predecessor'),))
        removal = self.post_upgrade_removal(controls)
        self.installed.rename(self.base/'removed.app')
        shutil.copytree(self.candidate_path, self.installed)
        lifecycle = self.store/'lifecycle'/(workspace.name+'.json')
        state = json.loads(lifecycle.read_bytes())
        original_sha256 = self.file_digest(lifecycle)
        self.assertNotEqual(state['generation'], 'e'*32)
        lifecycle.write_bytes(o.json_bytes(dict(state, generation='e'*32)))
        changed_sha256 = self.file_digest(lifecycle)
        self.assertNotEqual(changed_sha256, original_sha256)
        upgrade_before = self.snapshot(self.controls)
        removal_before = self.snapshot(controls)
        store_before = self.snapshot(self.store)
        authorized = self.post_upgrade_authority('restore', removal=removal)
        result, report, _ = self.observe_maintenance('restore', authorized)
        self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), (result, report))
        self.assertIsNotNone(report, result)
        self.assertEqual([blocker['code'] for blocker in report['blockers']], ['post-upgrade-removal'])
        store = report['roots'][-1]
        self.assertTrue(o.complete_root(store, authorized['roots'][-1]))
        entry = next(row for row in store['entries'] if row['path'] == str(lifecycle))
        self.assertEqual(entry['status'], 'workspace-lifecycle')
        self.assertEqual(entry['sha256'], changed_sha256)
        self.assertEqual(self.snapshot(self.controls), upgrade_before)
        self.assertEqual(self.snapshot(controls), removal_before)
        self.assertEqual(self.snapshot(self.store), store_before)

    def assert_post_upgrade_refusal(self, operation, authorized, *reasons, explicit=True):
        result, report, _ = self.observe_maintenance(operation, authorized, explicit=explicit)
        self.assertEqual((result['status'], result['exit_code']), ('blocked', 1), (result, report))
        blockers = [result.get('error') or {}]
        if report is not None:
            blockers.extend(report.get('blockers', []))
            for root in report.get('roots', []):
                blockers.extend(root.get('blockers', []))
            self.assertFalse(report.get('store_access_eligible', False))
            self.assertFalse((report.get('software_plan') or {}).get('store_access_eligible', False))
        codes = [blocker.get('code', '') for blocker in blockers]
        prefixes = tuple('post-upgrade-'+reason for reason in reasons)
        self.assertTrue(any(code == prefix or code.startswith(prefix+'-')
                            for code in codes for prefix in prefixes), (prefixes, result, report))

    def test_post_upgrade_remove_rechecks_current_activity_before_commit(self):
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        collect = o.fresh_activity

        def alter_activity(retention, *args):
            activity = collect(retention, *args)
            path = retention.path/'activity.json'
            path.write_bytes(path.read_bytes()+b'\n')
            return activity

        with patch.object(o, 'fresh_activity', side_effect=alter_activity) as changed:
            result, report, controls = self.observe_maintenance('remove', authorized)
        changed.assert_called_once()
        self.assertEqual((result['exit_code'], result['error']['code']), (1, 'post-upgrade-pin'))
        self.assertIsNone(report)
        self.assertFalse((controls/'observation.json').exists())

    def test_post_upgrade_restore_refuses_removal_finished_before_activity(self):
        self.finish_upgrade_cli()
        controls = self.observe_paired_success('remove', ())
        observation = controls/'observation.json'
        report = json.loads(observation.read_bytes())
        report['finished_ns'] = report['activity']['observed_ns'] - 1
        observation.write_bytes(o.serialize(report))
        result = controls/'result.json'
        data = json.loads(result.read_bytes())
        data['observation_sha256'] = self.file_digest(observation)
        result.write_bytes((json.dumps(data, sort_keys=True)+'\n').encode())
        authorized = self.post_upgrade_authority('restore', removal=self.post_upgrade_removal(controls))
        self.assert_post_upgrade_refusal('restore', authorized, 'history')

    def test_post_upgrade_remove_refuses_repinned_incomplete_final_cleanup(self):
        self.finish_upgrade_cli()
        verify = self.controls/'verify-result.json'
        result = json.loads(verify.read_bytes())
        self.assertEqual(result['step_sha256'], self.file_digest(self.controls/'step-0002.json'))
        # The final controller close occurs after the verify step has been committed.
        result['cleanup_complete'] = False
        verify.write_bytes(o.json_bytes(result))
        authorized = self.post_upgrade_authority('remove')
        self.assert_post_upgrade_refusal('remove', authorized, 'history', 'chain')

    def test_post_upgrade_remove_refuses_same_json_under_stale_phase_pin(self):
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        publish = self.controls/self.upgrade_step(1)['attempt']/'observation.json'
        original = publish.read_bytes()
        publish.write_bytes(original+b'\n')
        self.assertEqual(json.loads(publish.read_bytes()), json.loads(original))
        self.assertNotEqual(self.file_digest(publish), authorized['upgrade']['phases'][1]['observation_sha256'])
        self.assert_post_upgrade_refusal('remove', authorized, 'pin')

    def test_post_upgrade_remove_refuses_unclosed_attempt(self):
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        (self.controls/('attempt-'+'0'*32)).mkdir(mode=0o700)
        self.assert_post_upgrade_refusal('remove', authorized, 'history', 'chain')

    def test_post_upgrade_remove_refuses_broken_window_with_empty_stage_baseline(self):
        self.finish_upgrade_cli()
        baseline = json.loads((self.controls/'baseline.json').read_bytes())
        self.assertEqual(o.completed_stages(baseline['roots'][-1]), [])
        verify = self.controls/self.upgrade_step(2)['attempt']/'authorization.json'
        session = json.loads(verify.read_bytes())
        session['history']['continuous_downtime'] = False
        verify.write_bytes(o.json_bytes(session))
        authorized = self.post_upgrade_authority('remove')
        self.assert_post_upgrade_refusal('remove', authorized, 'history', 'chain', 'authority')

    def test_post_upgrade_remove_refuses_mixed_post_verify_actors(self):
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        predecessor = self.session['old']['artifact']['id']
        for field in ('since_verify_executables', 'since_verify_writers'):
            authorized['lineage'][field].append(predecessor)
        self.assert_post_upgrade_refusal('remove', authorized, 'history', 'authority')

    def test_post_upgrade_remove_refuses_cli_root_scope_change(self):
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        self.assert_post_upgrade_refusal('remove', authorized, 'authority', 'coverage', 'chain', explicit=False)

    def test_post_upgrade_remove_refuses_inherited_stage_without_owner(self):
        workspace, stage = self.staged_upgrade()
        self.finish_upgrade_cli()
        authorized = self.post_upgrade_authority('remove')
        workspace.rename(self.base/'withdrawn-workspace')
        lifecycle = self.store/'lifecycle'/(workspace.name+'.json')
        lifecycle.rename(self.base/'withdrawn-lifecycle.json')
        self.assertTrue(stage.is_dir())
        self.assert_post_upgrade_refusal('remove', authorized, 'stage', 'coverage')

    def test_post_upgrade_reinstall_and_restore_refuse_missing_or_stale_removal(self):
        self.finish_upgrade_cli()
        removal_controls = self.observe_paired_success('remove', ())
        removal = self.post_upgrade_removal(removal_controls)
        stale = dict(removal, nonce='d'*32)
        self.assertNotEqual(removal['nonce'], stale['nonce'])
        for operation in ('reinstall', 'restore'):
            self.installed.rename(self.base/(operation+'-preserved.app'))
            self.assertFalse(self.installed.exists())
            shutil.copytree(self.candidate_path, self.installed)
            for proof, reasons in ((None, ('removal', 'authority')), (stale, ('removal', 'chain'))):
                with self.subTest(operation=operation, evidence='missing' if proof is None else 'stale nonce'):
                    authorized = self.post_upgrade_authority(operation, removal=proof)
                    self.assert_post_upgrade_refusal(operation, authorized, *reasons)

    def test_staged_native_upgrade_refuses_coherent_candidate_discovery_version_for_old(self):
        native, stage = self.staged_upgrade(discovery_fault='mismatched-version')
        preflight = json.loads((native/'native-create.json').read_bytes())['writer']['preflight']
        discover = preflight['helpers'][1]
        stdout = Path(discover['stdout']).read_bytes()
        self.assertEqual(discover['output_bytes'], len(stdout)+Path(discover['stderr']).stat().st_size)
        archive = json.loads((stage/'discovery/record.json').read_bytes())
        self.assertEqual(json.loads(stdout), archive['discovery'])
        self.assertEqual(archive['discovery'], preflight['discovery'])
        module = preflight['discovery']['modules'][0]
        old_info = plistlib.loads((self.installed/self.extension_member).read_bytes())
        self.assertEqual(module['version'], self.session['candidate']['build']['bundle_version'])
        self.assertNotEqual(module['version'], old_info['CFBundleVersion'])
        self.assertEqual(module['minimum_os'], old_info['LSMinimumSystemVersion'])
        store = self.assert_staged_observer_refusal('prepare', 'creation-stage-discovery', stage)
        self.assertEqual(store['omitted'], [str(stage)])
        entries = {row['path']: row['status'] for row in store['entries']}
        self.assertNotIn(str(stage), entries)
        self.assertEqual(entries[str(native)], 'recognized-offline-native')

    def test_staged_native_upgrade_refuses_substituted_create_stage(self):
        native, stage = self.staged_upgrade()
        saved = self.base/'original-stage'
        stage.rename(saved)
        shutil.copytree(saved, stage)
        self.assertNotEqual(self.ident(stage), self.ident(saved))
        store = self.assert_staged_observer_refusal('prepare', 'creation-stage-identity', stage)
        self.assertEqual(store['omitted'], [str(stage)])
        entries = {row['path']: row['status'] for row in store['entries']}
        self.assertNotIn(str(stage), entries)
        self.assertEqual(entries[str(native)], 'recognized-offline-native')

    def test_staged_native_upgrade_refuses_entire_stage_removed_after_prepare(self):
        native, stage = self.staged_upgrade()
        prepared = self.invoke_upgrade_cli('prepare')
        self.assertEqual(prepared.get('next_action'), 'prepared-request-publication', prepared)
        request = json.loads((self.controls/'request.json').read_bytes())
        baseline = json.loads((self.controls/'baseline.json').read_bytes())
        self.assert_staged_observation(baseline, request, native, stage)
        stage.rename(self.base/'original-stage')
        _, attempts = self.assert_staged_refusal('publish', 'upgrade-stage-set-changed')
        attempt, = attempts
        report = json.loads((attempt/'observation.json').read_bytes())
        self.assertEqual(report['declared_roots'], self.upgrade_roots())
        self.assertIs(report['complete'], True)
        store = report['roots'][-1]
        self.assertEqual(store['physical_identity'], baseline['roots'][-1]['physical_identity'])
        self.assertEqual(store['blockers'], [])
        self.assertEqual(store['omitted'], [])
        entries = {row['path']: row['status'] for row in store['entries']}
        self.assertNotIn(str(stage), entries)
        self.assertEqual(entries[str(native)], 'recognized-offline-native')

    def test_upgrade_root_coverage_requires_unchanged_completed_create_stages(self):
        native, stage = self.staged_upgrade()
        literal = str(self.store)
        prepared = self.invoke('prepare', roots=[literal, literal])
        self.assertEqual(prepared['next_action'], 'prepared-request-publication')
        request = json.loads((self.controls/'request.json').read_bytes())
        baseline = json.loads((self.controls/'baseline.json').read_bytes())
        attempt = self.controls/self.upgrade_step(0)['attempt']
        report = json.loads((attempt/'observation.json').read_bytes())
        self.assertEqual(request['roots'][-2:], [self.upgrade_roots()[-1]] * 2)
        self.assertEqual(report['roots'][-1]['duplicate_of'], literal)
        o.upgrade_root_coverage(report, request, baseline)

        empty_baseline = copy.deepcopy(baseline)
        last = empty_baseline['roots'][-1]
        last['entries'] = [row for row in last['entries'] if row['path'] != str(stage)]
        entries = report['roots'][-1]['entries']
        index, = (i for i, row in enumerate(entries) if row['path'] == str(stage))
        alternate_owner, = (path for path in native.parent.iterdir() if path != native)
        spec = stage/'create-spec.json'
        hashes = dict(entries[index]['control_hashes'])
        hashes[str(spec.relative_to(self.store))] = hashes[str((native/'meta.json').relative_to(self.store))]
        for case, changes in (
            ('addition', {}),
            ('removal', None),
            ('workspace', dict(workspace=alternate_owner.name)),
            ('owner identity', dict(owner_identity=self.ident(alternate_owner))),
            ('payload identity', dict(payload_identity=self.ident(spec))),
            ('control hash', dict(control_hashes=hashes)),
        ):
            with self.subTest(case=case):
                changed = copy.deepcopy(report)
                last_entries = changed['roots'][-1]['entries']
                if changes is None:
                    del last_entries[index]
                else:
                    last_entries[index].update(changes)
                original = empty_baseline if case == 'addition' else baseline
                with self.assertRaises(o.Refusal) as caught:
                    o.upgrade_root_coverage(changed, request, original)
                self.assertEqual(caught.exception.code, 'upgrade-stage-set-changed')

    def test_staged_native_upgrade_refuses_tampered_committed_predecessor_plist(self):
        self.staged_upgrade()
        prepared = self.invoke_upgrade_cli('prepare')
        self.assertEqual(prepared.get('next_action'), 'prepared-request-publication', prepared)
        published = self.invoke_upgrade_cli('publish')
        self.assertEqual(published.get('candidate_access'), 'possible', published)
        witness = self.controls/self.upgrade_step(0)['attempt']/'predecessor-extension.plist'
        original = witness.read_bytes()
        self.assertEqual(original, (self.installed/self.extension_member).read_bytes())
        self.assertTrue(original.endswith(b'\n'))
        witness.write_bytes(original[:-1]+b' ')
        changed = witness.read_bytes()
        self.assertEqual(len(changed), len(original))
        self.assertNotEqual(changed, original)
        self.assertEqual(plistlib.loads(changed), plistlib.loads(original))
        self.install_candidate()
        session = self.verification_session(candidate_access='possible')
        result, attempts = self.assert_staged_refusal('verify', 'upgrade-root-coverage', session)
        attempt, = attempts
        report = json.loads((attempt/'observation.json').read_bytes())
        self.assertEqual(report['declared_roots'], self.upgrade_roots())
        self.assertEqual(report['blockers'], [])
        blocker, = report['roots'][-1]['blockers']
        self.assertEqual(blocker['code'], 'upgrade-extension-digest', result)
        self.assertEqual(blocker['path'], str(witness))

    def test_staged_native_upgrade_refuses_missing_required_old_validator_module(self):
        module = '_native_create_authority'
        self.staged_upgrade(missing_old_module=module)
        self.assertEqual(o.app_inventory(self.installed), self.session['old']['inventory'])
        self.assert_staged_observer_refusal('prepare', 'validator-module-missing-or-ambiguous', module)

    def test_staged_native_upgrade_refuses_verify_without_committed_publish(self):
        self.staged_upgrade()
        prepared = self.invoke_upgrade_cli('prepare')
        self.assertEqual(prepared.get('next_action'), 'prepared-request-publication', prepared)
        self.assertFalse((self.controls/'step-0001.json').exists())
        self.install_candidate()
        session = self.verification_session(candidate_access='possible')
        self.assert_staged_refusal('verify', 'upgrade-stage-history', session)

    def test_staged_native_upgrade_refuses_verify_after_continuity_lost(self):
        self.staged_upgrade()
        prepared = self.invoke_upgrade_cli('prepare')
        self.assertEqual(prepared.get('next_action'), 'prepared-request-publication', prepared)
        published = self.invoke_upgrade_cli('publish')
        self.assertEqual(published.get('next_action'),
                         'finder-preserve-predecessor-and-install-exact-candidate', published)
        step = self.upgrade_step(1)
        self.assertEqual((step['phase'], step['installed_state'], step['candidate_access']),
                         ('publish', 'old', 'possible'))
        self.install_candidate()
        session = self.verification_session(candidate_access='possible', continuous_downtime=False)
        self.assert_staged_refusal('verify', 'upgrade-stage-history', session)

    def assert_staged_return_after_predecessor_repair(self, phase):
        native, stage = self.staged_upgrade()
        before = self.snapshot(self.store)
        old, candidate = self.session['old'], self.session['candidate']

        prepared = self.invoke_upgrade_cli('prepare')
        self.assertEqual(prepared.get('next_action'), 'prepared-request-publication', prepared)
        request_path = self.controls/'request.json'
        baseline_path = self.controls/'baseline.json'
        request_bytes, baseline_bytes = request_path.read_bytes(), baseline_path.read_bytes()
        request = json.loads(request_bytes)
        self.assertEqual(request['roots'], self.upgrade_roots())
        self.assert_staged_observation(json.loads(baseline_bytes), request, native, stage)

        published = self.invoke_upgrade_cli('publish')
        self.assertEqual(published.get('next_action'),
                         'finder-preserve-predecessor-and-install-exact-candidate', published)
        self.install_candidate()
        candidate_session = self.verification_session(candidate_access='possible')
        verified = self.invoke_upgrade_cli('verify', candidate_session)
        self.assertEqual(verified.get('next_action'), 'verify-settings-discovery-and-command-link', verified)

        shutil.rmtree(self.installed)
        shutil.copytree(self.old_path, self.installed)
        self.assertEqual(o.app_inventory(self.installed), old['inventory'])
        old_session = self.authority_now(last_installed=old['artifact']['id'], candidate_access='possible')
        repaired = self.invoke_upgrade_cli('resume', old_session)
        self.assertEqual(repaired.get('next_action'), 'finder-repair-exact-candidate-at-fixed-path', repaired)
        steps = [self.upgrade_step(index) for index in range(4)]
        self.assertEqual([(step['phase'], step['installed_state'], step['candidate_access']) for step in steps],
                         [('prepare', 'old', 'none'), ('publish', 'old', 'possible'),
                          ('verify', 'candidate', 'possible'), ('resume', 'old', 'possible')])
        repair = steps[-1]
        self.assertEqual(repair['previous_sha256'], verified['step_sha256'])
        self.assertEqual(o.app_inventory(self.installed), old['inventory'])
        # Existing uncertainty or an orphaned attempt would mask the repair history.
        self.assertEqual({path.name for path in self.controls.glob('attempt-*')},
                         {step['attempt'] for step in steps})
        self.assert_staged_observation(
            json.loads((self.controls/repair['attempt']/'observation.json').read_bytes()),
            request, native, stage)

        self.install_candidate()
        self.assertEqual(o.app_inventory(self.installed), candidate['inventory'])
        session = self.verification_session(candidate_access='possible', continuous_downtime=True)
        self.assertEqual(session['cooperation'], request['cooperation'])
        if phase == 'verify':
            self.assert_staged_refusal('verify', 'upgrade-stage-history', session)
        else:
            resumed = self.invoke_upgrade_cli('resume', session)
            self.assertEqual((resumed['status'], resumed['exit_code']), ('manual-step-ready', 0), resumed)
            self.assertEqual(resumed['next_action'], 'verify-exact-candidate-software-only')
            self.assertEqual(resumed['candidate_access'], 'unknown')
            self.assertIs(resumed['store_access_eligible'], False)
            self.assertIs(resumed['maintenance_clearance'], False)
            self.assertIs(resumed['cleanup_complete'], True)
            step = self.upgrade_step(4)
            self.assertEqual((step['phase'], step['installed_state'], step['candidate_access'], step['next_action']),
                             ('resume', 'candidate', 'unknown', 'verify-exact-candidate-software-only'))
            self.assertEqual(step['previous_sha256'], repaired['step_sha256'])
            self.assert_staged_observation(
                json.loads((self.controls/step['attempt']/'observation.json').read_bytes()),
                request, native, stage)

        self.assertEqual(request_path.read_bytes(), request_bytes)
        self.assertEqual(baseline_path.read_bytes(), baseline_bytes)
        self.assertEqual(self.snapshot(self.store), before)
        self.assertEqual(o.app_inventory(self.old_path), old['inventory'])
        self.assertEqual(o.app_inventory(self.candidate_path), candidate['inventory'])
        self.assertEqual(o.app_inventory(self.installed), candidate['inventory'])

    def test_staged_native_upgrade_refuses_verify_after_predecessor_repair(self):
        self.assert_staged_return_after_predecessor_repair('verify')

    def test_staged_native_upgrade_resumes_software_only_after_predecessor_repair(self):
        self.assert_staged_return_after_predecessor_repair('resume')

    def test_upgrade_retention_contention_refuses_until_release_and_holds_through_commit(self):
        import fcntl

        self.staged_upgrade()
        before = self.snapshot(self.store)
        lock = fcntl.LOCK_EX | fcntl.LOCK_NB
        flock = fcntl.flock
        write = o.Retention.write
        observe = o.observe
        directory_identity = self.ident(self.controls)
        contender = os.open(self.controls, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            def nonblocking_flock(fd, operation):
                # Fail before an accidental blocking acquisition can hang the fixture.
                if o.fd_identity(fd) == directory_identity and operation != fcntl.LOCK_UN:
                    self.assertEqual(operation, lock)
                return flock(fd, operation)

            def observe_while_locked(*args, **kwargs):
                with self.assertRaises(BlockingIOError):
                    flock(contender, lock)
                return observe(*args, **kwargs)

            def write_and_check_lock(retention, name, *args, **kwargs):
                digest = write(retention, name, *args, **kwargs)
                if retention.path == self.controls and name.startswith('step-'):
                    # The independent descriptor still contends after durable write and readback.
                    with self.assertRaises(BlockingIOError):
                        flock(contender, lock)
                return digest

            for index, (phase, action) in enumerate((
                ('prepare', 'prepared-request-publication'),
                ('publish', 'finder-preserve-predecessor-and-install-exact-candidate'),
            )):
                with self.subTest(phase=phase):
                    session = self.authority_now()
                    names = set(self.controls.iterdir())
                    flock(contender, lock)
                    try:
                        with patch.object(fcntl, 'flock', side_effect=nonblocking_flock), \
                             patch.object(o, 'private_json', wraps=o.private_json) as read_control:
                            _, attempts = self.assert_staged_refusal(phase, 'upgrade-transaction-busy', session)
                        read_control.assert_not_called()
                        self.assertEqual(attempts, set())
                        self.assertFalse((self.controls/'failure.json').exists())
                        self.assertEqual(set(self.controls.iterdir()), names)
                    finally:
                        flock(contender, fcntl.LOCK_UN)

                    with patch.object(o.Retention, 'write', write_and_check_lock), \
                         patch.object(o, 'observe', side_effect=observe_while_locked) as observed:
                        result = self.invoke_upgrade_cli(phase, session)
                    observed.assert_called_once()
                    self.assertEqual((result['status'], result['exit_code']), ('manual-step-ready', 0), result)
                    self.assertEqual(result['next_action'], action)
                    step = self.upgrade_step(index)
                    self.assertEqual(result['step_sha256'], o.retained_digest(step))
                    flock(contender, lock)
                    flock(contender, fcntl.LOCK_UN)
                    self.assertEqual(self.snapshot(self.store), before)
        finally:
            os.close(contender)

    def test_admitted_loader_rejects_changed_missing_ambient_and_outside_closure(self):
        import types
        package=self.installed/'Contents/Resources/Runtime/CLI/lib/python3.13/site-packages/stallionfs'
        path=package/'_native_binding.py';original=path.read_bytes()
        for fault in ('changed','missing','ambient','outside'):
            with self.subTest(fault=fault):
                release=copy.deepcopy(self.session['old'])
                if fault=='changed':path.write_bytes(original+b'\n')
                elif fault=='missing':release['inventory']=[row for row in release['inventory'] if row['path']!=str(path.relative_to(self.installed))]
                elif fault=='ambient':sys.modules['stallionfs']=types.ModuleType('stallionfs')
                else:
                    path.write_bytes(original+b'\nimport stallionfs.images\n')
                    row=next(row for row in release['inventory'] if row['path']==str(path.relative_to(self.installed)))
                    row['sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
                try:
                    with self.assertRaisesRegex(o.Refusal,{'changed':'module-digest','missing':'module-missing',
                            'ambient':'import-origin','outside':'outside-closure'}[fault]):
                        with self.loaded(release):self.fail('invalid loader reached consumer')
                finally:
                    path.write_bytes(original)
                    if fault=='ambient':sys.modules.pop('stallionfs',None)
                self.assertFalse(any(n=='stallionfs' or n.startswith('stallionfs.') for n in sys.modules))

    def test_orphan_lifecycle_and_live_hosting_change_refuse_without_action(self):
        _,seed=self.ordinary('folder');path=self.native_object(seed)
        orphan=self.store/'lifecycle'/('d'*32+'.json')
        self.save(orphan,dict(id='d'*32))
        with self.assertRaisesRegex(o.Refusal,'root-coverage'):self.invoke('prepare')
        orphan.unlink();self.controls=self.base/'hosting-controls';self.controls.mkdir(mode=0o700)
        real=self.loaded
        @__import__('contextlib').contextmanager
        def changing(release):
            with real(release) as validators:
                original=validators.scan.hosting_identity;calls=[]
                def hosting(fd):
                    calls.append(fd);result=original(fd)
                    if len(calls)>3:result['volume_uuid']='98765432-1234-1234-1234-123456789abc'
                    return result
                validators.scan.hosting_identity=hosting
                yield validators
                self.assertGreater(len(calls),3)
        self.validators.side_effect=changing
        with self.assertRaisesRegex(o.Refusal,'root-coverage'):self.invoke('prepare')
        self.assertFalse((self.controls/'step-0000.json').exists())

    def test_attachment_capture_and_global_refusal_contract(self):
        import time
        request=dict(acquisition=dict(acquired_ns=1),cooperation=dict(boot_id='boot'))
        for images in ([],[{'image-path':'/unrelated/image.dmg','system-entities':[{'dev-entry':'/dev/disk42'}]}],
                       [{'image-path':'/unfollowed/alias.sparseimage','system-entities':[{'dev-entry':'/dev/disk43'}]}]):
            data=plistlib.dumps(dict(images=images))
            receipt=dict(argv=['/usr/bin/hdiutil','info','-plist'],complete=True,cleanup_complete=True,
                reaped=True,streams_eof=True,returncode=0,collector_error=None,started_ns=2,finished_ns=3,
                output_bytes=len(data),output_sha256=hashlib.sha256(data).hexdigest())
            result=o.attachment_inventory(data,receipt,request)
            self.assertEqual(result['detached'],not images);self.assertEqual(result['boot_id'],'boot')
            for field,value in (('started_ns',0),('complete',False),('reaped',False),('streams_eof',False),
                                ('cleanup_complete',False),('returncode',1),('output_sha256','0'*64)):
                with self.subTest(field=field),self.assertRaisesRegex(o.Refusal,'image-inventory-capture'):
                    o.attachment_inventory(data,dict(receipt,**{field:value}),request)
        data=plistlib.dumps({'images':[]})
        for fault in ('none','timeout','readback'):
            directory=self.base/('capture-'+fault);directory.mkdir(mode=0o700);retained=o.Retention(directory)
            readfd,writefd=os.pipe();os.write(writefd,data);os.close(writefd)
            stream=os.fdopen(readfd,'rb',buffering=0)
            process=type('InertProcess',(),dict(pid=4242,stdout=stream,poll=lambda _self:None if fault=='timeout' else 0))()
            original=o.retained_read
            hits=[]
            def readback(path,*args,**kwargs):
                if fault=='readback' and Path(path).name=='image-attachments.output':
                    hits.append(str(path));return b'wrong'
                return original(path,*args,**kwargs)
            ticks=iter((0,1,31))
            try:
                with ExitStack() as stack:
                    launch=stack.enter_context(patch('subprocess.Popen',return_value=process))
                    stack.enter_context(patch.object(o,'retained_read',side_effect=readback))
                    if fault=='timeout':stack.enter_context(patch.object(time,'monotonic',side_effect=lambda:next(ticks,31)))
                    if fault=='none':
                        captured=ACQUIRE_ATTACHMENTS(retained,request);self.assertTrue(captured['detached'])
                    else:
                        with self.assertRaisesRegex(o.Refusal,'signature-helper-lifetime-or-output-unresolved'):
                            ACQUIRE_ATTACHMENTS(retained,request)
                    launch.assert_called_once()
                    self.assertEqual(launch.call_args.args[0],['/usr/bin/hdiutil','info','-plist'])
                    self.assertEqual(len(hits),int(fault=='readback'))
                record=json.loads((directory/'image-attachments.json').read_bytes())
                self.assertEqual(record['complete'],fault=='none')
                self.assertEqual(record['reaped'],fault!='timeout')
                self.assertTrue((directory/'image-attachments.output').exists())
            finally:
                stream.close()
                if process in o._UNRESOLVED_TOOLS:o._UNRESOLVED_TOOLS.remove(process)
                retained.close()
        self.ordinary('image')
        self.attachments.side_effect=lambda *a:dict(detached=False)
        with self.assertRaisesRegex(o.Refusal,'root-coverage'):self.invoke('prepare')
        self.assertFalse((self.controls/'step-0000.json').exists())

    def test_schema2_reconciliation_basis_is_required_and_bound(self):
        _,seed=self.ordinary('folder');path=self.native_object(seed,modern=False)
        records={}
        for location in (path/'native-operations').glob('*/record.json'):
            row=json.loads(location.read_bytes());row.pop('format')
            for key in ('lifecycle_version','interval_seed','ordinary_interval'):row.pop(key,None)
            self.save(location,row);records[location.parent.name]=row
        failed=copy.deepcopy(records['7'*32]);failed.update(id='6'*32,outcome='incomplete',observed_mount=None)
        failed.pop('write_probe',None)
        failure_path=path/'native-operations'/('6'*32)
        shutil.copytree(path/'native-operations'/('7'*32),failure_path)
        for helper in failed['helpers']:
            for stream in ('stdout','stderr'):
                helper[stream]=str(failure_path/Path(helper[stream]).parent.name/stream)
        failed['helpers'][-1].update(outcome='error',returncode=1)
        self.save(failure_path/'record.json',failed);records['6'*32]=failed
        records['7'*32]['previous_unresolved']=dict(operation='native-mount',id='6'*32,
            record=str(failure_path/'record.json'),outcome='incomplete')
        self.save(path/'native-operations'/('7'*32)/'record.json',records['7'*32])
        marker=json.loads((path/'native-mount.json').read_bytes());marker.pop('format')
        for key in ('lifecycle_version','ordinary_interval'):marker.pop(key,None)
        self.save(path/'native-mount.json',marker)
        metadata=json.loads((path/'meta.json').read_bytes());metadata.pop('format')
        binding=json.loads((path/'native-binding.json').read_bytes());binding.pop('format')
        with self.loaded(self.session['old']) as validators:
            access=o.Existing(str(self.store),o.LIMITS);access.admit()
            try:
                access.read(path/'meta.json')
                for name in records:access.read(path/'native-operations'/name/'record.json')
                scope=validators.reconcile.scope(access,path,metadata,records,binding['stable'],binding['admitted_target'])
                receipt=dict(schema=1,id='c'*32,authority='legacy-offline-reconciliation',scope=scope,
                    scope_digest=validators.reconcile.digest(scope),marker=marker,
                    marker_hash=hashlib.sha256((path/'native-mount.json').read_bytes()).hexdigest(),guard=binding['guard'],complete=True)
            finally:self.assertEqual(access.finish(),[])
        directory=path/'native-reconciliations';directory.mkdir(mode=0o700)
        location=directory/(receipt['id']+'.json');self.save(location,receipt)
        binding.update(schema=2,authority='legacy-offline-reconciliation',basis=dict(version=1,reconciliation=receipt['id'],
            sha256=hashlib.sha256(location.read_bytes()).hexdigest(),scope_digest=receipt['scope_digest']))
        self.save(path/'native-binding.json',binding)
        before=self.snapshot(self.store);self.invoke('prepare');self.assertEqual(before,self.snapshot(self.store))
        changed=copy.deepcopy(receipt);changed['scope']['endpoints']=[];self.save(location,changed)
        with self.assertRaisesRegex(o.Refusal,'root-coverage'):self.invoke('publish')
        self.assertFalse((self.controls/'step-0001.json').exists())

    def test_activation_controls_require_bound_request_claim_and_idle_leases(self):
        import fcntl
        _,seed=self.ordinary('folder');path=self.native_object(seed)
        activation=path/'native-operations'/('7'*32)/('activation-'+'d'*32)
        request=(activation/'request').read_bytes()
        for fault in ('request','claim','missing-claim','lease'):
            held=None
            with self.subTest(fault=fault):
                if fault=='request':(activation/'request').write_bytes(request+b'changed')
                elif fault=='claim':(activation/'claim').write_bytes(b'changed')
                elif fault=='missing-claim':(activation/'claim').rename(self.base/'saved-claim')
                else:
                    held=os.open(activation/'lease',os.O_RDONLY);fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                try:
                    before=self.snapshot(self.store)
                    with self.assertRaisesRegex(o.Refusal,'root-coverage'):self.invoke('prepare')
                    self.assertEqual(before,self.snapshot(self.store))
                    self.assertFalse((self.controls/'step-0000.json').exists())
                finally:
                    if held is not None:os.close(held)
                    if fault=='request':(activation/'request').write_bytes(request)
                    elif fault=='claim':(activation/'claim').write_bytes(b'')
                    elif fault=='missing-claim':(self.base/'saved-claim').rename(activation/'claim')
                self.controls=self.base/('activation-'+fault);self.controls.mkdir(mode=0o700)

    def idle_state(self, path, status):
        state=json.loads((self.store/'lifecycle'/(path.name+'.json')).read_bytes());state.pop('format')
        metadata=json.loads((path/'meta.json').read_bytes());metadata.pop('format')
        binding=json.loads((path/'native-binding.json').read_bytes())
        with self.loaded(self.session['old']) as validators:
            target=validators.binding.historical_target(path,metadata)
            guard=copy.deepcopy(binding['guard'])
            anchor=validators.recovery.anchor(guard)
            self.assertTrue(validators.recovery._valid_anchor(anchor))
            self.assertTrue(validators.native._consumed(guard,target,anchor))
        state.update(status=status,native_idle=dict(generation=state['generation'],target=target,
            anchor=anchor,observed_at=123.5,guard=guard))
        if status=='closed':state['closed_at']=123.0
        else:state.pop('closed_at',None)
        return state

    def test_native_idle_open_closed_and_historical_baselines_preserve_data(self):
        _,seed=self.ordinary('folder');path=self.native_object(seed)
        # Later terminal unmount evidence need not equal a valid historical idle baseline.
        for location in (path/'native-operations'/('8'*32)/'record.json',path/'native-mount.json'):
            row=json.loads(location.read_bytes());row.pop('format')
            row['current_guard'].update(generation=3,root_digest='a'*64)
            self.save(location,row)
        for status in ('open','closed'):
            with self.subTest(status=status):
                self.save(self.store/'lifecycle'/(path.name+'.json'),self.idle_state(path,status))
                before=self.snapshot(self.store)
                self.invoke('prepare');self.invoke('publish')
                self.assertEqual(before,self.snapshot(self.store))
                self.controls=self.base/('idle-'+status);self.controls.mkdir(mode=0o700);self.last=None

    def test_native_idle_malformed_or_nonnative_never_grants_offline_admission(self):
        folder,seed=self.ordinary('folder');path=self.native_object(seed)
        location=self.store/'lifecycle'/(path.name+'.json')
        original=self.idle_state(path,'closed')
        for fault in ('generation','target','time-negative','time-future','anchor','guard','extra','nonnative','active'):
            with self.subTest(fault=fault):
                value=copy.deepcopy(original);idle=value['native_idle'];other=None
                if fault=='generation':idle['generation']='0'*32
                elif fault=='target':idle['target']['file']=[1,2]
                elif fault=='time-negative':idle['observed_at']=-1
                elif fault=='time-future':idle['observed_at']=10**30
                elif fault=='anchor':idle['anchor']['root_digest']='invalid'
                elif fault=='guard':idle['guard']['core_consumed']=False
                elif fault=='extra':idle['extra']=True
                elif fault=='nonnative':
                    other=self.store/'lifecycle'/(folder.name+'.json');saved=other.read_bytes()
                    row=json.loads(saved);row.pop('format');row['native_idle']=idle;self.save(other,row)
                else:
                    other=path/'native-mount.json';saved=other.read_bytes()
                    row=json.loads(saved);row.pop('format');row['state']='mounted';self.save(other,row)
                self.save(location,value);before=self.snapshot(self.store)
                with self.assertRaisesRegex(o.Refusal,'root-coverage') as caught:self.invoke('prepare')
                codes=[row['code'] for root in caught.exception.observations['roots'] for row in root.get('blockers',[])]
                self.assertIn('binding-resolution-marker' if fault=='active' else 'native-idle-schema',codes)
                self.assertEqual(before,self.snapshot(self.store));self.assertFalse((self.controls/'step-0000.json').exists())
                if other is not None:other.write_bytes(saved)
                self.controls=self.base/('idle-fault-'+fault);self.controls.mkdir(mode=0o700)


class PackageNamespaceFixture(unittest.TestCase):
    def preloaded(self):
        import types
        return {name: types.ModuleType(name) for name in ('stallionfs', 'stallionfs.core')}

    def assert_namespace(self, expected):
        actual = {name: module for name, module in list(sys.modules.items())
                  if name == 'stallionfs' or name.startswith('stallionfs.')}
        self.assertEqual(set(actual), set(expected))
        for name, module in expected.items():
            self.assertIs(actual[name], module)

    def test_preloaded_identity_restored_after_success_and_hostile_refusal(self):
        import types
        with fresh_stallionfs_namespace():
            ambient = self.preloaded(); sys.modules.update(ambient)
            fixture = PopulatedUpgrade('test_admitted_loader_rejects_changed_missing_ambient_and_outside_closure')
            try:
                fixture.setUp()
                self.assert_namespace({})
                with fixture.loaded(fixture.session['old']):
                    self.assertIsNot(sys.modules['stallionfs'], ambient['stallionfs'])
                    self.assertIsNot(sys.modules['stallionfs.core'], ambient['stallionfs.core'])
                hostile = types.ModuleType('stallionfs')
                sys.modules['stallionfs'] = hostile
                with self.assertRaisesRegex(o.Refusal, 'validator-import-origin'):
                    with fixture.loaded(fixture.session['old']):
                        self.fail('Hostile ambient package reached consumer')
                self.assertIs(sys.modules['stallionfs'], hostile)
            finally:
                fixture.doCleanups()
            self.assert_namespace(ambient)

    def test_nested_namespace_restores_exact_objects_after_exception(self):
        with fresh_stallionfs_namespace():
            ambient = self.preloaded(); sys.modules.update(ambient)
            with self.assertRaisesRegex(RuntimeError, 'consumer failure'):
                with fresh_stallionfs_namespace():
                    nested = self.preloaded(); sys.modules.update(nested)
                    with fresh_stallionfs_namespace():
                        self.assert_namespace({})
                        sys.modules.update(self.preloaded())
                    self.assert_namespace(nested)
                    raise RuntimeError('consumer failure')
            self.assert_namespace(ambient)

    def test_setup_failure_restores_preloaded_namespace(self):
        with fresh_stallionfs_namespace():
            ambient = self.preloaded(); sys.modules.update(ambient)
            fixture = PopulatedUpgrade('test_admitted_loader_rejects_changed_missing_ambient_and_outside_closure')
            try:
                with patch.object(Upgrade, 'setUp', side_effect=RuntimeError('setup failure')):
                    with self.assertRaisesRegex(RuntimeError, 'setup failure'):
                        fixture.setUp()
                self.assert_namespace({})
            finally:
                fixture.doCleanups()
            self.assert_namespace(ambient)


if __name__=='__main__':unittest.main()
