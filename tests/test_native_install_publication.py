"""Real normal-install publications with inert backing and helper evidence."""
from pathlib import Path
import copy
import json
import os
import unittest
from unittest.mock import patch
from stallionfs import core, _native, _native_create_recovery as recovery, _native_binding as binding
from stallionfs import _native_create_request as request, _native_create_authority as authority
from stallionfs import _native_create_retry as retry
from native_writer_fixture import discovery_inventory, writer
import test_native_create_recovery as fixtures

class Cut(BaseException):
    pass


def remove_empty_repo(path, *, jobs, before_delete):
    before_delete()
    path.rmdir()


PARENT = {'workspace': 'a' * 32, 'transaction': 'b' * 32}


def interrupted(t, boundary, *, budget=None, replacement=False, profile='production', host=None):
    # Generate current protocol controls through the real request producer in a new store.
    root=t.base/'producer-store';store=core.Store(root)
    seedpath=root/'seeds'/t.seed;seedpath.mkdir(mode=0o700)
    with core.lock(root/'.lock') as sf,core.lock(root/'locks'/('seed-'+t.seed)) as seedfd:
        parent = None
        if replacement:
            with request.prepare_controller(root, (sf, seedfd), seedpath, {'id': t.seed, 'commit': t.meta['commit']},
                    **PARENT, name=t.meta['name'], jobs=1, capacity=1, budget=budget, install_profile=profile,
                    host=host, runtime=t.proof['writer']['spec']['runtime']) as (a, spec, record):
                record['replacement'] = dict(workspace=t.workspace, transaction=t.transaction,
                                             parent_spec_digest=request.digest(spec), input_contract=request.INPUT_CONTRACT)
                request.publish(a, root/'journals'/(PARENT['workspace'] + '.json'), record)
                parent = retry._reservation(record['replacement'], spec)
        with request.prepare_controller(root,(sf,seedfd),seedpath,{'id':t.seed,'commit':t.meta['commit']},workspace=t.workspace,
                    transaction=t.transaction,name=t.meta['name'],jobs=1,capacity=1,budget=budget,install_profile=profile,host=host,
                    runtime=t.proof['writer']['spec']['runtime'],parent=parent) as (a,specification,intent):
            stage=Path(intent['stage']);owned=stage/'owned';final=root/'workspaces'/t.workspace;journal=root/'journals'/(t.workspace+'.json')
            image=owned/'image.sfs';image.write_bytes(b'opaque synthetic backing');image.chmod(0o600)
            target={**t.target,'parent':t.ident(stage),'object':t.ident(owned),'file':t.ident(image)}
            origin={**t.meta,'native_image':target}
            result=copy.deepcopy(t.record['result']);result['identity']['file']=target['file'];result['observed_file']=target['file']
            for key in ('creation','original','commit','verify','close','reopen','reopen_close'):
                result[key].update(device=target['file'][0],inode=target['file'][1])
            writer_packet=writer(origin,stage);writer_packet['spec']=copy.deepcopy(specification);writer_packet['spec_digest']=request.digest(specification)
            preflight = writer_packet['preflight']
            verify, = preflight['helpers']
            executable = Path(specification['host'])
            verify['argv'] = _native.package_argv(executable)
            preflight['discovery'] = discovery_inventory(executable, specification['profile'])
            stdout = (json.dumps(preflight['discovery']) + '\n').encode()
            log = stage / 'discovery/01-discover'
            discover = dict(verify, label='discover', argv=[str(executable), '--discover-json'],
                            stdout=str(log / 'stdout'), stderr=str(log / 'stderr'), output_bytes=len(stdout))
            preflight['helpers'].append(discover)
            # Existing fixture creates terminal qualified helper/actor records; all surrounding persistence is real.
            intent.update(phase='preflight',helpers=writer_packet['preflight']['helpers'],child_pending=False,discovery=writer_packet['preflight']['discovery'])
            discovery=stage/'discovery';discovery.mkdir(mode=0o700)
            request.publish(a,journal,intent)
            recovery.Admission.publish(a,discovery/'record.json',copy.deepcopy(intent))
            environment = stage/'actors/environment'
            environment.mkdir(parents=True, mode=0o700)
            (stage/'actors').chmod(0o700)
            for name in ('home', 'xdg', 'tmp', 'inspect'):
                (environment/name).mkdir(mode=0o700)
            (environment/'empty-config').touch(mode=0o600)
            repo = stage/'input/repo'
            repo.mkdir(mode=0o700)
            for actor in writer_packet['actors']:
                actor['input']['repository'] = t.ident(repo)
            for row in writer_packet['actors'] + intent['helpers']:
                Path(row['stdout']).parent.mkdir(mode=0o700)
                for key in ('stdout', 'stderr'):
                    Path(row[key]).touch(mode=0o600)
            Path(discover['stdout']).write_bytes(stdout)
            intent.update(phase='import', actors=writer_packet['actors'])
            request.publish(a, journal, intent)
            request.prepare_scratch(a, journal, specification, intent)
            if budget is not None:
                result['budget_explicit'] = True
                result['resources']['budget'] = budget.copy()
            intent.update(creation_attempted=True,outcome='candidate-created',result=result,
                    native_image={k:target[k] for k in ('component','file','uuid','anchor')})
            request.publish(a, journal, intent)
            created={**t.proof,'native_image':target,'result':result,'writer':writer_packet}
            authority.proof(origin,created)
            recovery.Admission.publish(a,owned/'native-create.json',created);recovery.Admission.publish(a,owned/'meta.json',origin)
            if boundary == 'after-import':
                return root, final, journal
            request.phase(a, journal, intent, 'complete')
            if boundary == 'before-cleanup':
                return root, final, journal
            with patch.object(core, 'remove_tree', remove_empty_repo):
                recovery.finish_input(a, journal, intent, origin, writer_packet)
            request.phase(a, journal, intent, 'install')
            if boundary == 'before-install':
                return root, final, journal
            # Match caller's release of the owned descriptor before the real install producer renames it.
            a.bindings.pop(owned);os.close(a.fds.pop(owned))
            response={'candidate':str(owned),'journal':str(journal)}
            original_persist=_native._persist
            original_publish=recovery.Admission.publish
            original_fsync=os.fsync
            original_unlink=os.unlink
            original_replace=os.replace
            original_binding_publish=binding.publish
            def check(label):
                if boundary == label: raise Cut(label)
            def persist(path,value):
                if Path(path)==journal and 'lifecycle' in value.get('installation',{}): check('before-intent')
                original_persist(path,value)
                if Path(path)==journal and value.get('installation', {}).get('guard'): check('after-rename')
                if Path(path)==journal and 'lifecycle' in value.get('installation',{}): check('after-intent')
            def publish(admission,path,value):
                original_publish(admission,path,value)
                if Path(path)==final/'native-install.json': check('after-proof')
                if Path(path)==final/'meta.json' and value.get('state')=='installed': check('after-metadata')
                if Path(path)==root/'lifecycle'/(t.workspace+'.json'): check('after-lifecycle')
            def fsync(fd):
                ident = recovery.pair(os.fstat(fd))
                if t.guard_active and final.exists():
                    if ident == t.ident(final.parent): check('before-final-sync')
                    if ident == t.ident(stage): check('before-stage-sync')
                original_fsync(fd)
                if ident==t.ident(root/'lifecycle') and (root/'lifecycle'/(t.workspace+'.json')).exists(): check('after-lifecycle-fsync')
                if ident==t.ident(journal.parent) and not journal.exists(): check('after-unlink-fsync')
            def unlink(path,*args,**kwargs):
                original_unlink(path,*args,**kwargs)
                if Path(path)==journal: check('after-unlink')
            def replace(source, destination, *args, **kwargs):
                original_replace(source, destination, *args, **kwargs)
                parent = kwargs.get('dst_dir_fd')
                if parent is not None and [os.fstat(parent).st_dev, os.fstat(parent).st_ino] == t.ident(root/'lifecycle'):
                    check('after-lifecycle-replace')
            def binding_publish(*args):
                original_binding_publish(*args)
                check('after-binding-publication')
            original_enroll=_native._enroll_current
            def enroll(*args, **kwargs):
                check('before-enrollment')
                original_enroll(*args, **kwargs)
                check('after-enrollment')
            with patch.object(_native._scan,'mounts',return_value=[]),patch.object(_native,'_persist',side_effect=persist),patch.object(recovery.Admission,'publish',publish),patch.object(os,'fsync',side_effect=fsync),patch.object(os,'unlink',side_effect=unlink),patch.object(os,'replace',side_effect=replace),patch.object(binding,'publish',side_effect=binding_publish),patch.object(_native,'_enroll_current',side_effect=enroll):
                try:_native.install_candidate(store,response,intent,origin,profile,host)
                except Cut as e: assert str(e)==boundary
                else: raise AssertionError('cut not reached')
    return root, final, journal

class NormalInstallPublication(unittest.TestCase):
    def fixture(self, boundary, **options):
        t = fixtures.CreateRecovery('runTest')
        t.setUp()
        self.addCleanup(t.doCleanups)
        root, final, journal = interrupted(t, boundary, **options)
        return t, root, final, journal

    def test_discovery_uses_recorded_profile_and_producer_host_spelling(self):
        host = '/Retired Apps//Private.app/Contents/./MacOS//StallionFS'
        t, _, _, journal = self.fixture('after-import', profile='private-sfsro27', host=host)
        record = t.read(journal)
        owned = Path(record['candidate'])
        origin = t.read(owned / 'meta.json')
        created = t.read(owned / 'native-create.json')
        packet = created['writer']
        self.assertEqual(packet['spec']['host'], host)
        self.assertEqual(packet['spec_digest'], request.digest(packet['spec']))
        preflight = packet['preflight']
        discover = preflight['helpers'][1]
        self.assertEqual(discover['argv'], [str(Path(host)), '--discover-json'])
        stream = Path(discover['stdout']).read_bytes()
        self.assertEqual(discover['output_bytes'], len(stream))
        self.assertEqual(json.loads(stream), preflight['discovery'])
        archive = t.read(Path(record['stage']) / 'discovery/record.json')
        for key, value in preflight.items():
            self.assertEqual(record[key], value)
            self.assertEqual(archive[key], value)

        for budget in (request.DEFAULT_BUDGET, request.HISTORICAL_BUDGET, request.PREVIOUS_BUDGET):
            with self.subTest(budget=budget):
                proof = copy.deepcopy(created)
                writer = proof['writer']
                spec = writer['spec']
                if budget != request.DEFAULT_BUDGET:
                    del spec['input_contract']
                    spec['budget'] = budget.copy()
                    writer['spec_digest'] = request.digest(spec)
                before = copy.deepcopy(proof)
                with patch.object(_native, '_bounded_plist', side_effect=AssertionError('live plist')):
                    self.assertEqual(authority.proof(origin, proof), writer)
                self.assertEqual(proof, before)
                writer['preflight']['helpers'][1]['argv'][0] = host
                with self.assertRaisesRegex(recovery.Refusal, 'unverified-writer'):
                    authority.proof(origin, proof)

    def test_retained_discovery_requires_qualified_inventory(self):
        t, _, _, journal = self.fixture('after-import')
        owned = Path(t.read(journal)['candidate'])
        origin = t.read(owned / 'meta.json')
        created = t.read(owned / 'native-create.json')
        preflight = created['writer']['preflight']
        inventory = preflight['discovery']
        row, = inventory['modules']
        other = dict(row, url='/Elsewhere/Other.appex', short_name='other', version='2', minimum_os='12')
        def validate(value):
            preflight['discovery'] = value
            preflight['helpers'][1]['output_bytes'] = len((json.dumps(value) + '\n').encode())
            authority.proof(origin, created)

        validate(dict(inventory, modules=[other, row]))
        preflight['helpers'][1]['output_bytes'] = 0
        with self.assertRaisesRegex(recovery.Refusal, 'unverified-writer'):
            authority.proof(origin, created)
        invalid = [
            dict(inventory, protocol=True), dict(inventory, protocol=1.0), dict(inventory, ok=1),
            dict(inventory, modules=[]), dict(inventory, modules=[other]),
            dict(inventory, modules=[row, dict(row, enabled=False)]),
            dict(inventory, modules=[row, dict(other, short_name=row['short_name'])]),
            dict(inventory, modules=[None, row]),
        ]
        for field, value in (('bundle_id', 'wrong'), ('url', other['url']), ('enabled', False),
                             ('short_name', 'sfsro27'), ('signature_status', False), ('signature_status', 1),
                             ('signing_identifier', 'wrong'), ('team_identifier', 'wrong'),
                             ('access_policy', 'read-only'), ('version', ''), ('version', 9),
                             ('minimum_os', '27.x'), ('minimum_os', '27.0.0.0')):
            invalid.append(dict(inventory, modules=[dict(row, **{field: value})]))
        for key in ('version', 'minimum_os'):
            invalid.append(dict(inventory, modules=[{k: v for k, v in row.items() if k != key}]))
        for bad in invalid:
            with self.subTest(inventory=bad):
                with self.assertRaisesRegex(recovery.Refusal, 'unverified-writer'):
                    validate(bad)

    def test_successful_import_restart_through_child_or_parent(self):
        for via_parent in (False, True):
            for fault in (None, 'missing-proof', 'missing-meta', 'torn-journal', 'missing-journal',
                          'both-locations', 'duplicate-owner',
                          'missing-scratch', 'substituted-scratch', 'substituted-repo', 'extra-input', 'pending'):
                with self.subTest(via_parent=via_parent, fault=fault):
                    budget = dict.fromkeys(recovery.BUDGET_KEYS, 4096) if via_parent else None
                    t, root, final, journal = self.fixture('after-import', replacement=True, budget=budget)
                    record = t.read(journal)
                    self.assertEqual(record['phase'], 'import')
                    stage = Path(record['stage'])
                    owned, host = stage/'owned', stage/'input'
                    first = host/request.CLEANUP_ORDER[0]
                    original_file = t.ident(owned/'image.sfs')
                    parent_journal = root/'journals'/(PARENT['workspace'] + '.json')
                    reservation = parent_journal.read_bytes(), t.ident(parent_journal)
                    if fault == 'missing-proof':
                        (owned/'native-create.json').unlink()
                    elif fault == 'missing-meta':
                        (owned/'meta.json').unlink()
                    elif fault == 'torn-journal':
                        journal.write_bytes(b'{"format":1,')
                    elif fault == 'missing-journal':
                        journal.unlink()
                    elif fault == 'both-locations':
                        final.mkdir(mode=0o700)
                    elif fault == 'duplicate-owner':
                        other = 'c' * 32
                        t.save(root/'journals'/(other + '.json'), dict(record, workspace=other,
                               final=str(root/'workspaces'/other)))
                    elif fault in ('missing-scratch', 'pending'):
                        first.unlink()
                        if fault == 'pending':
                            t.save(journal, dict(record, phase='complete', input_cleanup=first.name))
                    elif fault == 'substituted-scratch':
                        first.rename(t.base/'saved-scratch')
                        first.touch(mode=0o600)
                    elif fault == 'substituted-repo':
                        (host/'repo').rename(t.base/'saved-repo')
                        (host/'repo').mkdir(mode=0o700)
                    elif fault == 'extra-input':
                        (host/'other').touch(mode=0o600)
                    before = t.snapshot()
                    owner = PARENT if via_parent else dict(workspace=t.workspace, transaction=t.transaction)
                    runtime = t.proof['writer']['spec']['runtime']
                    seed = root/'seeds'/t.seed, {'commit': t.meta['commit']}
                    with patch.object(retry.git, 'qualified_runtime', return_value={'contract': runtime}), \
                            patch.object(core.Store, 'object', return_value=seed), \
                            patch.object(core.Store, '_build_owned_native_candidate', side_effect=AssertionError('replay')), \
                            patch.object(request, 'prepare_controller', side_effect=AssertionError('bootstrap')), \
                            patch.object(_native._scan, 'mounts', return_value=[]), \
                            patch.object(core, 'remove_tree', remove_empty_repo):
                        result = recovery.continue_creation(root, **owner)
                        if fault in (None, 'pending'):
                            self.assertEqual(result['status'], 'installed-unmounted', result)
                            self.assertEqual(result['workspace'], t.workspace)
                            self.assertEqual(result['transaction'], t.transaction)
                            if via_parent:
                                self.assertEqual(result['original'], PARENT)
                            self.assertEqual(t.ident(final/'image.sfs'), original_file)
                            self.assertFalse(host.exists())
                            self.assertFalse(journal.exists())
                            again = recovery.continue_creation(root, **owner)
                            self.assertTrue(again.get('already_installed'), again)
                        else:
                            self.assertEqual(result['status'], 'blocked', result)
                            self.assertFalse(t.guard_calls)
                            self.assertEqual(t.snapshot(), before)
                    self.assertEqual((parent_journal.read_bytes(), t.ident(parent_journal)), reservation)
                    t.doCleanups()

    def test_incomplete_import_child_is_retained_without_replay(self):
        t, root, final, journal = self.fixture('after-import', replacement=True)
        record = t.read(journal)
        record.pop('result')
        record.update(outcome='creation-attempted', native_image=dict(component='image.sfs', file=None,
                                                                    uuid=None, anchor=None))
        t.save(journal, record)
        before = t.snapshot()
        runtime = t.proof['writer']['spec']['runtime']
        with patch.object(retry.git, 'qualified_runtime', return_value={'contract': runtime}), \
                patch.object(core.Store, 'object', return_value=(root/'seeds'/t.seed, {'commit': t.meta['commit']})), \
                patch.object(core.Store, '_build_owned_native_candidate', side_effect=AssertionError('replay')):
            result = recovery.continue_creation(root, **PARENT)
        self.assertEqual(result['status'], 'retained-child', result)
        self.assertEqual(result['workspace'], t.workspace)
        self.assertFalse(t.guard_calls)
        self.assertEqual(before, t.snapshot())

    def test_install_requires_matching_complete_journal_before_guard(self):
        for boundary in ('before-install', 'after-rename', 'after-lifecycle'):
            for budget in (None, dict.fromkeys(recovery.BUDGET_KEYS, 4096)):
                t, root, final, journal = self.fixture(boundary, budget=budget)
                store = core.Store.__new__(core.Store)
                store.root = root
                record = t.read(journal)
                source = Path(record['candidate'])
                t.guard_calls.clear()
                for fault in ('spec_digest', 'protocol', 'phase', 'actors', 'helpers', 'result', 'native_image',
                              'outcome', 'creation_attempted', 'wrong-digest', 'wrong-outcome', 'wrong-limit',
                              'wrong-flag', 'wrong-result', 'numeric-alias', 'wrong-image'):
                    with self.subTest(boundary=boundary, budget=budget, fault=fault):
                        bad = copy.deepcopy(record)
                        if fault == 'wrong-digest':
                            bad['spec_digest'] = '0' * 64
                        elif fault == 'wrong-outcome':
                            bad['outcome'] = 'creation-attempted'
                        elif fault == 'wrong-limit':
                            bad['result']['resources']['budget']['checks'] += 1
                        elif fault == 'wrong-flag':
                            bad['result']['budget_explicit'] = budget is None
                        elif fault == 'wrong-result':
                            bad['result']['parent_steps'] += 1
                        elif fault == 'numeric-alias':
                            bad['result']['parent_steps'] = False
                        elif fault == 'wrong-image':
                            bad['native_image']['uuid'] = 'f' * 32
                        else:
                            del bad[fault]
                        t.save(journal, bad)
                        before = t.snapshot()
                        with self.assertRaises(recovery.Refusal):
                            if boundary == 'before-install':
                                response = dict(candidate=str(source), journal=str(journal))
                                _native.install_candidate(store, response, bad, t.read(source/'meta.json'), 'production', None)
                            else:
                                _native.recover_install(store, final, t.read(final/'meta.json'))
                        self.assertFalse(t.guard_calls)
                        self.assertEqual(t.snapshot(), before)
                t.doCleanups()

    def test_unmarked_install_restart_preserves_recorded_limits_without_scratch(self):
        for budget in (request.HISTORICAL_BUDGET, request.PREVIOUS_BUDGET,
                       {'explicit': dict.fromkeys(recovery.BUDGET_KEYS, 4096)}):
            with self.subTest(budget=budget):
                t = fixtures.CreateRecovery('runTest')
                t.setUp()
                self.addCleanup(t.doCleanups)
                packet = t.proof['writer']
                spec = packet['spec']
                self.assertNotIn('input_contract', spec)
                spec['budget'] = budget
                packet['spec_digest'] = request.digest(spec)
                t.record['result']['budget_explicit'] = 'explicit' in budget
                t.record.update(protocol=spec['protocol'], phase='complete', actors=packet['actors'],
                                spec_digest=packet['spec_digest'])
                t.save(t.stage/'create-spec.json', spec)
                t.save(t.stage/'native-create', request.marker(t.record))
                t.save(t.owned/'native-create.json', t.proof)
                historical = t.legacy_installed_proof()
                store = core.Store.__new__(core.Store)
                store.root = t.root
                intent = t.read(t.journal)
                metadata = t.read(t.final/'meta.json')
                original = (t.final/'native-create.json').read_bytes()
                for extra in ({'scratch': {}}, {'input_cleanup': 'complete'}):
                    t.save(t.journal, dict(intent, **extra))
                    before = t.snapshot()
                    with self.assertRaisesRegex(recovery.Refusal, 'unexpected-scratch'):
                        _native.recover_install(store, t.final, metadata)
                    self.assertFalse(t.guard_calls)
                    self.assertEqual(t.snapshot(), before)
                t.save(t.journal, intent)
                with patch.object(_native._scan, 'mounts', return_value=[]):
                    _native.recover_install(store, t.final, metadata)
                self.assertFalse(t.journal.exists())
                recovered = t.read(t.final/'native-install.json')
                for key, value in historical.items():
                    self.assertEqual(recovered[key], value)
                self.assertEqual(recovered['continuation_receipts'][0]['outcome'], 'consumed')
                self.assertEqual(recovered['lifecycle'], t.read(t.root/'lifecycle'/t.journal.name))
                self.assertEqual((t.final/'native-create.json').read_bytes(), original)
                t.doCleanups()

    def test_journal_disagreement_after_lifecycle_prevents_retirement(self):
        for direct in (True, False):
            with self.subTest(direct=direct):
                t, root, final, journal = self.fixture('after-rename')
                publish = recovery.publish_lifecycle
                damaged = []
                def change_journal(*args):
                    publish(*args)
                    record = t.read(journal)
                    record['result']['resources']['budget']['checks'] += 1
                    t.save(journal, record)
                    damaged.append(journal.read_bytes())
                with patch.object(recovery, 'publish_lifecycle', side_effect=change_journal), \
                        patch.object(_native._scan, 'move', side_effect=AssertionError('rename replay')), \
                        patch.object(_native, '_enroll_current', side_effect=AssertionError('early enrollment')):
                    if direct:
                        result = recovery.continue_creation(root, t.workspace, t.transaction)
                        self.assertEqual(result['status'], 'blocked', result)
                    else:
                        store = core.Store.__new__(core.Store)
                        store.root = root
                        with self.assertRaisesRegex(recovery.Refusal, 'journal-changed'):
                            _native.recover_install(store, final, t.read(final/'meta.json'))
                self.assertEqual(damaged, [journal.read_bytes()])
                self.assertFalse((final/binding.NAME).exists())
                t.doCleanups()

    def test_lost_scratch_before_first_cleanup_never_installs(self):
        for budget in (None, dict.fromkeys(recovery.BUDGET_KEYS, 4096)):
            with self.subTest(budget=budget):
                t, root, final, journal = self.fixture('before-cleanup', budget=budget)
                record = t.read(journal)
                self.assertEqual(record['phase'], 'complete')
                self.assertNotIn('input_cleanup', record)
                stage = Path(record['stage'])
                spec = t.read(stage/'create-spec.json')
                self.assertEqual(spec['input_contract'], 'scratch-v1')
                self.assertEqual(spec, t.read(stage/'owned/native-create.json')['writer']['spec'])
                self.assertEqual(request.digest(spec), record['spec_digest'])
                damaged = record.copy()
                del damaged['scratch']
                for bad in (damaged, dict(damaged, phase='import'), dict(damaged, phase='install'),
                            dict(record, scratch=None), dict(record, input_cleanup='complete'),
                            dict(record, phase='install')):
                    t.save(journal, bad)
                    before = t.snapshot()
                    with patch.object(_native._scan, 'mounts', return_value=[]):
                        result = recovery.continue_creation(root, t.workspace, t.transaction)
                    self.assertEqual(result['status'], 'blocked', result)
                    self.assertFalse(t.guard_calls)
                    self.assertEqual(t.snapshot(), before)
                    self.assertFalse(final.exists())
                t.save(journal, record)
                with patch.object(_native._scan, 'mounts', return_value=[]), patch.object(core, 'remove_tree', remove_empty_repo):
                    result = recovery.continue_creation(root, t.workspace, t.transaction)
                self.assertEqual(result['status'], 'installed-unmounted', result)
                self.assertFalse((stage/'input').exists())
                t.doCleanups()

    def test_install_recovery_rejects_loss_of_both_cleanup_fields_before_guard(self):
        t, root, final, journal = self.fixture('after-lifecycle')
        damaged = t.read(journal)
        del damaged['scratch'], damaged['input_cleanup']
        t.save(journal, damaged)
        before = t.snapshot()
        store = core.Store.__new__(core.Store)
        store.root = root
        t.guard_calls.clear()
        with self.assertRaisesRegex(recovery.Refusal, 'invalid-input-cleanup'):
            _native.recover_install(store, final, t.read(final/'meta.json'))
        self.assertFalse(t.guard_calls)
        self.assertEqual(t.snapshot(), before)

    def test_durable_producer_boundaries_continue_same_generation(self):
        for boundary in ('before-intent', 'after-intent', 'after-proof', 'after-metadata',
                         'after-lifecycle', 'after-lifecycle-replace', 'after-lifecycle-fsync', 'after-unlink',
                         'after-unlink-fsync', 'before-enrollment', 'after-binding-publication', 'after-enrollment'):
            with self.subTest(boundary=boundary):
                t, root, final, journal = self.fixture(boundary)
                saved = t.read(journal).get('installation', {}).get('lifecycle') if journal.exists() else t.read(final/'native-install.json')['lifecycle']
                before = t.snapshot()
                with patch.object(_native._scan, 'mounts', return_value=[]):
                    # Only pre-rename cuts may perform the single original rename.
                    move = t.exclusive_move if boundary in ('before-intent', 'after-intent') else lambda *a: self.fail('rename replay')
                    with patch.object(_native._scan, 'move', side_effect=move):
                        result = recovery.continue_creation(root, t.workspace, t.transaction)
                        self.assertEqual(result['status'], 'installed-unmounted', result)
                        state = t.read(root/'lifecycle'/(t.workspace+'.json'))
                        if saved is not None: self.assertEqual(state, saved)
                        after = t.snapshot()
                        repeated = recovery.continue_creation(root, t.workspace, t.transaction)
                        self.assertEqual(repeated['status'], 'installed-unmounted', repeated)
                        self.assertEqual(after, t.snapshot())
                # Only installation metadata may change; the one rename maps
                # original directory and payload identities to their final names.
                changed = {'producer-store/journals/' + t.workspace + '.json',
                           'producer-store/lifecycle/' + t.workspace + '.json'}
                changed.update('producer-store/workspaces/' + t.workspace + '/' + name
                               for name in ('meta.json', 'native-install.json', 'native-binding.json'))
                source_prefix = 'producer-store/staging/native-create-' + t.transaction + '/owned'
                final_prefix = 'producer-store/workspaces/' + t.workspace
                after = t.snapshot()
                mapped = {}
                for name, value in before.items():
                    if name == source_prefix or name.startswith(source_prefix + '/'):
                        name = final_prefix + name[len(source_prefix):]
                    mapped[name] = value
                    if name not in changed: self.assertEqual(value, after[name], name)
                self.assertLessEqual(set(after) - set(mapped), changed)
                t.doCleanups()

    def test_normal_completion_retry_syncs_existing_lifecycle_before_unlink(self):
        for fail_sync in (False, True):
            with self.subTest(fail_sync=fail_sync):
                t, root, final, journal = self.fixture('after-lifecycle-replace')
                state_path = root/'lifecycle'/(t.workspace+'.json')
                saved = state_path.read_bytes(), t.ident(state_path)
                intent = t.read(journal)
                metadata = t.read(final/'meta.json')
                store = core.Store.__new__(core.Store)
                store.root = root
                events = []
                fsync, unlink = os.fsync, os.unlink

                def synced(fd):
                    if [os.fstat(fd).st_dev, os.fstat(fd).st_ino] == t.ident(root/'lifecycle'):
                        events.append('lifecycle-sync')
                        if fail_sync: raise OSError('injected lifecycle directory sync failure')
                    fsync(fd)

                def unlinked(path, *args, **kwargs):
                    if Path(path) == journal:
                        self.assertIn('lifecycle-sync', events)
                        events.append('journal-unlink')
                    unlink(path, *args, **kwargs)

                with patch.object(_native._scan, 'mounts', return_value=[]), \
                        patch.object(os, 'fsync', side_effect=synced), \
                        patch.object(os, 'unlink', side_effect=unlinked), \
                        patch.object(_native._scan, 'move', side_effect=AssertionError('rename replay')):
                    if fail_sync:
                        with self.assertRaisesRegex(OSError, 'injected lifecycle'):
                            _native._complete_install(store, final, metadata, intent, journal, intent['installation']['guard'])
                        self.assertTrue(journal.exists())
                        self.assertNotIn('journal-unlink', events)
                    else:
                        _native._complete_install(store, final, metadata, intent, journal, intent['installation']['guard'])
                        self.assertEqual(events, ['lifecycle-sync', 'journal-unlink'])
                self.assertEqual(saved, (state_path.read_bytes(), t.ident(state_path)))
                with patch.object(_native._scan, 'mounts', return_value=[]):
                    self.assertEqual(recovery.continue_creation(root, t.workspace, t.transaction)['status'], 'installed-unmounted')
                self.assertEqual(saved, (state_path.read_bytes(), t.ident(state_path)))
                t.doCleanups()

    def direct(self, root, final):
        store = core.Store.__new__(core.Store)
        store.root = root
        with patch.object(_native._scan, 'mounts', return_value=[]), \
                patch.object(_native._scan, 'move', side_effect=AssertionError('rename replay')), \
                patch.object(recovery.Admission, 'lock', side_effect=AssertionError('recursive lock')):
            return _native.recover_install(store, final, core.read_json(final/'meta.json'))

    def refused_direct(self, t, root, final):
        before = t.snapshot()
        t.guard_calls.clear()
        with patch.object(_native, '_persist', side_effect=AssertionError('publication')), \
                patch.object(recovery.Admission, 'publish', side_effect=AssertionError('publication')), \
                patch.object(_native, '_enroll_current', side_effect=AssertionError('early enrollment')), \
                self.assertRaises(core.StallionError):
            self.direct(root, final)
        self.assertFalse(t.guard_calls)
        self.assertEqual(t.snapshot(), before)

    def test_install_publications_cannot_skip_or_lose_a_predecessor(self):
        for boundary, missing, code in (
                ('after-metadata', 'proof', 'missing-install-proof'),
                ('after-lifecycle', 'proof', 'missing-install-proof'),
                ('after-lifecycle', 'metadata', 'premature-lifecycle'),
                ('after-lifecycle', 'both', 'missing-install-proof')):
            with self.subTest(boundary=boundary, missing=missing):
                t, root, final, journal = self.fixture(boundary)
                if missing in ('proof', 'both'):
                    (final/'native-install.json').unlink()
                if missing in ('metadata', 'both'):
                    t.save(final/'meta.json', t.read(journal)['installation']['metadata'])
                self.refused_direct(t, root, final)
                before = t.snapshot()
                with patch.object(_native._scan, 'mounts', return_value=[]):
                    result = recovery.continue_creation(root, t.workspace, t.transaction)
                self.assertEqual(result['status'], 'blocked', result)
                self.assertEqual(result['code'], code)
                self.assertFalse(t.guard_calls)
                self.assertEqual(t.snapshot(), before)
                t.doCleanups()

    def test_lifecycle_appearing_during_explicit_guard_cannot_authorize_proof(self):
        t, root, final, journal = self.fixture('after-rename')
        state = t.read(journal)['installation']['lifecycle']
        guarded = _native.guarded
        def publish_early(*args, **kwargs):
            receipt = guarded(*args, **kwargs)
            t.save(root/'lifecycle'/journal.name, state)
            return receipt

        with patch.object(_native._scan, 'mounts', return_value=[]), \
                patch.object(_native, 'guarded', publish_early):
            result = recovery.continue_creation(root, t.workspace, t.transaction)
        self.assertEqual(result['status'], 'blocked', result)
        self.assertEqual(result['code'], 'missing-install-proof')
        self.assertFalse((final/'native-install.json').exists())
        self.assertEqual(t.read(final/'meta.json')['state'], 'installed-unconfirmed')
        self.assertEqual(t.read(root/'lifecycle'/journal.name), state)
        self.assertTrue(journal.exists())

    def resume_install(self, t, root, final, explicit, failure=None):
        with patch.object(_native._scan, 'mounts', return_value=[]), \
                patch.object(_native._scan, 'move', side_effect=AssertionError('rename replay')):
            if explicit:
                from contextlib import redirect_stderr, redirect_stdout
                from io import StringIO
                from stallionfs.__main__ import main
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    status = main(['--root', str(root), '--json', 'creations', t.workspace,
                                   '--continue', t.transaction])
                self.assertEqual(status, 1 if failure else 0, err.getvalue())
                self.assertEqual((out if failure else err).getvalue(), '')
                result = json.loads((err if failure else out).getvalue())
                if failure:
                    self.assertEqual((result['status'], result['code']), ('blocked', failure), result)
                else:
                    self.assertEqual(result['status'], 'installed-unmounted', result)
            elif failure:
                error = OSError if failure == 'OSError' else recovery.Refusal
                with self.assertRaisesRegex(error, 'injected sync' if error is OSError else failure):
                    self.direct(root, final)
            else:
                self.assertEqual(self.direct(root, final)['file'], t.ident(final/'image.sfs'))

    def test_rename_restart_syncs_both_parents_under_guard_before_completion(self):
        for cut in ('before-final-sync', 'before-stage-sync'):
            for explicit in (False, True):
                with self.subTest(cut=cut, explicit=explicit):
                    t, root, final, journal = self.fixture(cut)
                    record = t.read(journal)
                    original = record['installation']
                    self.assertIsNone(original['guard'])
                    self.assertTrue(original['rename_attempted'])
                    self.assertFalse(Path(record['candidate']).exists())
                    parents = [t.ident(final.parent), record['stage_identity']]
                    proof_path = final/'native-install.json'
                    state = root/'lifecycle'/journal.name
                    events, tokens = [], []
                    fsync = os.fsync
                    fail_at = parents[0 if cut == 'before-final-sync' else 1]

                    def guard(target, callback, expected):
                        def held(token):
                            tokens.append(token)
                            return callback(token)
                        previous = len(tokens)
                        try:
                            return t.guard(target, held, expected)
                        finally:
                            # Tag only the synthetic reply so a reused close is visible at the same anchor.
                            if len(tokens) > previous:
                                tokens[previous].close_result['fixture_call'] = previous + 1

                    def synced(fd):
                        identity = recovery.pair(os.fstat(fd))
                        # Explicit input cleanup also syncs staging outside the guard.
                        if t.guard_active and identity in parents:
                            self.assertTrue(journal.exists())
                            self.assertFalse(proof_path.exists() or state.exists() or (final/binding.NAME).exists())
                            self.assertEqual(t.read(final/'meta.json')['state'], 'installed-unconfirmed')
                            attempts = t.read(journal)['installation'].get('continuation_receipts', [])
                            self.assertNotIn('consumed', [row['outcome'] for row in attempts])
                            events.append(identity)
                            if identity == fail_at:
                                raise OSError('injected sync')
                        fsync(fd)

                    t.guard_calls.clear()
                    before = journal.read_bytes()
                    with patch.object(os, 'fsync', side_effect=synced), \
                            patch.object(_native._image, 'with_backing_guard', side_effect=guard):
                        with patch.object(binding, 'enroll', side_effect=AssertionError('early enrollment')):
                            self.resume_install(t, root, final, explicit, 'OSError')
                        self.assertEqual(events, parents[:parents.index(fail_at) + 1])
                        self.assertFalse(proof_path.exists() or state.exists() or (final/binding.NAME).exists())
                        self.assertEqual(t.read(final/'meta.json')['state'], 'installed-unconfirmed')
                        failed = t.read(journal)['installation'].get('continuation_receipts', [])
                        if explicit:
                            attempt, = failed
                            self.assertEqual(attempt['outcome'], 'failed')
                            self.assertEqual(request.digest(attempt['guard']), request.digest(tokens[0].close_result))
                        else:
                            self.assertEqual(journal.read_bytes(), before)
                        events.clear()
                        fail_at = None
                        self.resume_install(t, root, final, explicit)
                    self.assertEqual(events, parents)
                    self.assertFalse(journal.exists())
                    self.assertEqual([anchor for _, anchor in t.guard_calls], [t.anchor] * 3)
                    self.assertEqual([token.close_result['fixture_call'] for token in tokens], [1, 2, 3])
                    proof = t.read(proof_path)
                    history = proof['previous_installation']
                    attempts = history.pop('continuation_receipts')
                    self.assertEqual(request.digest(history), request.digest(original))
                    self.assertEqual(request.digest(attempts[:-1]), request.digest(failed))
                    self.assertEqual(attempts[-1]['outcome'], 'consumed')
                    self.assertEqual(request.digest(attempts[-1]['guard']), request.digest(tokens[1].close_result))
                    self.assertEqual(request.digest(proof['guard']), request.digest(tokens[1].close_result))
                    self.assertEqual(request.digest(t.read(final/binding.NAME)['guard']), request.digest(tokens[2].close_result))
                    self.assertEqual(t.read(state), original['lifecycle'])
                    t.doCleanups()

    def test_unlinked_journal_requires_durable_absence_before_first_enrollment(self):
        for explicit in (False, True):
            with self.subTest(explicit=explicit):
                t, root, final, journal = self.fixture('after-unlink')
                self.assertFalse(journal.exists() or (final/binding.NAME).exists())
                saved = t.snapshot()
                t.guard_calls.clear()
                fsync, enroll = os.fsync, binding.enroll
                events = []
                fail = True

                def synced(fd):
                    if recovery.pair(os.fstat(fd)) == t.ident(journal.parent):
                        self.assertFalse(journal.exists() or (final/binding.NAME).exists())
                        events.append('sync')
                        if fail:
                            raise OSError('injected sync')
                    fsync(fd)

                def enrolling(*args):
                    events.append('enroll')
                    self.assertEqual(events, ['sync', 'enroll'])
                    return enroll(*args)

                with patch.object(os, 'fsync', side_effect=synced), patch.object(binding, 'enroll', enrolling):
                    self.resume_install(t, root, final, explicit, 'OSError')
                    self.assertEqual(events, ['sync'])
                    self.assertFalse(t.guard_calls)
                    self.assertEqual(t.snapshot(), saved)
                    events.clear()
                    fail = False
                    self.resume_install(t, root, final, explicit)
                self.assertEqual(events, ['sync', 'enroll'])
                self.assertEqual([anchor for _, anchor in t.guard_calls], [t.anchor])
                bound = t.snapshot()
                added = str((final/binding.NAME).relative_to(t.base))
                self.assertEqual(bound.pop(added)[1], t.ident(final/binding.NAME)[1])
                self.assertEqual(bound, saved)
                t.doCleanups()

    def test_mount_waits_for_recovery_before_opening_a_new_generation(self):
        # The creation fixture forbids seed reads. Allow only the workspace lookup.
        lookup = core.Store.object
        for cut in ('before-stage-sync', 'after-unlink'):
            with self.subTest(cut=cut):
                t, root, final, journal = self.fixture(cut)
                store = core.Store.__new__(core.Store)
                store.root = root
                def workspace(kind, value):
                    self.assertEqual((kind, value), ('workspaces', t.workspace))
                    return lookup(store, kind, value)
                store.object = workspace
                state = root/'lifecycle'/journal.name
                parent = journal.parent if cut == 'after-unlink' else final.parent
                fsync = os.fsync

                def failing(fd):
                    if recovery.pair(os.fstat(fd)) == t.ident(parent):
                        raise OSError('injected sync')
                    fsync(fd)

                before = t.snapshot()
                with patch.object(_native._scan, 'mounts', return_value=[]), \
                        patch.object(_native._scan, 'move', side_effect=AssertionError('rename replay')), \
                        patch.object(_native, 'resource_binding', side_effect=Cut('mount handoff')) as handoff:
                    with patch.object(os, 'fsync', side_effect=failing), self.assertRaisesRegex(OSError, 'injected sync'):
                        store.mount(t.workspace)
                    handoff.assert_not_called()
                    self.assertEqual(t.snapshot(), before)
                    # Stop after mount_locked repeats recovery with the new generation.
                    with self.assertRaisesRegex(Cut, 'mount handoff'):
                        store.mount(t.workspace)
                    handoff.assert_called_once()
                self.assertFalse(journal.exists())
                self.assertTrue((final/binding.NAME).exists())
                proof = t.read(final/'native-install.json')
                self.assertFalse(proof['first_mount_attempted'])
                self.assertNotEqual(t.read(state)['generation'], proof['lifecycle']['generation'])
                t.doCleanups()

    def test_first_enrollment_rejects_numeric_alias_in_original_close(self):
        t, root, final, journal = self.fixture('after-unlink')
        path = final/'native-install.json'
        original = t.read(path)
        t.save(path, dict(original, guard=dict(original['guard'], status=False)))
        before = t.snapshot()
        t.guard_calls.clear()
        with patch.object(binding, 'enroll', side_effect=AssertionError('early enrollment')):
            for explicit in (False, True):
                self.resume_install(t, root, final, explicit, 'binding-resolution-guard')
                self.assertFalse(t.guard_calls)
                self.assertEqual(t.snapshot(), before)

    def test_direct_enrollment_requires_original_generation_until_bound(self):
        t, root, final, journal = self.fixture('before-enrollment')
        self.assertFalse(journal.exists())
        self.assertFalse((final/binding.NAME).exists())
        path = root/'lifecycle'/journal.name
        state = t.read(path)
        changed = dict(state, generation='f' * 32)
        for code in ('missing-lifecycle', 'lifecycle-generation-conflict'):
            with self.subTest(code=code):
                if code == 'missing-lifecycle':
                    path.unlink()
                else:
                    t.save(path, changed)
                before = t.snapshot()
                t.guard_calls.clear()
                with patch.object(binding, 'enroll', side_effect=AssertionError('early enrollment')), \
                        self.assertRaisesRegex(recovery.Refusal, code):
                    self.direct(root, final)
                self.assertFalse(t.guard_calls)
                self.assertEqual(t.snapshot(), before)
        t.save(path, state)
        proof_path = final/'native-install.json'
        proof = t.read(proof_path)
        del proof['lifecycle']
        t.save(proof_path, proof)
        # Older proofs can carry the generation solely in previous_installation.
        target = self.direct(root, final)
        self.assertTrue((final/binding.NAME).exists())
        # Store.mount opens a new generation before mount_locked checks again.
        t.save(path, changed)
        before = t.snapshot()
        self.assertEqual(self.direct(root, final), target)
        self.assertEqual(t.snapshot(), before)

    def test_explicit_invalid_physical_end_records_failed_attempt_and_can_retry(self):
        for boundary in ('after-rename', 'after-proof'):
            with self.subTest(boundary=boundary):
                t, root, final, journal = self.fixture(boundary)
                path = final/'native-install.json'
                original = t.read(path) if path.exists() else None
                guarded = _native.guarded
                def extra_tail(*args, **kwargs):
                    receipt = guarded(*args, **kwargs)
                    return dict(receipt, physical_end=receipt['committed_end'] + 4096)

                with patch.object(_native._scan, 'mounts', return_value=[]), \
                        patch.object(_native, 'guarded', extra_tail):
                    result = recovery.continue_creation(root, t.workspace, t.transaction)
                self.assertEqual(result['status'], 'blocked', result)
                self.assertEqual(result['code'], 'invalid-install-close')
                failed, = t.read(journal)['installation']['continuation_receipts']
                self.assertEqual(failed['outcome'], 'failed')
                self.assertTrue(failed['guard']['core_consumed'])
                self.assertEqual(failed['guard']['physical_end'], t.anchor['committed_end'] + 4096)
                self.assertEqual(t.read(path) if path.exists() else None, original)
                self.assertFalse((root/'lifecycle'/journal.name).exists())
                with patch.object(_native._scan, 'mounts', return_value=[]), \
                        patch.object(_native._scan, 'move', side_effect=AssertionError('rename replay')):
                    result = recovery.continue_creation(root, t.workspace, t.transaction)
                self.assertEqual(result['status'], 'installed-unmounted', result)
                self.assertFalse(journal.exists())
                proof = t.read(path)
                history = proof if original else proof['previous_installation']
                first, second = history['continuation_receipts']
                self.assertEqual(first, failed)
                self.assertEqual(second['outcome'], 'consumed')
                self.assertNotEqual(first['attempt'], second['attempt'])
                if original:
                    self.assertEqual(proof['guard'], original['guard'])
                t.doCleanups()

    def test_direct_existing_proof_conflicts_are_read_only(self):
        t, root, final, journal = self.fixture('after-proof')
        path = final/'native-install.json'
        original = t.read(path)
        previous = original['previous_installation']
        wrong = dict(original['lifecycle'], generation='f' * 32)
        for change in (
                {'operation': 'native-create'}, {'complete': 1}, {'id': 'a' * 32}, {'transaction': 'b' * 32},
                {'target': dict(original['target'], file=[1, 2])}, {'extra': True},
                {'guard': dict(original['guard'], core_consumed=False)},
                {'guard': dict(original['guard'], parent_close_errno=5)},
                {'guard': dict(original['guard'], status=False)},
                {'guard': dict(original['guard'], physical_end=0)},
                {'guard': dict(original['guard'], root_digest='a' * 64)},
                {'first_mount_attempted': True}, {'first_mount_attempted': 0},
                {'first_use': {'accepted': True}}, {'first_use': {'accepted': 0}},
                {'first_use': {'accepted': False, 'operation': 'a' * 32}},
                {'previous_installation': dict(previous, first_mount_attempted=True)},
                {'previous_installation': dict(previous, rename_attempted=False)},
                {'previous_installation': dict(previous, metadata={})},
                {'lifecycle': wrong, 'previous_installation': dict(previous, lifecycle=wrong)},
                {'continuation_receipts': {}},
                {'continuation_receipts': [dict(attempt='a' * 32, outcome='consumed', guard={})]}):
            with self.subTest(change=next(iter(change))):
                t.save(path, {**original, **change})
                self.refused_direct(t, root, final)
        for missing in ('first_use', 'first_mount_attempted', 'guard', 'previous_installation'):
            with self.subTest(missing=missing):
                t.save(path, {k: v for k, v in original.items() if k != missing})
                self.refused_direct(t, root, final)
        t.save(path, original)
        record = t.read(journal)
        for change in ({'lifecycle': None}, {'lifecycle': wrong}, {'continuation_receipts': [{}]},
                       {'first_mount_attempted': 0}, {'outcome': 'prepared'}):
            with self.subTest(journal=change):
                t.save(journal, dict(record, installation={**record['installation'], **change}))
                self.refused_direct(t, root, final)

    def test_direct_guard_refusal_precedes_publication_with_or_without_proof(self):
        for boundary in ('after-rename', 'after-proof'):
            with self.subTest(boundary=boundary):
                t, root, final, journal = self.fixture(boundary)
                before = t.snapshot()
                t.guard_calls.clear()
                t.guard_anchor = dict(t.anchor, generation=t.anchor['generation'] + 1)
                with self.assertRaisesRegex(core.StallionError, 'original-anchor mismatch'):
                    self.direct(root, final)
                self.assertEqual([expected for _, expected in t.guard_calls], [t.anchor])
                self.assertEqual(t.snapshot(), before)
                t.guard_anchor = t.anchor
                target = self.direct(root, final)
                self.assertEqual(target['file'], t.ident(final/'image.sfs'))
                self.assertFalse(journal.exists())
                self.assertTrue((final/binding.NAME).exists())
                t.doCleanups()

    def test_direct_reentry_preserves_receipts_across_publication_cuts(self):
        for cut in ('journal', 'proof', 'metadata', 'lifecycle'):
            for start_explicit, end_explicit in ((False, False), (False, True), (True, False)):
                with self.subTest(cut=cut, start_explicit=start_explicit, end_explicit=end_explicit):
                    t, root, final, journal = self.fixture('after-proof')
                    path = final/'native-install.json'
                    original = t.read(path)
                    failed = dict(attempt='a' * 32, outcome='failed', guard={'status': 5})
                    t.save(path, dict(original, continuation_receipts=[failed]))
                    publish = recovery.Admission.publish
                    stop = {'journal': journal, 'proof': path, 'metadata': final/'meta.json',
                            'lifecycle': root/'lifecycle'/journal.name}[cut]

                    def interrupt(a, destination, value):
                        publish(a, destination, value)
                        if destination == stop and (stop != journal or
                                value['installation']['continuation_receipts'][-1]['outcome'] == 'consumed'):
                            raise Cut(cut)

                    def resume(explicit):
                        if not explicit:
                            return self.direct(root, final)
                        with patch.object(_native._scan, 'mounts', return_value=[]):
                            result = recovery.continue_creation(root, t.workspace, t.transaction)
                        self.assertEqual(result['status'], 'installed-unmounted', result)

                    t.guard_calls.clear()
                    with patch.object(recovery.Admission, 'publish', interrupt), self.assertRaises(Cut):
                        resume(start_explicit)
                    first = t.read(journal)['installation']['continuation_receipts'][0]
                    self.assertEqual(first['outcome'], 'consumed')
                    self.assertEqual(t.guard_calls[0][1], t.anchor)
                    resume(end_explicit)
                    self.assertFalse(journal.exists())
                    proof = t.read(path)
                    for key, value in original.items():
                        self.assertEqual(proof[key], value)
                    attempts = proof['continuation_receipts']
                    self.assertEqual(attempts[:2], [failed, first])
                    self.assertEqual(len(attempts), 3)
                    self.assertEqual(attempts[-1]['outcome'], 'consumed')
                    self.assertEqual(t.read(root/'lifecycle'/journal.name), original['lifecycle'])
                    t.doCleanups()

    def test_direct_proof_change_during_guard_or_after_publication_keeps_journal(self):
        for during_guard in (True, False):
            with self.subTest(during_guard=during_guard):
                t, root, final, journal = self.fixture('after-proof')
                path = final/'native-install.json'
                damaged = []
                original = _native.guarded if during_guard else recovery.publish_lifecycle

                def change(*args, **kwargs):
                    result = original(*args, **kwargs)
                    t.save(path, dict(t.read(path), first_mount_attempted=True))
                    damaged.append(path.read_bytes())
                    return result

                hook = patch.object(_native, 'guarded', change) if during_guard else patch.object(
                    recovery, 'publish_lifecycle', change)
                before = journal.read_bytes()
                with hook, self.assertRaises(recovery.Refusal):
                    self.direct(root, final)
                self.assertEqual(damaged, [path.read_bytes()])
                self.assertTrue(journal.exists())
                if during_guard:
                    self.assertEqual(journal.read_bytes(), before)
                self.assertFalse((final/binding.NAME).exists())
                self.refused_direct(t, root, final)
                t.doCleanups()

    def test_adjacent_lifecycle_and_authority_conflicts_are_read_only(self):
        for fault in ('generation', 'id', 'payload', 'object', 'owner', 'guard', 'pending', 'mount'):
            with self.subTest(fault=fault):
                t, root, final, journal = self.fixture('after-lifecycle')
                state_path = root/'lifecycle'/(t.workspace+'.json')
                state = t.read(state_path)
                if fault in ('generation', 'id', 'payload', 'object'):
                    state[fault] = 'f'*32 if fault in ('generation', 'id') else [1, 2]
                    t.save(state_path, state)
                elif fault == 'owner': state_path.chmod(0o644)
                elif fault == 'guard':
                    proof = t.read(final/'native-install.json')
                    proof['guard']['uuid'] = 'f'*32
                    t.save(final/'native-install.json', proof)
                else:
                    record = t.read(journal)
                    if fault == 'pending': record['child_pending'] = True
                    else: record['installation']['first_mount_attempted'] = True
                    t.save(journal, record)
                self.refused_direct(t, root, final)
                before = t.snapshot(); guards = len(t.guard_calls)
                with patch.object(_native._scan, 'mounts', return_value=[]):
                    result = recovery.continue_creation(root, t.workspace, t.transaction)
                self.assertEqual(result['status'], 'blocked', result)
                self.assertEqual(before, t.snapshot())
                self.assertEqual(guards, len(t.guard_calls))
                t.doCleanups()
