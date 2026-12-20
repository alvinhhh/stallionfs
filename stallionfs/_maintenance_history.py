"""Observe an installed candidate against an independently retained upgrade."""

from contextlib import ExitStack, contextmanager
import fcntl
import os
import stat
from pathlib import Path


AUTHORITY = 'post-upgrade-authority'
HISTORY = 'post-upgrade-history'
PIN = 'post-upgrade-pin'
CHAIN = 'post-upgrade-chain'
COVERAGE = 'post-upgrade-coverage'
STAGE = 'post-upgrade-stage'
REMOVAL = 'post-upgrade-removal'
PHASES = ('prepare', 'publish', 'verify')
STAGE_FIELDS = {'path', 'status', 'blocking', 'workspace', 'identity', 'owner_identity',
                'payload_identity', 'control_hashes'}


def same(o, left, right, code):
    # JSON types matter for identities, outcomes and historical assertions.
    o.require(o.canonical_json(left) == o.canonical_json(right), code)


def quiet(o, activity, request):
    o.require(isinstance(activity, dict) and activity.get('cooperative_downtime') is True
              and all(activity.get(k) == [] for k in ('mounts', 'helpers', 'descendants', 'uncertainties'))
              and activity.get('boot_id') == request['cooperation']['boot_id']
              and type(activity.get('observed_ns')) is int
              and 0 < request['cooperation']['confirmed_ns'] <= request['acquisition']['acquired_ns']
              <= activity['observed_ns'], HISTORY)


class Evidence:
    def __init__(self, o, directory):
        self.o = o
        self.directory = directory
        self.files = []

    def raw(self, name, pin, limit):
        path = self.directory.path / name
        data = self.o.retained_read(path, limit, private=True)
        self.o.require(self.o.sha256(data) == self.o.identifier(pin, 64), PIN, path)
        self.files.append((path, limit, pin))
        return data

    def document(self, name, pin, limit=None):
        return self.o.strict_json(self.raw(name, pin, limit or self.o.LIMITS['output']))

    def names(self):
        names = set()
        with os.scandir(self.directory.fd) as entries:
            for entry in entries:
                self.o.require(len(names) < 256, CHAIN)
                names.add(entry.name)
        return names

    def recheck(self):
        for path, limit, pin in self.files:
            self.o.require(self.o.sha256(self.o.retained_read(path, limit, private=True)) == pin, PIN, path)
        self.directory.check()


@contextmanager
def evidence(o, pins, request, output):
    path = pins['path']
    o.require(type(path) is str and path == str(Path(path)) and Path(path).is_absolute()
              and o.valid_identity(pins['identity']), AUTHORITY)
    directory = o.Retention(path)
    primary = None
    try:
        o.output_scope(directory, request)
        same(o, directory.identity, pins['identity'], PIN)
        o.require(directory.identity != output.identity, PIN)
        try:
            fcntl.flock(directory.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise o.Refusal('upgrade-transaction-busy', path) from None
        proof = Evidence(o, directory)
        yield proof
        proof.recheck()
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            directory.close()
        except BaseException as error:
            if primary is None:
                raise
            primary.cleanup_failures = o.merge_cleanup(o.cleanup_log(primary), o.cleanup_log(error),
                [o.diagnostic(error, path)])


def no_failure(o, directory, code):
    try:
        os.stat('failure.json', dir_fd=directory.fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise o.Refusal(code, directory.path)


def check_stage_owners(o, root, entries, paired):
    stage_owners = set()
    for relative, stage in entries.items():
        if stage['status'] != 'recognized-completed-create':
            continue
        fields = STAGE_FIELDS
        if paired:
            fields = fields | {'provenance'}
            o.require(stage.get('provenance') in ('predecessor', 'candidate'), STAGE)
        o.require(o.has_fields(stage, fields), STAGE)
        workspace = o.identifier(stage['workspace'], 32)
        owner = 'workspaces/'+workspace
        native = entries.get(owner)
        o.require(native is not None and native['status'] == 'recognized-offline-native'
                  and workspace not in stage_owners, STAGE, root/owner)
        stage_owners.add(workspace)
        same(o, stage['owner_identity'], native['identity'], STAGE)
        same(o, stage['payload_identity'], native['payload_identity'], STAGE)
        owner_controls = [owner+'/'+name for name in ('meta.json', 'native-create.json', 'native-install.json')]
        controls = stage['control_hashes']
        o.require(o.has_fields(controls, {*owner_controls, relative+'/native-create',
                                          relative+'/create-spec.json'}), STAGE)
        for digest in controls.values():
            o.identifier(digest, 64)
        native_controls = native.get('control_hashes')
        o.require(type(native_controls) is dict, STAGE, root/owner)
        for member in owner_controls:
            same(o, controls[member], native_controls.get(member), STAGE)


def coverage(o, report, request, binding):
    roots = request['roots']
    same(o, report['request_binding'], binding, COVERAGE)
    o.require(o.complete_roots(report, roots) and report['status'] == 'no-known-blockers-at-observation'
              and type(report['exit_code']) is int and report['cleanup_complete'] is True
              and report['cleanup_failures'] == [] and report['maintenance_clearance'] is False
              and report['public_upgrade_support'] == [] and len(report['roots']) == len(roots), COVERAGE)
    for key in o.REPORT_CONTEXT:
        same(o, report[key], request[key], COVERAGE)
    quiet(o, report['activity'], request)
    o.require(type(report['started_ns']) is int and type(report['finished_ns']) is int
              and report['activity']['observed_ns'] <= report['started_ns'] <= report['finished_ns'], HISTORY)
    by_path = {}
    by_identity = {}
    claims = {}

    def claim(identity, location):
        o.require(o.valid_identity(identity), COVERAGE)
        o.require(claims.setdefault(tuple(identity), location) == location, COVERAGE)

    for item, row in zip(roots, report['roots']):
        o.require(o.complete_root(row, item) and type(row['entries']) is list, COVERAGE)
        literal = item['literal']
        root = Path(literal)
        identity = row.get('physical_identity')
        same(o, by_path.setdefault(root, identity), identity, COVERAGE)
        if identity is None:
            o.require(item['reason'] == 'default' and row['status'] == 'absent-default'
                      and not row['entries'] and not row['coverage'] and 'duplicate_of' not in row, COVERAGE)
            continue
        o.require(o.valid_identity(identity) and row.get('status') is None, COVERAGE)
        physical = tuple(identity)
        claim(identity, (physical, '.'))
        o.require(row['coverage'] in (['store.json', '.lock', 'cleanup.json', *o.COLLECTIONS],
                                      ['store.json', '.lock', 'cleanup.json:absent', *o.COLLECTIONS]), COVERAGE)
        entries = {}
        objects = set()
        lifecycle = set()
        for entry in row['entries']:
            path = Path(entry['path'])
            o.require(path.parent.parent == root and str(path) == entry['path'] and path.name != '..'
                      and entry['blocking'] is False, COVERAGE)
            relative = str(path.relative_to(root))
            o.require(relative not in entries, COVERAGE)
            # A completed create contains an absolute stage path in its native evidence.
            entries[relative] = entry if path.parent.name == 'staging' else dict(entry, path=relative)
            statuses = {'locks': ('idle-at-observation',), 'lifecycle': ('workspace-lifecycle',),
                        'staging': ('recognized-completed-create',), 'seeds': ('recognized-offline-folder',
                        'recognized-offline-image'), 'workspaces': ('recognized-offline-folder',
                        'recognized-offline-image', 'recognized-offline-native')}
            o.require(entry['status'] in statuses.get(path.parent.name, ()), COVERAGE)
            if path.parent.name == 'workspaces':
                objects.add(o.identifier(path.name, 32))
            if path.parent.name == 'lifecycle':
                o.require(path.suffix == '.json', COVERAGE)
                lifecycle.add(o.identifier(path.stem, 32))
                if request['operation'] != 'upgrade':
                    o.identifier(entry.get('sha256'), 64)
            if path.parent.name in ('seeds', 'workspaces', 'staging'):
                claim(entry.get('identity'), (physical, relative))
            if path.parent.name in ('seeds', 'workspaces'):
                claim(entry.get('payload_identity'), (physical, relative, 'payload'))
        same(o, sorted(objects), sorted(lifecycle), COVERAGE)
        check_stage_owners(o, root, entries, request['operation'] != 'upgrade')
        # Compare complete rows, including empty entry sets, across physical aliases.
        snapshot = {k: v for k, v in row.items() if k not in ('input', 'duplicate_of', 'entries')}
        snapshot['entries'] = entries
        if physical in by_identity:
            first, expected = by_identity[physical]
            same(o, row.get('duplicate_of'), first, COVERAGE)
            same(o, snapshot, expected, COVERAGE)
        else:
            o.require('duplicate_of' not in row, COVERAGE)
            by_identity[physical] = (literal, snapshot)


def upgrade_record(o, proof, pins, current, session):
    o.require(o.has_fields(pins, {'path', 'identity', 'request_sha256', 'baseline_sha256', 'phases'})
              and type(pins['phases']) is list and len(pins['phases']) == 3, AUTHORITY)
    request_hash = pins['request_sha256']
    original = proof.document('request.json', request_hash)
    same(o, original['authority'], o.upgrade_binding(session), HISTORY)
    for key in ('roots', 'root_contract', 'environment'):
        same(o, original[key], current[key], COVERAGE)
    old, candidate = session['old'], session['candidate']
    same(o, original['old'], old['artifact'], HISTORY)
    same(o, original['candidate'], candidate['artifact'], HISTORY)
    same(o, original['archives'], {role: session[role]['archive'] for role in ('old', 'candidate')}, HISTORY)
    same(o, original['runtime'], old['store_runtime'], HISTORY)
    o.require(original['operation'] == 'upgrade' and original['acquisition']['home'] == session['home']
              and original['acquisition']['uid'] == os.getuid(), HISTORY)
    baseline = proof.document('baseline.json', pins['baseline_sha256'])
    coverage(o, baseline, original, request_hash)
    names = {'request.json', 'authorization.json', 'baseline.json'}
    previous = request_hash
    last_observed = original['acquisition']['acquired_ns']
    for index, (phase, phase_pins) in enumerate(zip(PHASES, pins['phases'])):
        o.require(o.has_fields(phase_pins, {'step_sha256', 'authorization_sha256',
                                           'observation_sha256', 'result_sha256'}), AUTHORITY)
        step_name = 'step-%04d.json' % index
        role = 'candidate' if phase == 'verify' else 'old'
        artifact = session[role]['artifact']['id']
        access = 'none' if phase == 'prepare' else 'possible'
        action = (o.PREPARED, o.PUBLISH, o.VERIFY)[index]
        step = proof.document(step_name, phase_pins['step_sha256'], 65536)
        attempt = step['attempt']
        o.require(type(attempt) is str and attempt.startswith('attempt-') and attempt not in names, CHAIN)
        o.identifier(attempt[8:], 32)
        same(o, step, dict(schema=1, request_sha256=request_hash, previous_sha256=previous,
                           phase=phase, candidate_access=access, installed_state=role, attempt=attempt,
                           next_action=action, baseline_sha256=pins['baseline_sha256']), CHAIN)
        info = os.stat(attempt, dir_fd=proof.directory.fd, follow_symlinks=False)
        o.require(info.st_uid == os.getuid() and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700, CHAIN)
        prefix = Path(attempt)
        auth_hash = phase_pins['authorization_sha256']
        authority = proof.document(prefix/'authorization.json', auth_hash, 4*1024*1024)
        if index == 0:
            proof.raw('authorization.json', auth_hash, 4*1024*1024)
            prepare_attempt = prefix
        same(o, authority, dict(session, cooperation=original['cooperation'], runtime_artifact_id=artifact,
            history=dict(request_sha256=request_hash if index else None, previous_step_sha256=previous if index else None,
                         last_installed=artifact, candidate_access='possible' if index == 2 else 'none',
                         continuous_downtime=True)), HISTORY)
        if phase == 'verify':
            same(o, authority, session, HISTORY)
        observed = proof.document(prefix/'observation.json', phase_pins['observation_sha256'])
        proof.raw(prefix/'activity.json', o.retained_digest(observed['activity']), o.LIMITS['output'])
        coverage(o, observed, original, request_hash)
        o.require(observed['observer_sha256'] == candidate['artifact']['observer_sha256']
                  and last_observed <= observed['activity']['observed_ns'], HISTORY)
        last_observed = observed['finished_ns']
        if phase == 'prepare':
            same(o, observed, baseline, CHAIN)
        else:
            same(o, observed['roots'], baseline['roots'], COVERAGE)
            same(o, observed.get('predecessor_bundle_version'), baseline.get('predecessor_bundle_version'), STAGE)
        result_name = phase+'-result.json'
        result = proof.document(result_name, phase_pins['result_sha256'], 65536)
        same(o, result, dict(status='manual-step-ready', exit_code=0, request_sha256=request_hash,
            step_sha256=phase_pins['step_sha256'], candidate_access=access, next_action=action,
            store_access_eligible=False, maintenance_clearance=False, retained=str(proof.directory.path),
            cleanup_complete=True), CHAIN)
        names.update((attempt, step_name, result_name))
        previous = phase_pins['step_sha256']
    same(o, sorted(proof.names()), sorted(names), CHAIN)
    o.require(last_observed <= current['acquisition']['acquired_ns'], HISTORY)
    return baseline, prepare_attempt, names, last_observed


def stage_policy(o, proof, baseline, prepare_attempt, session, validators):
    stages = {}
    roots = {}
    held = set()
    for row in baseline['roots']:
        root = Path(row['input']['literal'])
        roots[root] = row.get('physical_identity')
        if roots[root] is not None:
            held.add(tuple(roots[root]))
        for entry in row['entries']:
            if entry['status'] == 'recognized-completed-create':
                # coverage checked every repeat before indexing the absolute stage path.
                stages[entry['path']] = entry
            for key in ('identity', 'owner_identity', 'payload_identity'):
                if key in entry:
                    o.require(o.valid_identity(entry[key]), STAGE)
                    held.add(tuple(entry[key]))
    old_versions = None
    if stages:
        old = session['old']
        rows = [item for item in old['inventory'] if item['path'] == o.EXTENSION_INFO]
        o.require(len(rows) == 1 and rows[0]['type'] == 'file', STAGE)
        member = prepare_attempt / 'predecessor-extension.plist'
        data = proof.raw(member, rows[0]['sha256'], o.RESOURCE_LIMIT)
        old_versions = o.predecessor_versions(old, data, baseline['predecessor_bundle_version'], member)

    validators.inherited = stages

    def select(access, path):
        same(o, o.fd_identity(access.directory(access.root)), roots[access.root], COVERAGE)
        expected = stages.get(str(path))
        identity = o.fd_identity(access.directory(path))
        if expected is None:
            o.require(tuple(identity) not in held, STAGE, path)
            role, versions = 'candidate', validators.creation_versions
        else:
            same(o, identity, expected['identity'], STAGE)
            owner = access.root/'workspaces'/expected['workspace']
            o.require(owner in access.fds and owner/'image.sfs' in access.fds, STAGE, owner)
            same(o, o.fd_identity(access.fds[owner]), expected['owner_identity'], STAGE)
            same(o, o.fd_identity(access.fds[owner/'image.sfs']), expected['payload_identity'], STAGE)
            controls = (owner/'meta.json', owner/'native-create.json', owner/'native-install.json',
                        path/'native-create', path/'create-spec.json')
            hashes = {}
            for member in controls:
                if member not in access.raw_hashes:
                    access.read(member, document=False)
                hashes[str(member.relative_to(access.root))] = access.raw_hashes[member]
            same(o, hashes, expected['control_hashes'], STAGE)
            role, versions = 'old', lambda: old_versions
        validators.admit_writer()

        def check(stage):
            if expected is None:
                o.require(all(tuple(stage[key]) not in held for key in ('owner_identity', 'payload_identity')),
                          STAGE, path)
            else:
                same(o, stage, expected, STAGE)
            stage['provenance'] = 'predecessor' if expected else 'candidate'
        return session[role]['store_runtime'], versions, check

    return select


def removal_baseline(o, proof, pins, authority, current, verified_ns):
    o.require(o.has_fields(pins, {'path', 'identity', 'nonce', 'request_sha256', 'authorization_sha256',
                                 'observation_sha256', 'result_sha256'}), REMOVAL)
    nonce = o.identifier(pins['nonce'], 32)
    o.require(nonce != current['nonce'], REMOVAL)
    no_failure(o, proof.directory, REMOVAL)
    removed = proof.document('authorization.json', pins['authorization_sha256'], 4*1024*1024)
    o.require(o.has_fields(removed, set(authority)), REMOVAL)
    o.validate_cooperation(removed['cooperation'])
    for k in ('schema', 'kind', 'roots', 'home', 'session', 'upgrade', 'lineage'):
        same(o, removed[k], authority[k], REMOVAL)
    same(o, [removed['operation'], removed['nonce'], removed['removal']], ['remove', nonce, None], REMOVAL)
    request = proof.document('request.json', pins['request_sha256'])
    for k in ('roots', 'root_contract', 'environment', 'old', 'candidate', 'runtime', 'archives'):
        same(o, request[k], current[k], REMOVAL)
    same(o, [request['operation'], request['nonce'], request['cooperation']],
         ['remove', nonce, removed['cooperation']], REMOVAL)
    o.require(request['acquisition']['home'] == current['acquisition']['home']
              and request['acquisition']['uid'] == os.getuid()
              and verified_ns <= request['acquisition']['acquired_ns'], REMOVAL)
    observed = proof.document('observation.json', pins['observation_sha256'])
    activity = proof.document('activity.json', o.retained_digest(observed['activity']))
    coverage(o, observed, dict(request, activity=activity), o.digest(dict(request, activity=activity)))
    same(o, observed.get('native_evidence'), 'native/native.json', REMOVAL)
    same(o, observed['nonce'], nonce, REMOVAL)
    same(o, observed['original_request_sha256'], pins['request_sha256'], REMOVAL)
    same(o, observed['authorization_sha256'], pins['authorization_sha256'], REMOVAL)
    o.require(observed['store_access_eligible'] is False and observed['observer_sha256']
              == authority['session']['candidate']['artifact']['observer_sha256']
              and observed['finished_ns'] <= current['acquisition']['acquired_ns'], REMOVAL)
    result = proof.document('result.json', pins['result_sha256'], 65536)
    same(o, result, dict(status=observed['status'], exit_code=0, store_access_eligible=False, nonce=nonce,
        request_sha256=pins['request_sha256'], authorization_sha256=pins['authorization_sha256'],
        observation_sha256=pins['observation_sha256'], maintenance_clearance=False, retained=pins['path'],
        cleanup_complete=True, cleanup_failures=[]), REMOVAL)
    return observed['roots']


def observe(o, authority, request, retention, validators):
    session = authority['session']
    old, candidate = (session[role]['artifact']['id'] for role in ('old', 'candidate'))
    same(o, authority['lineage'], dict(through_prepare=[old], handoff_writers=[],
         since_verify_executables=[candidate], since_verify_writers=[candidate]), HISTORY)
    quiet(o, request['activity'], request)
    o.require(session['runtime_artifact_id'] == candidate and session['history']['last_installed'] == candidate
              and session['history']['continuous_downtime'] is True
              and session['history']['candidate_access'] == 'possible', HISTORY)
    o.require(not o._UNRESOLVED_TOOLS, COVERAGE)
    removal = authority['removal']
    o.require((request['operation'] == 'remove') == (removal is None), REMOVAL)
    with ExitStack() as stack:
        pins = authority['upgrade']
        proof = stack.enter_context(evidence(o, pins, request, retention))
        baseline, prepare_attempt, names, verified_ns = upgrade_record(o, proof, pins, request, session)
        expected_roots = None
        if removal is not None:
            prior = stack.enter_context(evidence(o, removal, request, retention))
            expected_roots = removal_baseline(o, prior, removal, authority, request, verified_ns)
        validators.stage_policy = stage_policy(o, proof, baseline, prepare_attempt, session, validators)
        controller_hash = session['controller']['observer_sha256']
        report = o.observe(request, validators=validators, load_validators=lambda: validators, observer_hash=controller_hash)
        retention.cleanup_failures.extend(report['cleanup_failures'])
        report.update(nonce=request['nonce'], store_access_eligible=False, native_evidence='native/native.json',
            original_request_sha256=retention.request_sha256, authorization_sha256=retention.authorization_sha256)
        try:
            coverage(o, report, request, o.digest(request))
            for before, after in zip(baseline['roots'], report['roots']):
                for key in ('input', 'physical_identity', 'status', 'duplicate_of'):
                    same(o, before.get(key), after.get(key), COVERAGE)
                expected = [dict(entry, provenance='predecessor') for entry in o.completed_stages(before)]
                inherited = [entry for entry in o.completed_stages(after) if entry['provenance'] == 'predecessor']
                same(o, inherited, expected, STAGE)
            if expected_roots is not None:
                same(o, report['roots'], expected_roots, REMOVAL)
        except o.Refusal as error:
            report['blockers'].append(o.diagnostic(error, 'post-upgrade-observation'))
            report.update(status='blocked', exit_code=1)
        same(o, sorted(proof.names()), sorted(names), CHAIN)
        local = Evidence(o, retention)
        local.raw('request.json', retention.request_sha256, o.LIMITS['output'])
        local.raw('authorization.json', retention.authorization_sha256, 4*1024*1024)
        local.raw('activity.json', o.retained_digest(report['activity']), o.LIMITS['output'])
        o.check_observer(session['controller'], 'external-observer-digest')
        observation_hash = retention.write('observation.json', o.serialize(report))
    report['pins'] = dict(request_sha256=report['original_request_sha256'],
                          authorization_sha256=report['authorization_sha256'], observation_sha256=observation_hash)
    return report
