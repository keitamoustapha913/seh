"""One bounded, operator-reviewed project operation for the stable CLI.

This module consumes caller-supplied source and review material. It does not
select bundled fixtures, promote a candidate, or grant production authority.
"""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from . import (composition_guardian as cg, execution_plan as ep,
               general_assurance as ga, general_compilation as gc,
               general_verification as gv, implementation_batch as ib,
               oracle_v2 as ov, project_review as pr, worker_guardian as wg)
from .agent import CodexAdapter
from .contracts import ContractError, LocalBoundary, digest, encode
from .store import new_id

BOUNDARY = LocalBoundary()
WORKLOAD_FIELDS = {
    'documents', 'excluded', 'reference', 'candidate_review', 'groups',
    'pairs', 'seed', 'scope', 'protected', 'entrypoint', 'contract',
    'mutants', 'inspection_claims',
}


def _validate_workload(workload):
    if type(workload) is not dict or set(workload) != WORKLOAD_FIELDS:
        raise ContractError('Invalid project workload fields or source/review material')
    documents = workload['documents']
    if type(documents) is not dict or not documents:
        raise ContractError('At least one operator-supplied Markdown source is required')
    for name, raw in documents.items():
        if type(name) is not str or type(raw) not in (bytes, str):
            raise ContractError('Source documents must be named UTF-8 strings or byte strings')
        try:
            raw.decode('utf-8') if type(raw) is bytes else raw.encode('utf-8')
        except (UnicodeDecodeError, UnicodeEncodeError) as error:
            raise ContractError('Source documents must be UTF-8') from error
    seed = workload['seed']
    if type(seed) is not dict or not seed:
        raise ContractError('An operator-supplied project seed is required')
    for raw in seed.values():
        if type(raw) not in (bytes, str):
            raise ContractError('Project seed files must be UTF-8 strings or byte strings')
        try:
            raw.decode('utf-8') if type(raw) is bytes else raw.encode('utf-8')
        except (UnicodeDecodeError, UnicodeEncodeError) as error:
            raise ContractError('Project seed files must be UTF-8') from error
    for field in ('reference', 'candidate_review', 'contract', 'scope', 'mutants'):
        if not workload[field]:
            raise ContractError('Missing required project review field: ' + field)
    if (type(workload['contract']) is not dict
            or workload['contract'].get('schema_version') != ov.PROFILE):
        raise ContractError('The stable project flow requires the finite typed oracle profile')
    if type(workload['groups']) is not dict or type(workload['pairs']) is not list:
        raise ContractError('Execution unit groups and compatible pairs are required')
    if type(workload['protected']) is not list or type(workload['mutants']) is not list:
        raise ContractError('Protected paths and distinguished controls must be finite lists')
    if type(workload['inspection_claims']) is not dict:
        raise ContractError('Inspection claim mapping must be a dictionary')
    if type(workload['entrypoint']) is not str:
        raise ContractError('A reviewed project entrypoint is required')
    normalized = dict(workload)
    normalized['documents'] = {
        name: raw if type(raw) is bytes else raw.encode('utf-8')
        for name, raw in documents.items()
    }
    normalized['seed'] = {
        name: raw if type(raw) is bytes else raw.encode('utf-8')
        for name, raw in seed.items()
    }
    return normalized


def _validate_project_material(workload, review, plan, contract, coverage):
    """Run project-scope and control checks that do not need any approval."""
    seed = pr.checked_snapshot(workload['seed'], nested=True)
    units = [unit['id'] for unit in plan['units']]
    allowed, protected = pr._canonical_scope(
        seed, units, workload['scope'], workload['protected'], nested=True)
    entrypoint = workload['entrypoint']
    if type(entrypoint) is not str or not entrypoint.endswith('.py'):
        raise ContractError('Exact nested Python entrypoint required')
    ib.snapshot({entrypoint: b''}, nested=True)
    possible = set(seed) | {
        name for rules in allowed.values() for name in rules['create']
    }
    if len({name.casefold() for name in possible}) != len(possible):
        raise ContractError('Ambiguous case-folded project paths')
    ib.snapshot({name: b'' for name in possible}, nested=True)
    if entrypoint not in possible or entrypoint in {
            name for rules in allowed.values() for name in rules['delete']}:
        raise ContractError('Entrypoint missing or scheduled for deletion')

    claims = {claim['id']: claim for claim in review['package']['claims']}
    for claim_id, rule in workload['inspection_claims'].items():
        if claim_id not in claims or claims[claim_id]['method'] != 'inspection':
            raise ContractError('Invalid inspection claim')
        if type(rule) is str and rule in protected:
            continue
        from .nested_project import validate_inspection
        validate_inspection(rule, possible)
    missing = set(claims) - set(coverage['mapped_claim_ids']) - set(workload['inspection_claims'])
    if missing:
        raise ContractError('Mandatory claim coverage missing: ' + ','.join(sorted(missing)))

    if not 1 <= len(workload['mutants']) <= pr.MAX_MUTANTS:
        raise ContractError('Separately selected finite semantic mutant inventory required')
    seen, covered, variants = set(), set(), []
    for mutant in workload['mutants']:
        if (type(mutant) is not dict
                or set(mutant) != {'id', 'files', 'contradicts', 'rationale'}
                or type(mutant['id']) is not str
                or not gv.ID.fullmatch(mutant['id'])
                or mutant['id'] in seen):
            raise ContractError('Invalid mutant identity')
        files = pr.checked_snapshot(ib.unpack(mutant['files']), nested=True)
        if not files or entrypoint not in files or not set(files) <= possible:
            raise ContractError('Mutant must use reviewed project file inventory')
        if any(files.get(name) != seed[name] for name in protected):
            raise ContractError('Mutant changes protected file')
        targets = mutant['contradicts']
        if (type(targets) is not list or not targets
                and contract['schema_version'] != ov.PROFILE
                or any(type(target) is not str for target in targets)
                or len(set(targets)) != len(targets)
                or not set(targets) <= set(coverage['mapped_claim_ids'])):
            raise ContractError('Invalid mutant claim targets')
        if (type(mutant['rationale']) is not str
                or not mutant['rationale'].strip()
                or len(mutant['rationale'].encode()) > 2048):
            raise ContractError('Independent mutant rationale required')
        seen.add(mutant['id'])
        covered.update(targets)
        variants.append({**mutant, 'files': files, 'contradicts': sorted(targets)})
    ov.validate_variants(contract, variants)
    if covered != set(coverage['mapped_claim_ids']):
        raise ContractError('Every dynamic claim requires a reviewed distinguishing mutant target')
    if any(case['target'].casefold() in {
            name.split('/')[0].casefold() for name in possible}
            for case in contract['cases']):
        raise ContractError('Verification target collides with reviewed project inventory')
    return {'seed': seed, 'allowed': allowed, 'protected': protected,
            'entrypoint': entrypoint, 'mutants': variants}


def _check_project_packet_budget(store, run_id, manifest_ref, review,
                                 reference, contract, workload, material):
    from .trial import runtime_identity

    # Reference identities have fixed, bounded shapes. These local placeholders
    # are used only to account for serialized size and are never persisted,
    # returned, or passed to an authorization API.
    ref_shape = {'id': 'PREFLIGHT-' + ('0' * 32), 'revision': 1,
                 'sha256': '0' * 64}
    packet = {
        'version': 1, 'profile': pr.NESTED_PROFILE,
        'store': {'epoch': store.epoch, 'file_key': list(store.file_key)},
        'run_id': run_id, 'manifest_ref': manifest_ref,
        'review_ref': review['package_ref'],
        'acknowledgement_ref': ref_shape,
        'execution_plan_ref': ref_shape, 'runtime': runtime_identity(),
        'reference': reference, 'seed': material['seed'],
        'allowed': material['allowed'], 'protected': material['protected'],
        'entrypoint': material['entrypoint'], 'contract': contract,
        'mutants': material['mutants'],
        'inspection_claims': workload['inspection_claims'],
        'reference_origin': 'operator_selected_not_authenticated',
        'effects': 'cooperative_local_read_only_runtime_no_containment',
        'semantic_completeness': 'UNKNOWN',
        'production_acceptance': 'NOT_EVALUATED',
        'dependency_policy': 'stdlib_only_no_dependency_installation',
    }
    if len(encode(packet)) > pr.MAX_PACKET:
        raise ContractError('Project review exceeds bounded packet budget')


def _preflight_normalized_workload(w):
    """Validate core contracts without acknowledgements or execution."""
    from .store import Store
    with TemporaryDirectory(prefix='seh-project-preflight-') as directory:
        with Store(Path(directory) / 'state.sqlite3') as store:
            imported = gc.import_documents(
                store, w['documents'], excluded=w['excluded'],
                command_id=new_id('PREFLIGHT'), boundary=BOUNDARY)
            run_id = imported['run_ref']
            source_ref, _manifest = gc.manifest(store, run_id)
            reference = deepcopy(w['reference'])
            candidate = deepcopy(w['candidate_review'])
            for package in (reference, candidate):
                supplied_ref = package.get('manifest_ref')
                if supplied_ref not in (None, source_ref):
                    raise ContractError('Review is bound to a different source manifest')
                package['manifest_ref'] = source_ref
            assessments = [gc.validate_review(store, run_id, package)
                           for package in (reference, candidate)]
            from .semantic_analysis import compare
            if compare(reference, candidate)['differences']:
                raise ContractError('Reference and candidate review differ; resolve before continuing')
            for assessment in assessments:
                if (not assessment['obligation_count']
                        or any(assessment[key] for key in (
                            'unreviewed_spans', 'obligations_without_claims',
                            'open_issues', 'excluded_non_markdown',
                            'unreviewed_reference_count'))):
                    raise ContractError('Unresolved source or semantic review inventory')
            gc.submit_review(
                store, run_id, candidate,
                expected_generation=store.snapshot(run_id)['generation'],
                command_id=new_id('PREFLIGHT'), boundary=BOUNDARY)
            review = gc.latest(store, run_id)
            blockers = []
            if review['assessment']['excluded_non_markdown']:
                blockers.append('Excluded non-Markdown assets require review')
            if review['assessment']['unreviewed_reference_count']:
                blockers.append('Unreviewed source references')
            plan = ep.compile_plan(
                candidate, groups=deepcopy(w['groups']),
                compatible_pairs=deepcopy(w['pairs']), max_workers=2,
                global_blockers=blockers)
            if plan['blockers'] or any(unit['blockers'] for unit in plan['units']):
                raise ContractError('Unresolved execution plan blockers')
            contract = deepcopy(w['contract'])
            supplied_review = contract.get('review_ref')
            if supplied_review not in (None, review['package_ref']):
                raise ContractError('Verification contract is bound to another review')
            contract['review_ref'] = review['package_ref']
            coverage = gv.validate(contract, review)
            material = _validate_project_material(w, review, plan, contract, coverage)
            _check_project_packet_budget(
                store, run_id, source_ref, review, reference, contract, w, material)
    return None


def validate_workload(workload):
    """Validate JSON workload and core contracts without approvals.

    Source-bound checks use an isolated temporary Store. It records no
    acknowledgement, project approval, backend probe, execution, or result.
    The store is removed before returning. No authority-bearing object returns.
    """
    _preflight_normalized_workload(_validate_workload(workload))
    return None


def _confirm(confirm, step, reviewed, challenge):
    answer = confirm(step, reviewed, challenge)
    if type(answer) is not str or answer != challenge:
        raise ContractError('Exact local confirmation required for ' + step)
    return answer


def _review_and_authorize(confirm, step, reviewed, challenge, authorize):
    """Pass the exact confirmed text to one core authorization function."""
    answer = _confirm(confirm, step, reviewed, challenge)
    return authorize(answer)


def _packet(title, value):
    return {'title': title, 'review': value, 'sha256': digest(encode(value))}


def _challenge(prefix, packet):
    return prefix + ' ' + packet['sha256']


def run_project(store, workload, confirm, *, before_implementation=None):
    """Run one finite reviewed project operation in the caller's local store.

    `confirm(step, reviewed_dict, exact_challenge)` must return the exact
    challenge displayed by the CLI. `before_implementation`, when supplied,
    is called after exact implementation authorization and immediately before
    dispatch so the deployment gate can durably mark that high-risk boundary.
    """
    if not callable(confirm):
        raise ContractError('A local exact-review confirmation callback is required')
    if before_implementation is not None and not callable(before_implementation):
        raise ContractError('Before-implementation dispatch marker must be callable')
    w = _validate_workload(workload)
    _preflight_normalized_workload(w)
    imported = gc.import_documents(
        store, w['documents'], excluded=w['excluded'], command_id=new_id('CMD'),
        boundary=BOUNDARY)
    run_id = imported['run_ref']
    source_ref, manifest = gc.manifest(store, run_id)
    reference = deepcopy(w['reference'])
    candidate = deepcopy(w['candidate_review'])
    for review in (reference, candidate):
        supplied_ref = review.get('manifest_ref')
        if supplied_ref not in (None, source_ref):
            raise ContractError('Review is bound to a different source manifest')
        review['manifest_ref'] = source_ref
    assessment = gc.validate_review(store, run_id, reference)
    gc.validate_review(store, run_id, candidate)
    from .semantic_analysis import compare
    comparison = compare(reference, candidate)
    if comparison['differences']:
        raise ContractError('Reference and candidate review differ; resolve before continuing')
    source_packet = {
        'manifest_ref': source_ref,
        'documents': {name: {'utf8': raw.decode('utf-8'), 'sha256': digest(raw)}
                      for name, raw in w['documents'].items()},
        'manifest': manifest, 'reference': reference,
        'candidate_review': candidate, 'reference_assessment': assessment,
        'comparison': comparison,
        'independence': 'SUPPLIED_BY_OPERATOR_NOT_AUTHENTICATED',
    }
    source_review = _packet('Source and candidate review', source_packet)
    _confirm(confirm, 'source-review', source_review,
             _challenge('REVIEW SOURCES', source_review))

    gc.submit_review(
        store, run_id, candidate,
        expected_generation=store.snapshot(run_id)['generation'],
        command_id=new_id('CMD'), boundary=BOUNDARY)
    latest_review = gc.latest(store, run_id)
    _review_and_authorize(
        confirm, 'candidate-review', latest_review, gc.challenge(latest_review),
        lambda answer: gc.acknowledge(
            store, run_id, package_ref=latest_review['package_ref'],
            confirmation=answer,
            expected_generation=store.snapshot(run_id)['generation'],
            command_id=new_id('CMD'), boundary=BOUNDARY))

    ep.record(
        store, run_id, BOUNDARY,
        expected_generation=store.snapshot(run_id)['generation'],
        command_id=new_id('CMD'), groups=deepcopy(w['groups']),
        compatible_pairs=deepcopy(w['pairs']), max_workers=2)
    contract = deepcopy(w['contract'])
    contract['review_ref'] = latest_review['package_ref']
    project = pr.prepare(
        store, run_id, reference, ib.unpack(ib.snapshot(w['seed'], nested=True)),
        w['scope'], w['protected'], w['entrypoint'], contract, w['mutants'],
        w['inspection_claims'], profile=pr.NESTED_PROFILE)
    project_ref = _review_and_authorize(
        confirm, 'project-and-oracle-review', project, pr.challenge(project),
        lambda answer: pr.authorize(store, project, BOUNDARY, confirmation=answer))

    probe_packet = _packet('Local Codex capability probe', {
        'profile': 'workspace-write', 'operations': ['--version', 'exec --help', 'login status'],
        'project_review_ref': project_ref,
        'limitations': 'Probe only. It does not authorize model execution or establish containment.',
    })
    _confirm(confirm, 'backend-probe', probe_packet,
             _challenge('PROBE CODEX', probe_packet))
    adapter = CodexAdapter()
    backend = adapter.probe('workspace-write')

    batch = ib.prepare(
        store, run_id, ib.unpack(ib.snapshot(w['seed'], nested=True)), BOUNDARY,
        adapter=adapter, profile='workspace-write', project_review_ref=project_ref,
        worker_ownership=wg.PROFILE, composition_ownership=cg.PROFILE)
    if batch['plan']['backend'] != backend:
        raise ContractError('Codex identity changed after the reviewed capability probe')
    _review_and_authorize(
        confirm, 'implementation', batch, ib.challenge(batch),
        lambda answer: ib.authorize(
            store, batch['id'], BOUNDARY, reviewed_plan_ref=batch['plan_ref'],
            confirmation=answer))
    if before_implementation is not None:
        before_implementation()
    batch = ib.run(store, batch['id'], BOUNDARY, adapter=adapter)
    if batch['state'] != 'CAPTURED':
        raise ContractError('Implementation did not produce a clean captured candidate')

    code, provenance = ib.verification_source(store, run_id, batch['id'])
    verification = gv.prepare(
        store, run_id, contract, code, BOUNDARY,
        batch_id=batch['id'], worker_ownership=wg.PROFILE)
    native_challenge = gv.challenge(verification)
    candidate_packet = {
        'verification': verification,
        'native_verification_challenge': native_challenge,
        'captured_candidate_utf8': code.decode('utf-8'),
        'candidate_provenance': provenance,
        'controls': deepcopy(verification['plan']['mutants']),
        'scope': 'Native verification runs as this local user. No containment is claimed.',
    }
    candidate_review_packet = _packet('Candidate and separate native verification', candidate_packet)
    candidate_challenge = _challenge('REVIEW CANDIDATE', candidate_review_packet)
    _confirm(confirm, 'candidate-and-native-verification-review',
             candidate_review_packet, candidate_challenge)
    # Re-read after the full candidate packet was reviewed, then bind native
    # authorization to the exact saved verifier plan.
    current_code, current_provenance = ib.verification_source(store, run_id, batch['id'])
    if current_code != code or current_provenance != provenance:
        raise ContractError('Captured candidate changed during review')
    _review_and_authorize(
        confirm, 'native-verification', verification, native_challenge,
        lambda answer: gv.authorize(
            store, verification['id'], BOUNDARY,
            reviewed_plan_ref=verification['plan_ref'], confirmation=answer))
    verification = gv.run(store, verification['id'], BOUNDARY)
    result = verification.get('result') or {}
    if (verification['state'] != 'FINISHED' or result.get('outcome') != 'SCOPED_SUPPORTED'
            or not (result.get('oracle_assessment') or {}).get('adequate')):
        raise ContractError('Native verification did not reconcile the reviewed finite oracle')

    identifiers = {
        'cases': sorted(c['id'] for c in verification['plan']['contract']['cases']),
        'claims': sorted(c['id'] for c in verification['plan']['claims']),
        'variants': sorted(m['id'] for m in verification['plan']['mutants']),
    }
    export_packet = _packet('Categorical export identifiers', {
        'identifiers': identifiers, 'result_ref': verification['result_ref'],
        'scope': 'categorical evidence only',
    })
    _confirm(confirm, 'categorical-export-review', export_packet,
             _challenge('EXPORT CATEGORIES', export_packet))
    categories = ga.categorical_report(
        store, run_id, reviewed_identifiers=identifiers)
    if (not categories['oracle_adequate']
            or categories['variant_expected'] != categories['variant_recorded']):
        raise ContractError('Categorical export did not reconcile exact controls')
    public_categories = {
        key: categories[key] for key in (
            'profile', 'receipt_reconciliation', 'cases', 'variant_expected',
            'variant_recorded', 'claims', 'oracle_adequate', 'outcome',
            'semantic_completeness', 'dispatch_authorized', 'production_acceptance')
    }
    readiness = ga.inspect(store, run_id)
    if (readiness['reviewed_project_readiness'] != 'FINITE_REVIEWED_PROFILE_RECONCILED'
            or readiness['dispatch_authorized']
            or readiness['production_acceptance'] != 'NOT_EVALUATED'):
        raise ContractError('Project evidence does not reconcile within its cooperative scope')
    return {
        'status': 'SCOPED_SUPPORTED', 'run_id': run_id,
        'verification_id': verification['id'], 'result_ref': verification['result_ref'],
        'categories': public_categories, 'semantic_completeness': 'UNKNOWN',
        'dispatch_authorized': False, 'production_acceptance': 'NOT_EVALUATED',
    }
