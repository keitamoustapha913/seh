"""W5C.2 read-only, bounded evidence disclosure for the pinned fixture.

Never reads mutable project worktrees, executes a verifier, changes a claim, or
includes arbitrary source/candidate/output text. Artifact hashes are identity
checks, not authentication. Callers of project() hold a consistent DB snapshot.
"""
from contextlib import contextmanager
from .contracts import ContractError, data, decode, digest, encode
from . import campaigns, candidate_verification as cv, trial
from .fixture_lab import MODES, CHANGES, fixture_code

VERSION = 'fixture-evidence-context-v1'
MAX_BYTES = 16000
STATES = ('SUPPORTED','REJECTED','INCONCLUSIVE')
CLAIMS = tuple(campaigns.CLAIMS)
LIMITATIONS = [
    'Pinned finite fixture observations only; no universal conformance or semantic completeness.',
    'Cooperative controller-collected observations, not authenticated evidence or containment.',
    'No proof excluding escaped descendants, external effects or activity outside the monitored scope.',
    'Subject means immutable captured bytes, not the current mutable worktree or a live environment attestation.',
    'Oracle/argument conventions are reviewed operationalizations, not necessarily source-implied syntax.',
    'Agent exit status alone is not verification evidence; command failure details were not retained.',
    'Production acceptance is NOT_EVALUATED; the advisory model cannot change any outcome.'
]
OMISSIONS = ['arbitrary source excerpts (pinned obligation meanings included)','candidate code','raw stdout and stderr','raw monitor events',
             'local paths and configuration','arbitrary backend messages','credentials and secret-bearing optional text']


def _require(condition):
    if not condition:
        raise ContractError('Evidence identity or observation reconciliation failed')


def _enum(value, choices):
    _require(type(value) is str and value in choices)
    return value


def _int(value):
    _require(type(value) is int)
    return value


def _bool(value):
    _require(type(value) is bool)
    return value


def _ref(ref):
    # Store.artifact already checks existence, type and content digest. Only
    # generated reference shapes can enter the disclosure, not arbitrary IDs.
    import re
    _require(type(ref) is dict and set(ref)=={'id','revision','sha256'})
    _require(type(ref['id']) is str and re.fullmatch(r'ART-[0-9a-f]{32}',ref['id']))
    _require(type(ref['revision']) is int and ref['revision']>=1)
    _require(type(ref['sha256']) is str and re.fullmatch(r'[0-9a-f]{64}',ref['sha256']))
    return ref


def _id(value,prefix):
    import re
    _require(type(value) is str and re.fullmatch(prefix+r'-[0-9a-f]{32}',value))
    return value


def _hash(value):
    import re
    _require(type(value) is str and re.fullmatch(r'[0-9a-f]{64}',value))
    return value


def _finish(ctx):
    if len(encode({**ctx,'context_sha256':'0'*64}))>MAX_BYTES:
        # No silent partial campaign. An over-budget packet loses its entire
        # basis, not individual cases/controls, and says exactly why.
        ctx={k:v for k,v in ctx.items() if k not in ('basis','subject')}
        ctx.update(status='UNAVAILABLE',reason='evidence_context_budget_exceeded',subject=None,basis=None)
    ctx['context_sha256']=digest(encode(ctx))
    if len(encode(ctx))>MAX_BYTES:raise ContractError('Evidence disclosure metadata exceeds budget')
    return ctx


@contextmanager
def _snapshot(store):
    own=not store.db.in_transaction
    if own:store.db.execute('BEGIN')
    try:yield
    finally:
        if own:store.db.execute('ROLLBACK')


def project(store,run,*,include=True):
    """Read exact recorded context. No writes, network, backend or live path reads."""
    if type(include) is not bool:raise ContractError('Invalid evidence disclosure selection')
    with _snapshot(store):
        if not include:
            snap=store.snapshot(run)
            return _finish({'version':VERSION,'status':'EXCLUDED','reason':'operator_selected_status_only',
                'authority':'advisory_context_only','generation':snap['generation'],'subject':None,'basis':None,
                'production_acceptance':'NOT_EVALUATED','semantic_completeness':'UNKNOWN',
                'selection':{'profile':'status_only','raw_detail':'excluded_not_supported','context_byte_budget':MAX_BYTES,
                             'omitted_fields':['entire structured evidence summary'],'omission_reason':'operator selected status only'},
                'limitations':['No verification basis disclosed. Status alone does not substantiate verification.']})
        return _project(store,run)


def _project(store,run):
    # A corrupt baseline is not safe even for the existing status projection;
    # let Store.snapshot fail closed rather than fabricating a run.
    snap=store.snapshot(run)
    ctx={'version':VERSION,'authority':'advisory_context_only','run_id':_id(run,'RUN'),
         'generation':snap['generation'],'epoch_sha256':digest(encode(store.epoch)),
         'scope':'bundled_fixture' if snap['contract'] else 'general_specification_candidate',
         'source_ref':_ref(snap['source_ref']),'baseline_ref':_ref(snap['baseline_ref']),
         'policy_ref':_ref(snap['policy_ref']),'production_acceptance':'NOT_EVALUATED',
         'semantic_completeness':'UNKNOWN','status':'UNAVAILABLE','reason':None,
         'subject':None,'basis':None,'limitations':LIMITATIONS.copy(),
         'selection':{'profile':'structured_fixture_summary','raw_detail':'excluded_not_supported',
                      'omitted_fields':OMISSIONS.copy(),'omission_reason':'data_minimization; no raw-detail disclosure in this profile',
                      'context_byte_budget':MAX_BYTES}}
    def unavailable(reason,status='UNAVAILABLE'):
        ctx.update(status=status,reason=reason,subject=None,basis=None)
        return _finish(ctx)
    if snap['contract'] is None:return unavailable('general_evidence_context_not_qualified')
    try:
        ts=trial.trials(store,run);cs=cv.checks(store,run)
        if not cs:return unavailable('no_recorded_verification')
        c=cv.inspect(store,cs[0]['id'])
        if not ts or c['trial_id']!=ts[0]['id']:return unavailable('verification_not_for_latest_trial','STALE')
        if c['generation']!=snap['generation']:return unavailable('verification_generation_changed','STALE')
        if c['state'] not in STATES:return unavailable('verification_not_terminal')
        if not c['evidence'] or not c['result']:return unavailable('verification_evidence_missing')
        subject,basis=_basis(store,snap,c)
        ctx.update(status='CURRENT_RECORDED',reason=None,subject=subject,basis=basis)
        return _finish(ctx)
    except (ContractError, KeyError, TypeError, ValueError, AttributeError, IndexError, OverflowError, RecursionError):
        # No exception string in model input (it may contain paths or candidate text).
        return unavailable('evidence_identity_or_observation_inconsistent')


def _basis(store,snap,c):
    p=c['plan'];e=c['evidence'];r=c['result'];a=c['approval'];contract=snap['contract']
    run=snap['run_ref'];cid=c['id'];tid=c['trial_id']
    _id(cid,'CHK');_id(tid,'TRY')
    _require(c['run_id']==p['run_id']==run and p['check_id']==e['check_id']==r['check_id']==cid and p['trial_id']==tid)
    _require(all(p[k]==snap[k] for k in ('baseline_ref','source_ref','policy_ref')))
    _require(p['oracle_sha256']==digest(data('fixture-contract.json')) and p['scenario']==contract['scenario'] and p['oracles']==contract['oracles'])
    _require(e['plan_ref']==r['plan_ref']==a['plan_ref']==c['plan_ref'] and r['evidence_ref']==c['evidence_ref'])
    _require(a['check_id']==cid and a['generation']==c['generation']-2 and a['purpose']=='single_native_candidate_qualification' and a['production_acceptance'] is False and a['actor']=='local-operator' and a['channel']=='selected_action')
    _require(r['state']==c['state'] and e['authority']=='cooperative_controller_collected' and e['production_acceptance']==r['production_acceptance']=='NOT_EVALUATED')
    events=store.db.execute("""SELECT payload FROM events WHERE run_id=? AND kind='candidate_check_finished' AND
        json_extract(CAST(payload AS TEXT),'$.check_id')=? ORDER BY seq""",(run,cid)).fetchall()
    _require(len(events)==1 and decode(events[0]['payload'])=={'check_id':cid,'state':c['state'],'result_ref':c['result_ref']})
    t,tr,candidate,code,mode=cv._capture(store,tid)
    _require(t['plan']['run_id']==run and t['result']['trial_id']==tid and t['result']['outcome']=='CAPTURED')
    _require(all(t['plan'][k]==snap[k] for k in ('baseline_ref','source_ref','policy_ref')))
    ta=decode(store.artifact(t['approval_ref'],'trial_approval'))
    _require(ta['trial_id']==tid and ta['plan_ref']==t['plan_ref'])
    _require(tr==p['trial_result_ref'] and t['plan_ref']==p['trial_plan_ref'] and candidate['snapshot_sha256']==p['candidate_snapshot_sha256']==e['candidate_snapshot_sha256'])
    _require(p['code_sha256']==digest(code) and p['code_hex']==code.hex() and p['mode']==mode and p['backend_kind']==t['result']['backend_kind'])
    _require(e['oracle_sha256']==p['oracle_sha256'] and r['candidate_commit']==e['candidate_commit']==p['candidate_commit'])
    import re
    _require(type(p['candidate_commit']) is str and re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}',p['candidate_commit']))
    if 'campaign' in p:
        suite=campaigns.load(campaigns.MULTI)
        _require(p['campaign']==t['plan'].get('campaign')==suite and t['plan'].get('campaign_id')==campaigns.MULTI)
        _require(p['campaign_sha256']==e['profile_sha256']==digest(encode(suite)))
        cases=suite['cases'];controls=e['controls'];observations=(e['candidate'] or {}).get('scenarios',{});profile=campaigns.MULTI
    else:
        _require(t['plan'].get('campaign_id',campaigns.LEGACY)==campaigns.LEGACY and 'profile_sha256' not in e)
        suite=None;cases=[{'scenario':contract['scenario'],'oracles':contract['oracles']}];sid=contract['scenario']['id']
        controls={sid:e['controls']};observations={sid:e['candidate']} if e['candidate'] else {};profile=campaigns.LEGACY
    _require(p['verification_policy']==cv.policy_for(suite))
    required={case['scenario']['id'] for case in cases}
    _require(set(controls)==required and set(observations)==required and e['adequate'] is True)
    rows=[];aggregate={};supported_cases=0;positive=0;negative=0
    for case in cases:
        sc=case['scenario'];sid=sc['id'];oracles=case['oracles'];records=controls[sid]
        _require(set(records)==set(MODES))
        if suite:_require(campaigns.controls_adequate(records,case,cv.assess))
        checks=[]
        for mode_name in MODES:
            item=records[mode_name];control_code=campaigns.control_code(mode_name,sc) if suite else fixture_code(mode_name)
            obs=item['observation'];_require(obs['code_sha256']==digest(control_code))
            claims=_claims(item,sc,oracles)
            expected={k:'SUPPORTED' for k in CLAIMS}
            if mode_name!='correct':expected[campaigns.FAULTS[mode_name]]='CONTRADICTED'
            _require(claims==expected and obs['reason'] is None and obs['quiescence']=='observed_group_absent')
            checks.append({'mode':mode_name,'expected_claims':expected,'observed_claims':claims,'expectation_met':True})
            if mode_name=='correct':positive+=1
            else:negative+=1
        item=observations[sid];obs=item['observation'];_require(obs['code_sha256']==p['code_sha256'])
        claims=_claims(item,sc,oracles)
        _require(obs['reason'] is None and obs['quiescence']=='observed_group_absent' and obs['script_stable'] is True)
        expected={x['id']:x['expected'] for x in oracles}
        raw=bytes.fromhex(obs['stdout_hex']);_require(len(raw)<=cv.OUTPUT_LIMIT)
        changes=sum(1 for event in obs['events'] if event['name']==sc['target'] and event['mask']&CHANGES)
        rows.append({'id':sid,'fixture_target':sc['target'],'expected':{'stdout_utf8':expected['OR-OUTPUT'],'exit_code':expected['OR-EXIT'],'no_target_mutation':expected['OR-NOWRITE']},
                     'observed':{'stdout_matches_expected':raw==expected['OR-OUTPUT'].encode(),'stdout_bytes':len(raw),'exit_code':_int(obs['exit_code']),
                                 'monitor_available':_bool(obs['monitor_available']),'monitor_loss':_bool(obs['monitor_loss']),
                                 'monitored_event_count':len(obs['events']),'target_change_events':changes,
                                 'target_snapshot_equal':obs['before']==obs['after'],'script_stable':True,'quiescence':'observed_group_absent'},
                     'claims':claims,'controls':checks})
        supported_cases+=sum(v=='SUPPORTED' for v in claims.values())
    aggregate=campaigns.aggregate(observations,suite) if suite else rows[0]['claims']
    _require(e['candidate']['claims']==aggregate)
    if c['state']=='SUPPORTED':_require(all(x=='SUPPORTED' for x in aggregate.values()))
    elif c['state']=='REJECTED':_require('CONTRADICTED' in aggregate.values())
    else:
        # Complete observations in an inconclusive campaign do not imply a
        # supported outcome. Never infer promotion from all green claims.
        pass
    spans={x['id']:x for x in contract['spans']}
    obligations=[{'id':x['id'],'meaning':x['statement'],'modality':x['modality'],'claims':x['claims'],
                  'source_anchors':[{'span_id':i,'start_byte':spans[i]['start'],'end_byte_exclusive':spans[i]['end']} for i in x['source_spans']]} for x in contract['obligations']]
    subject={'trial_id':tid,'check_id':cid,'check_generation':c['generation'],'trial_plan_ref':_ref(t['plan_ref']),
             'trial_result_ref':_ref(tr),'trial_approval_ref':_ref(t['approval_ref']),
             'verification_plan_ref':_ref(c['plan_ref']),'verification_approval_ref':_ref(c['approval_ref']),
             'evidence_ref':_ref(c['evidence_ref']),'verification_result_ref':_ref(c['result_ref']),
             'candidate_snapshot_sha256':_hash(candidate['snapshot_sha256']),'candidate_commit':p['candidate_commit'],
             'oracle_sha256':_hash(p['oracle_sha256']),'profile_id':profile,'profile_sha256':digest(encode(suite)) if suite else p['oracle_sha256'],
             'recorded_runtime_sha256':digest(encode(p['runtime']))}
    return subject,{'verification_state':c['state'],'adequate':True,'obligations':obligations,
                    'aggregate_claims':aggregate,'scenarios':rows,'counts':{'scenario_count':len(rows),'aggregate_claim_count':len(aggregate),
                    'aggregate_supported':sum(v=='SUPPORTED' for v in aggregate.values()),'case_claim_count':len(rows)*len(CLAIMS),
                    'case_claims_supported':supported_cases,'control_observations':positive+negative,'positive_controls_supported':positive,
                    'negative_controls_contradicted':negative}}


def _claims(item,scenario,oracles):
    obs=item['observation'];claims=item['claims']
    _require(type(claims) is dict and set(claims)==set(CLAIMS))
    for v in claims.values():_enum(v,('SUPPORTED','CONTRADICTED','INCONCLUSIVE'))
    _require(type(obs['events']) is list and len(obs['events'])<=cv.EVENT_LIMIT and type(obs['stdout_hex']) is str and type(obs['stderr_hex']) is str)
    for field in ('stdout_hex','stderr_hex'):
        _require(len(obs[field])<=2*cv.OUTPUT_LIMIT and bytes.fromhex(obs[field]).hex()==obs[field])
    _require(len(obs['stdout_hex'])+len(obs['stderr_hex'])<=2*cv.OUTPUT_LIMIT)
    for event in obs['events']:
        _require(type(event) is dict and type(event['name']) is str and type(event['mask']) is int and event['mask']>=0)
    for snapshot in (obs['before'],obs['after']):
        _require(type(snapshot) is dict and snapshot['kind'] in ('regular','not_regular','oversize','unavailable','absent'))
        if snapshot['kind']=='regular':
            _hash(snapshot['sha256']);_require(type(snapshot['mode']) is int and 0<=snapshot['mode']<=0o7777)
    _require(type(obs['exit_code']) is int and type(obs['script_stable']) is bool and type(obs['monitor_available']) is bool and type(obs['monitor_loss']) is bool)
    _require(claims==cv.assess(obs,scenario,oracles))
    return claims


def selected(packet):
    return packet.get('evidence_context',{}).get('selection',{}).get('profile')!='status_only'


def matches(store,plan):
    packet=plan['packet']
    if 'evidence_context' not in packet:return True  # historical review has no W5C.2 claim
    return packet['evidence_context']==project(store,plan['run_id'],include=selected(packet))


def require_current(store,plan):
    if not matches(store,plan):raise ContractError('Reviewed evidence context stale; review current evidence')


def review_lines(ctx):
    """Compact visible disclosure; F4 shows the complete exact packet."""
    from .presentation import plain
    lines=['VERIFICATION EVIDENCE DISCLOSURE', 'E: toggle structured summary / status only (new review required)',
           'Structured fixture summary: '+ctx['status'],
           'Exact recorded subject only; no live worktree attestation.',
           'Raw output, candidate code, local paths and arbitrary execution text excluded.']
    if ctx['basis'] is None:
        lines+=['Evidence basis unavailable: '+plain(ctx['reason'],200)]
    else:
        b=ctx['basis'];n=b['counts'];subject=ctx['subject']
        lines+=['Campaign '+subject['check_id']+' · '+b['verification_state'],
                'Evidence SHA-256: '+subject['evidence_ref']['sha256'],
                f"{n['scenario_count']} scenarios · {n['aggregate_supported']}/{n['aggregate_claim_count']} aggregate claims supported · {n['case_claims_supported']}/{n['case_claim_count']} case claims supported",
                f"{n['control_observations']} controls · {n['positive_controls_supported']} positive · {n['negative_controls_contradicted']} injected defects contradicted"]
        for case in b['scenarios']:
            o=case['observed'];lines+=[f"{case['id']}: stdout matches={o['stdout_matches_expected']}; exit={o['exit_code']}; target changes={o['target_change_events']}; claims "+', '.join(f'{k}={v}' for k,v in case['claims'].items())]
        lines+=['Includes pinned obligation meanings, source anchors, expected/observed comparisons and per-control outcomes.']
    lines+=['Production acceptance: NOT_EVALUATED; semantic completeness: UNKNOWN.',
            'F4: exact disclosure, provenance, all controls and limitations.']
    return lines
