"""Explicit two-wave diagnostic continuation, never production promotion.

A checkpoint pins a fully reconciled, finite predecessor verification. It
permits preparation of the exact successor wave, not execution approval.
The profile intentionally refuses retries after a successor reservation,
interface prerequisites, overlapping write scopes and more than two waves.
"""
from .contracts import ContractError, decode, digest, encode
from . import execution_plan as ep, general_compilation as gc

EVENT='verified_wave_checkpoint_v1'


def wave_layout(plan):
    first=ep.ready_batch(plan)['eligible_now']
    second=ep.ready_batch(plan,checkpointed=first)['eligible_now'] if first else []
    units={u['id'] for u in plan['units']}
    if not first or not second or set(first)|set(second)!=units or any(u['interface_prerequisites'] for u in plan['units']):
        raise ContractError('Continuation profile requires exactly two schedulable waves without external interfaces')
    if not any(u['hard_prerequisites'] for u in plan['units'] if u['id'] in second):
        raise ContractError('Continuation requires an explicit cross-wave hard dependency')
    return first,second


def validate_order_rule(rule,plan,first,second):
    if type(rule) is not dict or set(rule)!={'kind','before','after'} or rule['kind']!='verified_order':raise ContractError('Invalid order inspection predicate')
    a,b=rule['before'],rule['after']
    if a not in first or b not in second or a not in next(u['hard_prerequisites'] for u in plan['units'] if u['id']==b):
        raise ContractError('Order predicate must name exact reviewed cross-wave hard dependency')


def predecessor_profile(store,run,review,plan,seed,allowed,protected,predecessor):
    from . import project_review as pr, implementation_batch as ib, general_verification as gv, oracle_v2 as ov
    from .nested_project import validate_inspection
    first,second=wave_layout(plan)
    if type(predecessor) is not dict or set(predecessor)!={'entrypoint','contract','mutants','inspection_claims'}:
        raise ContractError('Exact predecessor oracle, entrypoint and inspection inventory required')
    possible=set(seed)|{n for u in first for n in allowed[u]['create']}
    possible-={n for u in first for n in allowed[u]['delete']}
    ib.snapshot({n:b'' for n in possible},nested=True)
    entry=predecessor['entrypoint']
    if type(entry) is not str or entry not in possible or not entry.endswith('.py'):raise ContractError('Predecessor entrypoint unavailable in first-wave inventory')
    coverage=gv.validate(predecessor['contract'],review)
    v2=predecessor['contract']['schema_version']==ov.PROFILE
    dynamic=set(coverage['mapped_claim_ids']);claims={c['id']:c for c in review['package']['claims']}
    globals_={o['id'] for o in review['package']['obligations'] if o['scope']=='global'}
    required={c['claim_id'] for c in plan['claim_inventory'] if set(c['owner_units'])<=set(first)}|{c['id'] for c in claims.values() if set(c['obligation_ids'])&globals_}
    inspections=predecessor['inspection_claims']
    if type(inspections) is not dict or set(inspections)&dynamic or dynamic|set(inspections)!=required or not dynamic:
        raise ContractError('Predecessor oracle must cover exactly first-wave and global claims')
    for cid,rule in inspections.items():
        if claims[cid]['method']!='inspection':raise ContractError('Predecessor inspection method mismatch')
        if type(rule) is str and rule in protected:continue
        validate_inspection(rule,possible)
    if any(c['target'].casefold() in {n.split('/')[0].casefold() for n in possible} for c in predecessor['contract']['cases']):raise ContractError('Predecessor target collides with project inventory')
    if type(predecessor['mutants']) is not list or not 1<=len(predecessor['mutants'])<=pr.MAX_MUTANTS:raise ContractError('Predecessor mutant inventory required')
    seen=set();covered=set();mutants=[]
    for m in predecessor['mutants']:
        if type(m) is not dict or set(m)!={'id','files','contradicts','rationale'} or type(m['id']) is not str or not gv.ID.fullmatch(m['id']) or m['id'] in seen:
            raise ContractError('Invalid predecessor mutant identity')
        files=pr.checked_snapshot(ib.unpack(m['files']),nested=True)
        if entry not in files or not set(files)<=possible or any(files.get(n)!=seed[n] for n in protected):raise ContractError('Predecessor mutant inventory or protection mismatch')
        targets=m['contradicts']
        if type(targets) is not list or (not targets and not v2) or any(type(c) is not str for c in targets) or len(set(targets))!=len(targets) or not set(targets)<=dynamic:raise ContractError('Invalid predecessor mutant target claims')
        if type(m['rationale']) is not str or not m['rationale'].strip() or len(m['rationale'].encode())>2048:raise ContractError('Predecessor mutant rationale required')
        seen.add(m['id']);covered.update(targets);mutants.append({**m,'files':files,'contradicts':sorted(targets)})
    if v2:ov.validate_variants(predecessor['contract'],mutants)
    if covered!=dynamic:raise ContractError('Every predecessor dynamic claim requires distinguishing mutant target')
    return {'first_units':first,'second_units':second,'claim_ids':sorted(required),
            'predecessor':{**predecessor,'mutants':sorted(mutants,key=lambda m:m['id'])}}


def event_sequence(store,run,kind,match):
    hits=[]
    for row in store.db.execute('SELECT seq,payload FROM events WHERE run_id=? AND kind=? ORDER BY seq',(run,kind)):
        payload=decode(row['payload'])
        if all(payload.get(k)==v for k,v in match.items()):hits.append(row['seq'])
    if len(hits)!=1:raise ContractError('Missing or ambiguous ordered event: '+kind)
    return hits[0]


def latest_ref(store,run,project_ref):
    for row in store.db.execute('SELECT payload FROM events WHERE run_id=? AND kind=? ORDER BY seq DESC',(run,EVENT)):
        payload=decode(row['payload'])
        if payload['project_review_ref']==project_ref:return payload['checkpoint_ref']
    return None


def _packet(store,run,project_ref,bid,jid,*,fresh=False,successor_id=None):
    from . import project_review as pr, implementation_batch as ib, general_verification as gv, general_assurance as ga, worker_guardian as wg
    from .trial import runtime_identity
    policy=pr.current(store,run,project_ref);layout=policy.get('continuation')
    if not layout:raise ContractError('Reviewed continuation profile required')
    b=ib.inspect(store,bid);v=gv.inspect(store,jid);p=b['plan'];q=v['plan']
    if (b['run_id']!=run or v['run_id']!=run or b['state']!='CAPTURED' or v['state']!='FINISHED' or
        p.get('project_review_ref')!=project_ref or p.get('wave_index')!=0 or p.get('checkpoint_ref') is not None or
        p.get('completed_units')!=[] or p['units']!=layout['first_units'] or set(p['pending_units'])!=set(layout['second_units']) or
        p.get('worker_ownership')!=wg.PROFILE or q.get('worker_ownership')!=wg.PROFILE or not b['approval_ref'] or not v['approval_ref']):
        raise ContractError('Exact guarded predecessor batch and finished verification required')
    if fresh:
        lb=ib.latest(store,run);lv=gv.latest(store,run)
        if not lb or lb['id'] not in ({bid,successor_id} if successor_id else {bid}) or not lv or lv['id']!=jid:
            raise ContractError('Predecessor checkpoint no longer fresh for successor reservation')
    # _current verifies candidate bytes/provenance through verification_source,
    # which already reconciles the first batch and all its worker receipts.
    code=gv._current(store,v);prov=q.get('implementation_provenance')
    files=b['result']['integration']['files']
    result=v['result'];expected_claims=set(layout['claim_ids'])
    if (not prov or prov.get('batch_id')!=bid or prov.get('result_ref')!=b['result_ref'] or q.get('wave_index')!=0 or
        q.get('project_review_ref')!=project_ref or q.get('stage_claim_ids')!=layout['claim_ids'] or q.get('project_files')!=files or
        result.get('implementation_provenance')!=prov or result.get('job_id')!=jid or result.get('plan_ref')!=v['plan_ref'] or
        result.get('coverage')!=q['coverage'] or result.get('candidate_sha256')!=digest(code) or result.get('outcome')!='SCOPED_SUPPORTED'):
        raise ContractError('Predecessor verification subject or scope mismatch')
    claims=ga.reconcile_workers(store,v,result['cases']);oracle=gv.oracle_assessment(q,result['cases'])
    if set(claims)!=expected_claims or any(x!='SUPPORTED' for x in claims.values()) or result['claims']!=claims or not oracle['adequate'] or result.get('oracle_assessment')!=oracle:
        raise ContractError('Predecessor finite claims or oracle not fully supported')
    if q['contract']['schema_version']=='cli-observations-0.2' and result.get('structural_observations')!=gv.structural_observations(q,result['cases']):raise ContractError('Predecessor structural observation mismatch')
    bseq=event_sequence(store,run,'implementation_batch_result',{'batch_id':bid,'result_ref':b['result_ref'],'state':'CAPTURED'})
    vseq=event_sequence(store,run,'general_verification_finished',{'job_id':jid,'result_ref':v['result_ref'],'state':'FINISHED'})
    if bseq>=vseq:raise ContractError('Predecessor receipt chronology mismatch')
    return {'version':1,'scope':'reviewed_finite_predecessor_only','store':pr.binding(store),'run_id':run,'project_review_ref':project_ref,
            'execution_plan_ref':p['execution_plan_ref'],'review_ref':p['review_ref'],'acknowledgement_ref':p['acknowledgement_ref'],
            'runtime':runtime_identity(),'batch_id':bid,'batch_plan_ref':b['plan_ref'],'batch_approval_ref':b['approval_ref'],'batch_result_ref':b['result_ref'],
            'verification_id':jid,'verification_plan_ref':v['plan_ref'],'verification_approval_ref':v['approval_ref'],'verification_result_ref':v['result_ref'],
            'snapshot_sha256':digest(encode(files)),'batch_result_seq':bseq,'verification_result_seq':vseq,'verified_units':layout['first_units'],'successor_units':layout['second_units'],
            'claims':claims,'oracle_sha256':digest(encode(oracle)),'dispatch_authorized':False,'production_acceptance':'NOT_EVALUATED'}


def prepare(store,run,project_ref,batch_id,verification_id):
    from .admission import assert_idle
    assert_idle(store)
    p=_packet(store,run,project_ref,batch_id,verification_id,fresh=True)
    return {'plan':p,'sha256':digest(encode(p))}


def challenge(review):return 'CHECKPOINT '+review['sha256']


def authorize(store,review,boundary,*,confirmation):
    from .admission import assert_idle
    gc._local(boundary);p=review['plan'];run=p['run_id'];project=p['project_review_ref']
    with store.tx():
        assert_idle(store)
        if (review['sha256']!=digest(encode(p)) or confirmation!=challenge(review) or
            _packet(store,run,project,p['batch_id'],p['verification_id'],fresh=True)!=p):raise ContractError('Fresh exact checkpoint review required')
        if latest_ref(store,run,project) is not None:raise ContractError('Checkpoint already recorded for this reviewed project')
        ref=store._put(EVENT,encode({'review':review,'actor':boundary.actor,'channel':boundary.channel}))
        gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(run,)).fetchone()[0]
        store._event(run,gen,EVENT,{'project_review_ref':project,'checkpoint_ref':ref})
    return ref


def require(store,run,project_ref,ref,*,fresh=False,successor_id=None):
    if ref is None or latest_ref(store,run,project_ref)!=ref:raise ContractError('Current exact verified predecessor checkpoint required')
    rec=decode(store.artifact(ref,EVENT));review=rec['review'];p=review['plan']
    if (rec['actor']!='local-operator' or rec['channel']!='selected_action' or review['sha256']!=digest(encode(p)) or
        _packet(store,run,project_ref,p['batch_id'],p['verification_id'],fresh=fresh,successor_id=successor_id)!=p):
        raise ContractError('Stale or mismatched predecessor checkpoint')
    seq=event_sequence(store,run,EVENT,{'project_review_ref':project_ref,'checkpoint_ref':ref})
    if seq<=p['verification_result_seq']:raise ContractError('Checkpoint chronology mismatch')
    from .implementation_batch import inspect
    return p,inspect(store,p['batch_id'])['result']['integration']['files']
