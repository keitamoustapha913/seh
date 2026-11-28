"""Restricted cooperative semantic review. Never a machine claim or dispatch grant.

One immutable decision per run; append-only revocation. Any later run event
invalidates current scoped acceptance. Reviewer identity is self-attested.
"""
from contextlib import contextmanager
from functools import wraps
import sqlite3
from .contracts import ContractError, encode, decode, digest
from . import admission, general_compilation as gc, general_verification as gv, module_diagnostic as md, project_review as pr

PROFILE='module-semantic-adjudication-0.1'
EVENT='module_semantic_decision_v1'
REVOKE='module_semantic_revocation_v1'
ASPECTS=('calculation_placement','exclusive_calculation_responsibility','interface_separation')
DECISIONS=('ACCEPT_SCOPED','REJECT','DISPUTED','INCONCLUSIVE')
ORIGINS=('HUMAN_INDEPENDENCE_ATTESTED','HUMAN_NOT_INDEPENDENT','AI_ASSISTED','UNKNOWN','CODEX_OWNER_DESIGNATED')
LIMITS=['Pinned direct-delegation fixture or explicitly reviewed captured candidate within the sealed parking oracle; positive decision is an operator attestation, not machine proof.',
        'Reviewer identity and independence are self-attested, not authenticated.',
        'Finite observations do not prove exclusive calculation responsibility.',
        'No machine claim promotion, checkpoint, dispatch, production acceptance or external-effect clearance.']
MAX_NOTE=16384


def require(ok,msg):
    if not ok:raise ContractError(msg)


def contract_boundary(fn):
    @wraps(fn)
    def guarded(*args,**kwargs):
        try:return fn(*args,**kwargs)
        except ContractError:raise
        except (KeyError,TypeError,ValueError,AttributeError,StopIteration,IndexError,OverflowError,UnicodeError,OSError,sqlite3.Error) as exc:
            raise ContractError('Malformed or unavailable semantic adjudication record') from exc
    return guarded


@contextmanager
def snapshot(store):
    owned=not store.db.in_transaction
    if owned:store.db.execute('BEGIN')
    try:yield
    finally:
        if owned:store.db.execute('ROLLBACK')


def watermark(store,run):
    return store.db.execute('SELECT coalesce(max(seq),0) FROM events WHERE run_id=?',(run,)).fetchone()[0]


@contract_boundary
def evidence(store,run,job_id,*,at_seq=None):
    """Build private exact review subject. No execution and no writes."""
    with snapshot(store):
        require(store.mode=='ACTIVE' and not admission.active(store),'Unresolved operation or inactive authority blocks semantic review')
        rec=gv.inspect(store,job_id)
        require(rec['run_id']==run and md.enabled(rec['plan']),'Exact diagnostic for this run required')
        result=md.reconcile(store,rec)
        require(result['complete'] is True,'Complete reconciled diagnostic required')
        p=rec['plan'];d=p['diagnostic'];parent=gv.inspect(store,d['parent_id']);review=gc.latest(store,run)
        ref,m=gc.manifest(store,run)
        claim=next(c for c in review['package']['claims'] if c['id']==d['claim_id'])
        obligations=[o for o in review['package']['obligations'] if o['id'] in claim['obligation_ids']]
        require({o['id'] for o in obligations}==set(claim['obligation_ids']),'Exact claim obligation inventory required')
        return {'profile':PROFILE,'run_id':run,'store':pr.binding(store),'runtime':md.runtime_identity(),
                'generation':store.db.execute('SELECT generation FROM runs WHERE id=?',(run,)).fetchone()[0],
                'event_watermark':watermark(store,run) if at_seq is None else at_seq,
                'manifest_ref':ref,'review_ref':review['package_ref'],'acknowledgement_ref':review['acknowledgement_ref'],
                'project_review_ref':p['project_review_ref'],'implementation_provenance':p['implementation_provenance'],
                'parent':{k:parent[k] for k in ('id','plan_ref','approval_ref','result_ref')},
                'diagnostic':{k:rec[k] for k in ('id','plan_ref','approval_ref','result_ref')},
                'claim':claim,'obligations':obligations,'fixture_variant':d['fixture_variant'],'candidate_admission':d['fixture_scope'],
                'sources':{x['path']:{'ref':x['source_ref'],'bytes_hex':store.artifact(x['source_ref'],'source').hex()} for x in m['documents']},
                'candidate_files':p['project_files'],'candidate_snapshot_sha256':digest(encode(p['project_files'])),
                'parent_claims':parent['result']['claims'],'parent_contract':parent['plan']['contract'],'parent_oracle':parent['result']['oracle_assessment'],
                'diagnostic_cases':p['contract']['cases'],'diagnostic_steps':d['steps'],
                'structural_observations':parent['result']['structural_observations'],'contribution':result,
                'limitations':LIMITS,'dispatch_authorized':False,'production_acceptance':'NOT_EVALUATED'}


def _text(value,limit=2048):
    return type(value) is str and bool(value.strip()) and len(value.encode('utf-8'))<=limit and all(ord(c)>=32 or c in '\n\t' for c in value)


@contract_boundary
def validate_note(subject,note):
    require(type(note) is dict and set(note)=={'profile','evidence_sha256','reviewer_id','reviewer_origin','decision','assessments','limitations_acknowledged'},'Exact semantic review note fields required')
    require(len(encode(note))<=MAX_NOTE and note['profile']==PROFILE and note['evidence_sha256']==digest(encode(subject)),'Review note not bound to exact evidence')
    require(_text(note['reviewer_id'],128) and note['reviewer_origin'] in ORIGINS and note['decision'] in DECISIONS and note['limitations_acknowledged']==LIMITS,'Explicit reviewer provenance, decision and limitations required')
    rows=note['assessments'];require(type(rows) is dict and set(rows)==set(ASPECTS),'All semantic aspects require adjudication')
    for row in rows.values():
        require(type(row) is dict and set(row)=={'status','rationale','anchors'},'Exact aspect assessment required')
        require(row['status'] in ('SUPPORTED','CONTRADICTED','INCONCLUSIVE') and _text(row['rationale']),'Bounded reason and category required')
        anchors=row['anchors'];require(type(anchors) is list and 1<=len(anchors)<=8,'Exact candidate source anchors required')
        seen=set()
        for anchor in anchors:
            require(type(anchor) is dict and set(anchor)=={'path','start','end','quote'},'Exact byte anchor required')
            path=anchor['path'];a=anchor['start'];b=anchor['end'];q=anchor['quote']
            require(type(path) is str and path in subject['candidate_files'] and type(a) is int and type(b) is int and _text(q,4096),'Invalid source anchor')
            raw=bytes.fromhex(subject['candidate_files'][path]);key=(path,a,b)
            require(0<=a<b<=len(raw) and raw[a:b]==q.encode('utf-8') and key not in seen,'Source anchor does not match exact candidate bytes')
            seen.add(key)
    statuses={x['status'] for x in rows.values()}
    if note['decision']=='ACCEPT_SCOPED':
        origin=note['reviewer_origin']
        human_independent=origin=='HUMAN_INDEPENDENCE_ATTESTED'
        codex_owner_designated=(origin=='CODEX_OWNER_DESIGNATED' and subject['candidate_admission']=='REVIEWED_CAPTURED_CANDIDATE_ONLY' and subject['fixture_variant'] in ('direct','unlisted-reviewed'))
        require((human_independent or codex_owner_designated) and statuses=={'SUPPORTED'},'Positive decision requires supported aspects and an accepted independent reviewer provenance')
        require(all({a['path'] for a in row['anchors']} >= {md.CLI,md.MODULE} for row in rows.values()),'Positive decisions require exact anchors in both calculation and CLI files for every aspect')
        require(subject['fixture_variant']=='direct' or (subject['fixture_variant']=='unlisted-reviewed' and subject['candidate_admission']=='REVIEWED_CAPTURED_CANDIDATE_ONLY'),'Positive acceptance requires direct fixture or expressly reviewed captured candidate')
        cases=subject['contribution']['cases'];expected={c['id'] for c in subject['diagnostic_cases']}
        require(subject['contribution']['complete'] is True and bool(expected) and set(cases)==expected and all(set(row)==set(md.KINDS) and all(v=='SUPPORTED' for v in row.values()) for row in cases.values()),'Contradicted or incomplete contribution cannot support acceptance')
    elif note['decision']=='REJECT':require('CONTRADICTED' in statuses,'Rejection requires a contradicted aspect')
    elif note['decision']=='INCONCLUSIVE':require('INCONCLUSIVE' in statuses,'Inconclusive decision requires unresolved aspect')
    return note


def _journal(store,run):
    rows=list(store.db.execute('SELECT seq,generation,kind,payload FROM events WHERE run_id=? AND kind IN (?,?) ORDER BY seq',(run,EVENT,REVOKE)))
    require(len(rows)<=2 and (not rows or rows[0]['kind']==EVENT) and (len(rows)<2 or rows[1]['kind']==REVOKE),'Ambiguous semantic decision journal')
    return rows


@contract_boundary
def prepare(store,run,job_id,note):
    with snapshot(store):
        require(not _journal(store,run),'One decision per run; use a fresh run for new adjudication')
        subject=evidence(store,run,job_id);validate_note(subject,note)
        packet={'evidence':subject,'review_note':note,'authority':'cooperative_scoped_semantic_attestation_only'}
        return {'packet':packet,'sha256':digest(encode(packet))}


def challenge(review):return 'ADJUDICATE MODULE '+review['sha256']


@contract_boundary
def authorize(store,review,boundary,*,confirmation):
    gc._local(boundary)
    with store.tx():
        admission.assert_idle(store)
        p=review['packet'];e=p['evidence'];run=e['run_id']
        require(confirmation==challenge(review) and prepare(store,run,e['diagnostic']['id'],p['review_note'])==review,'Fresh exact semantic decision review required')
        ref=store._put(EVENT,encode({'review':review,'actor':boundary.actor,'channel':boundary.channel}))
        store._event(run,e['generation'],EVENT,{'decision_ref':ref})
    return ref


def _read_decision(store,run,row):
    payload=decode(row['payload']);require(set(payload)=={'decision_ref'},'Invalid semantic decision event')
    ref=payload['decision_ref'];record=decode(store.artifact(ref,EVENT));review=record['review'];p=review['packet'];e=p['evidence']
    require(set(record)=={'review','actor','channel'} and record['actor']=='local-operator' and record['channel']=='selected_action' and review['sha256']==digest(encode(p)) and p['authority']=='cooperative_scoped_semantic_attestation_only','Semantic decision identity mismatch')
    require(e['run_id']==run and e['generation']==row['generation'] and e['event_watermark']<row['seq'],'Semantic decision chronology mismatch')
    previous=store.db.execute('SELECT coalesce(max(seq),0) FROM events WHERE run_id=? AND seq<?',(run,row['seq'])).fetchone()[0]
    require(previous==e['event_watermark'],'Semantic decision predecessor mismatch')
    validate_note(e,p['review_note'])
    return ref,p


@contract_boundary
def prepare_revocation(store,run,reason):
    require(_text(reason),'Explicit bounded revocation reason required')
    with snapshot(store):
        rows=_journal(store,run);require(len(rows)==1,'Exactly one unrevoked decision required')
        ref,_=_read_decision(store,run,rows[0])
        packet={'profile':PROFILE,'run_id':run,'decision_ref':ref,'store':pr.binding(store),'runtime':md.runtime_identity(),'event_watermark':watermark(store,run),'reason':reason}
        return {'packet':packet,'sha256':digest(encode(packet))}


def revocation_challenge(review):return 'REVOKE MODULE '+review['sha256']


@contract_boundary
def revoke(store,review,boundary,*,confirmation):
    gc._local(boundary)
    with store.tx():
        admission.assert_idle(store);p=review['packet'];run=p['run_id']
        require(confirmation==revocation_challenge(review) and prepare_revocation(store,run,p['reason'])==review,'Fresh exact revocation review required')
        ref=store._put(REVOKE,encode({'review':review,'actor':boundary.actor,'channel':boundary.channel}))
        gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(run,)).fetchone()[0]
        store._event(run,gen,REVOKE,{'revocation_ref':ref})
    return ref


def status(store,run):
    """Categorical projection; never return private source, rationale or reviewer ID."""
    out={'profile':PROFILE,'status':'NOT_RECORDED','scope':'sealed_parking_scoped_semantic_attestation_only','reviewer_origin':'UNKNOWN','independence':'NOT_AUTHENTICATED','machine_claim_promotion':False,'checkpoint_authorized':False,'dispatch_authorized':False,'semantic_completeness':'UNKNOWN','production_acceptance':'NOT_EVALUATED'}
    with snapshot(store):
        try:
            rows=_journal(store,run)
            if not rows:return out
            ref,p=_read_decision(store,run,rows[0]);e=p['evidence'];out['decision_ref']=ref
            if len(rows)==2:
                r=rows[1];payload=decode(r['payload']);require(set(payload)=={'revocation_ref'},'Invalid revocation event')
                saved=decode(store.artifact(payload['revocation_ref'],REVOKE));review=saved['review'];q=review['packet']
                previous=store.db.execute('SELECT coalesce(max(seq),0) FROM events WHERE run_id=? AND seq<?',(run,r['seq'])).fetchone()[0]
                require(saved['actor']=='local-operator' and saved['channel']=='selected_action' and review['sha256']==digest(encode(q)) and q['profile']==PROFILE and q['run_id']==run and q['decision_ref']==ref and q['event_watermark']==previous and rows[0]['seq']<r['seq'] and _text(q['reason']),'Revocation receipt mismatch')
                out['status']='REVOKED';return out
            if admission.active(store):out['status']='BLOCKED_UNRESOLVED_OPERATION';return out
            require(watermark(store,run)==rows[0]['seq'],'Semantic decision superseded by subsequent run event')
            require(evidence(store,run,e['diagnostic']['id'],at_seq=e['event_watermark'])==e,'Semantic evidence changed')
            out['status']={'ACCEPT_SCOPED':'OPERATOR_ATTESTED_SCOPED_ACCEPTANCE','REJECT':'REJECTED','DISPUTED':'DISPUTED','INCONCLUSIVE':'INCONCLUSIVE'}[p['review_note']['decision']]
            out['reviewer_origin']=p['review_note']['reviewer_origin']
        except (ContractError,KeyError,TypeError,ValueError,AttributeError,StopIteration,IndexError,OverflowError,UnicodeError,OSError,sqlite3.Error):
            out['status']='STALE_OR_UNRECONCILED'
        return out
