"""Cooperative, explicit abandonment of an interrupted local campaign.

A missing PID is not evidence of closure. V12 records the controller and boot
in the launch transaction. Historical profiles require a changed boot on the
same machine. New gated advisories may also supply durable scoped evidence.
All paths require operator review of residual effects.
No process signals, workspace edits, retries, or positive verification results.
"""
import os
from pathlib import Path
import sys
from .contracts import ContractError, LocalBoundary, decode, digest, encode
from .admission import SOURCES, CHILDREN, active, fixture_intents

DDL='''
CREATE TABLE IF NOT EXISTS operation_origins (
 operation_table TEXT NOT NULL, operation_id TEXT NOT NULL, receipt BLOB NOT NULL,
 PRIMARY KEY(operation_table,operation_id));
CREATE TABLE IF NOT EXISTS recovery_records (
 id TEXT PRIMARY KEY, operation_table TEXT NOT NULL, operation_id TEXT NOT NULL,
 record_ref BLOB NOT NULL, UNIQUE(operation_table,operation_id));
'''
TABLES={t for t,_,_,_ in SOURCES}|{'fixture_events'}
PENDING=('trials','write_probes','semantic_jobs','general_checks','implementation_batches','candidate_checks')
STATES={'advisory_jobs':'FAILED','runtime_probes':'FAILED','write_probes':'FAILED','trials':'FAILED',
        'semantic_jobs':'FAILED','general_checks':'INCONCLUSIVE',
        'implementation_batches':'REJECTED','candidate_checks':'INCONCLUSIVE',
        'parallel_labs':'FINISHED','fixture_events':'ABANDONED'}
KINDS={'advisory_jobs':'advisory_result','runtime_probes':'runtime_probe_result','write_probes':'write_probe_result',
       'trials':'trial_result','semantic_jobs':'semantic_result','general_checks':'general_check_result',
       'implementation_batches':'implementation_batch_result','candidate_checks':'candidate_check_result',
       'parallel_labs':'parallel_lab_report'}


class StaleRecoveryReview(ContractError):
    """Exact reviewed observations changed; a new human decision is required."""


def init(store):
    store.db.executescript(DDL)
    for table in ('operation_origins','recovery_records'):
        for op in ('UPDATE','DELETE'):
            store.db.execute(f"CREATE TRIGGER IF NOT EXISTS immutable_{table}_{op.lower()} BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'immutable recovery record'); END")


def boot_context():
    """Opaque machine identity and kernel boot identity, not a security proof."""
    from .app_server import process_identity
    if sys.platform!='linux':raise ContractError('Recovery ownership observations require Linux')
    try:
        machine=Path('/etc/machine-id').read_text().strip()
        identity=process_identity(os.getpid())
        if not machine or not identity['boot_id']:raise ValueError('missing identity')
        return {'machine_sha256':digest(machine.encode()),'boot_id':identity['boot_id'],'controller':identity}
    except (OSError,ValueError,IndexError,KeyError) as exc:
        raise ContractError('Cannot record local boot and controller identity; execution blocked') from exc


def _jsonrow(row):
    # Exact original references and metadata, never decode opaque BLOBs implicitly.
    return {k:({'blob_hex':v.hex()} if isinstance(v,bytes) else v) for k,v in dict(row).items()}


def _row(store,table,oid):
    if table not in TABLES or table=='fixture_events':raise ContractError('Unsupported operation table')
    row=store.db.execute(f'SELECT * FROM {table} WHERE id=?',(oid,)).fetchone()
    if row is None:raise ContractError('Operation identity unavailable')
    return dict(row)


def _subject(store,entry):
    table,oid=entry['table'],entry['id']
    if table=='fixture_events':
        row=store.db.execute('SELECT * FROM events WHERE seq=?',(entry.get('source_seq'),)).fetchone()
        if row is None or row['kind']!='fixture_lab_started' or row['run_id']!=entry['run_id'] or decode(row['payload']).get('lab_id')!=oid:
            raise ContractError('Fixture launch identity unavailable')
        return _jsonrow(row)
    return _jsonrow(_row(store,table,oid))


def _anchor(subject,table):
    # Mutable state and result receipts are excluded from the launch identity.
    if table=='fixture_events':return subject
    return {k:subject[k] for k in ('id','run_id','plan_ref','approval_ref','fence','created') if k in subject}


def record_origin(store,table,oid,*,ownership=None):
    """Must run after reserving the parent, in the same durable transaction."""
    if not store.db.in_transaction or table not in TABLES:raise ContractError('Launch ownership requires a reservation transaction')
    matches=[x for x in active(store) if (x['table'],x['id'])==(table,oid)]
    if len(matches)!=1:raise ContractError('Launch origin is not uniquely reserved')
    ctx=boot_context();subject=_subject(store,matches[0])
    receipt={'table':table,'id':oid,'epoch':store.epoch,'anchor_sha256':digest(encode(_anchor(subject,table))),**ctx}
    if ownership is not None:
        if table!='advisory_jobs':
            from . import worker_guardian as wg
            if table not in wg.TABLES or ownership!=wg.profile(store):raise ContractError('Unsupported gated ownership profile')
        receipt['ownership']=ownership
    store.db.execute('INSERT INTO operation_origins VALUES(?,?,?)',(table,oid,encode(receipt)))


def _pending(store):
    records=[]
    for table in PENDING:
        for row in store.db.execute(f"SELECT * FROM {table} WHERE state IN ('PREPARED','AUTHORIZED') ORDER BY id"):
            records.append({'table':table,'row':_jsonrow(row)})
    return records


def _children(store,table,oid):
    out=[]
    for child,parent_key,parent,unit_key in CHILDREN:
        if parent==table:
            for r in store.db.execute(f'SELECT * FROM {child} WHERE {parent_key}=? ORDER BY {unit_key}',(oid,)):
                out.append({'table':child,'row':_jsonrow(r)})
    return out


def _promotion_seen(store,entry):
    # The dedicated Git receipt reconciliation is separate; never waive a CAS.
    if entry['table']!='candidate_checks':return False
    if entry['state']=='PROMOTION_INTENT':return True
    for r in store.db.execute("SELECT payload FROM events WHERE run_id=? AND kind='candidate_promotion_intent'",(entry['run_id'],)):
        if decode(r['payload']).get('check_id')==entry['id']:return True
    return False


def review(store):
    """Read-only review of the exact blockers, origins and pending authorizations."""
    rows=active(store);ctx=boot_context();blockers=[];items=[]
    if store.mode!='ACTIVE':blockers.append('Historical copy is inspection-only')
    if not store.is_bound_origin:blockers.append('Copied or foreign store is inspection-only')
    if not rows:blockers.append('No unresolved operation requires recovery')
    elif len(rows)!=1:blockers.append('Exactly one recognized outer operation is required; no bulk clearance')
    for e in rows:
        item={'operation':e,'origin':None,'subject':None,'children':[],'assessment':'unresolved'};items.append(item)
        if e['table'] not in TABLES or e.get('kind') in ('Unknown execution state','Fixture journal','Orphan worker'):
            blockers.append('Unsupported or inconsistent execution record');continue
        subject=_subject(store,e);item['subject']=subject;item['children']=_children(store,e['table'],e['id'])
        # Unknown child states must not be normalized away.
        for child in item['children']:
            allowed={'semantic_passes':{'PENDING','LAUNCH_INTENT','RUNNING','UNCERTAIN','COLLECTED','FAILED'},
                'general_check_workers':{'PENDING','LAUNCH_INTENT','UNCERTAIN','COLLECTED','SKIPPED'},
                'implementation_workers':{'PENDING','LAUNCH_INTENT','RUNNING','UNCERTAIN','CAPTURED','FAILED','SKIPPED'}}
            if child['row']['state'] not in allowed[child['table']]:blockers.append('Unrecognized worker state')
        if _promotion_seen(store,e):blockers.append('Git promotion history requires separate reference reconciliation')
        origin=store.db.execute('SELECT receipt FROM operation_origins WHERE operation_table=? AND operation_id=?',(e['table'],e['id'])).fetchone()
        if origin is None:
            blockers.append('No durable launch origin (historical or inconsistent record)');continue
        o=decode(origin['receipt']);item['origin']=o
        if (o.get('epoch')!=store.epoch or o.get('table')!=e['table'] or o.get('id')!=e['id'] or
            o.get('anchor_sha256')!=digest(encode(_anchor(subject,e['table']))) or
            o.get('controller',{}).get('boot_id')!=o.get('boot_id')):
            blockers.append('Launch origin does not match current operation authority');continue
        if o.get('machine_sha256')!=ctx['machine_sha256']:
            blockers.append('Machine identity differs; boot evidence cannot be applied');continue
        if o.get('boot_id')==ctx['boot_id']:
            if e['table']=='advisory_jobs' and o.get('ownership') is not None:
                from . import guardian, ownership
                assessment=guardian.assessment if o['ownership'].get('profile')==guardian.PROFILE else ownership.assessment
                evidence=assessment(store,e['id']);item['ownership_evidence']=evidence;item['assessment']=evidence['assessment']
                if not evidence['eligible']:blockers.append(evidence['blocker'])
            elif e['table'] in ('implementation_batches','general_checks') and o.get('ownership') is not None:
                from . import worker_guardian as wg
                evidence=wg.assessment(store,e['table'],e['id']);item['ownership_evidence']=evidence;item['assessment']=evidence['assessment']
                if not evidence['eligible']:blockers.append(evidence['blocker'])
            else:
                item['assessment']='same_boot_unresolved';blockers.append('Same boot: saved PID or apparent process absence cannot exclude surviving work')
            continue
        if not o.get('boot_id'):
            blockers.append('Missing prior boot identity');continue
        item['assessment']='changed_boot_same_machine_observed'
    plan={'schema':'recovery-review-1','authority_epoch':store.epoch,'boot_id':ctx['boot_id'],
          'machine_sha256':ctx['machine_sha256'],'items':items,'pending_plans':_pending(store),
          'run_generations':{r['id']:r['generation'] for r in store.runs()},'blockers':blockers,
          'eligible':not blockers,'production_acceptance':'NOT_EVALUATED',
          'policy':'abandon_after_qualified_scoped_evidence_or_observed_boot_change_no_replay; external effects require operator review'}
    return {'plan':plan,'sha256':digest(encode(plan))}


def challenge(reviewed):return 'RECONCILE '+reviewed['sha256']


def _close_children(store,table,oid):
    # Historical states and references are in the immutable recovery record.
    # No new observation is manufactured. SKIPPED means no accepted result,
    # not proof that the worker never ran.
    targets={'semantic_passes':'FAILED','general_check_workers':'SKIPPED','implementation_workers':'FAILED'}
    for child,parent_key,parent,_ in CHILDREN:
        if parent==table:
            store.db.execute(f"UPDATE {child} SET state=? WHERE {parent_key}=? AND state IN ('PENDING','LAUNCH_INTENT','RUNNING','UNCERTAIN')",(targets[child],oid))


def _terminal_result(store,entry,receipt_ref,assessment):
    table,oid=entry['table'],entry['id'];r=_row(store,table,oid)
    state=STATES[table];result={'state':state,'outcome':'INCONCLUSIVE','reason':{'same_boot_release_not_authorized':'abandoned_before_authorized_model_release','same_boot_scoped_terminal_receipt':'abandoned_after_scoped_terminal_receipt','same_boot_scoped_worker_receipts':'abandoned_after_scoped_worker_receipts'}.get(assessment,'abandoned_after_observed_boot_change'),
        'recovery_ref':receipt_ref,'production_acceptance':'NOT_EVALUATED','no_replay':True,
        'residual_effects_operator_reviewed':True}
    if 'plan_ref' in r:result['plan_ref']=decode(r['plan_ref'])
    if table=='advisory_jobs':result.update(id=oid,authority='advisory_only')
    elif table=='trials':result.update(trial_id=oid,outcome='FAILED',qualification='NOT_QUALIFIED')
    elif table in ('runtime_probes','write_probes'):result.update(probe_id=oid)
    elif table=='semantic_jobs':result.update(job_id=oid,semantic_completeness='UNKNOWN',dispatch_authorized=False,
        pass_states={x['lens']:x['state'] for x in store.db.execute('SELECT lens,state FROM semantic_passes WHERE job_id=?',(oid,))})
    elif table=='general_checks':result.update(job_id=oid,claims={},cases={})
    elif table=='implementation_batches':result.update(batch_id=oid,integration=None,promotion='NOT_AUTHORIZED',all_obligations_verification='NOT_EVALUATED',
        worker_states={x['unit_id']:x['state'] for x in store.db.execute('SELECT unit_id,state FROM implementation_workers WHERE batch_id=?',(oid,))})
    elif table=='candidate_checks':
        p=decode(store.artifact(result['plan_ref'],'candidate_check_plan'))
        result.update(check_id=oid,evidence_ref=decode(r['evidence_ref']) if r['evidence_ref'] else None,
            candidate_commit=p['candidate_commit'],qualification_scope='abandoned; no conformance established',diagnostic_ref='refs/seh/qualification')
    elif table=='parallel_labs':result.update(lab_id=oid,run_ref=r['run_id'],results={})
    return store._put(KINDS[table],encode(result))


def reconcile(store,reviewed,boundary,*,confirmation,residual_effects_reviewed=False,residual_effects_disposition=None):
    """Exactly reviewed local action. No signals, Git operations or launches."""
    from .store import new_id,now
    if boundary!=LocalBoundary() or residual_effects_reviewed is not True:
        raise ContractError('Explicit local operator review of residual effects required')
    if not isinstance(reviewed,dict) or confirmation!=challenge(reviewed):raise ContractError('Exact recovery review confirmation required')
    with store.tx():
        current=review(store)
        if current!=reviewed:raise StaleRecoveryReview('Recovery review stale; inspect current state')
        p=current['plan']
        if not p['eligible']:raise ContractError('Recovery blocked: '+'; '.join(p['blockers']))
        if residual_effects_disposition!='REVIEWED_NO_KNOWN_UNRESOLVED_EFFECTS':
            raise ContractError('Recovery requires explicit disposition of residual effects; unknown or unresolved effects block abandonment')
        e=p['items'][0]['operation'];table,oid=e['table'],e['id'];rid=new_id('REC')
        record={'id':rid,'review':current,'actor':boundary.actor,'created':now(),
            'disposition':'ABANDONED_WITH_RESIDUAL_EFFECTS_ATTESTATION','residual_effects_disposition':residual_effects_disposition,'production_acceptance':'NOT_EVALUATED',
            'limitations':['Recovery uses cooperative local evidence, not proof of escaped or remote-effect absence.','No process signalling or work replay. Prior evidence remains historical.']}
        ref=store._put('operation_recovery',encode(record))
        store.db.execute('INSERT INTO recovery_records VALUES(?,?,?,?)',(rid,table,oid,encode(ref)))
        affected=set()
        if e.get('run_id'):affected.add(e['run_id'])
        _close_children(store,table,oid)
        if table=='fixture_events':
            gen=p['run_generations'][e['run_id']]
            store._event(e['run_id'],gen,'fixture_lab_recovered',{'lab_id':oid,'source_seq':e['source_seq'],'recovery_ref':ref,'recovery_id':rid})
        else:
            result_ref=_terminal_result(store,e,ref,p['items'][0]['assessment'])
            cur=store.db.execute(f'UPDATE {table} SET state=?,result_ref=? WHERE id=? AND state=?',(STATES[table],encode(result_ref),oid,e['state']))
            if cur.rowcount!=1:raise ContractError('Operation state changed during recovery')
        # Old approvals remain inspectable, but no pending plan can execute.
        for old in p['pending_plans']:
            row=old['row'];t=old['table'];affected.add(row['run_id'])
            cur=store.db.execute(f"UPDATE {t} SET state='DISCARDED' WHERE id=? AND state=?",(row['id'],row['state']))
            if cur.rowcount!=1:raise ContractError('Pending authorization changed during recovery')
        for run in sorted(affected):
            gen=p['run_generations'][run]+1
            store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run))
            store._event(run,gen,'operation_reconciled',{'recovery_ref':ref,'recovery_id':rid,'operation_id':oid,'disposition':'ABANDONED','production_acceptance':'NOT_EVALUATED'})
        if active(store):raise ContractError('Recovery did not reconcile the entire blocking inventory')
        return {'id':rid,'recovery_ref':ref,'outcome':'ABANDONED','invalidated_plans':len(p['pending_plans']),'production_acceptance':'NOT_EVALUATED'}


def fixture_recovery_valid(store,entry,payload):
    """Admission consumes only a matching immutable recovery receipt."""
    row=store.db.execute('SELECT * FROM recovery_records WHERE id=?',(payload['recovery_id'],)).fetchone()
    if row is None or row['operation_table']!='fixture_events' or row['operation_id']!=entry['id'] or decode(row['record_ref'])!=payload['recovery_ref']:return False
    record=decode(store.artifact(payload['recovery_ref'],'operation_recovery'))
    if record['disposition']!='ABANDONED_WITH_RESIDUAL_EFFECTS_ATTESTATION':return False
    items=record['review']['plan']['items']
    return len(items)==1 and items[0]['operation']==entry and payload['source_seq']==entry['source_seq']


if __name__ == '__main__':
    print('Direct recovery is unavailable in the stable release. See the SEH recovery guide.', file=sys.stderr)
    raise SystemExit(2)
