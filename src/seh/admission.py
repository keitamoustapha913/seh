"""One cooperative admission inventory, derived from existing durable intents.

No separate mutable active-job counter. Every model/candidate campaign reserves
its parent intent in the same BEGIN IMMEDIATE transaction as the admission
check. Child workers inside that reservation can still execute concurrently.
This is a per-store guard, not a host security boundary.
"""
import sqlite3
from .contracts import ContractError, decode

# Table, user-visible kind, unresolved states, presence of run_id.
SOURCES = (
    ('advisory_jobs', 'Session advisory', ('LAUNCH_INTENT','RUNNING','UNCERTAIN'), True),
    ('runtime_probes', 'Runtime probe', ('LAUNCH_INTENT','RUNNING','UNCERTAIN'), False),
    ('write_probes', 'Agent write check', ('LAUNCH_INTENT','RUNNING','UNCERTAIN'), True),
    ('semantic_jobs', 'Semantic analysis', ('RUNNING','UNCERTAIN'), True),
    ('general_checks', 'General verification', ('RUNNING','UNCERTAIN'), True),
    ('implementation_batches', 'Implementation batch', ('RUNNING','UNCERTAIN'), True),
    ('parallel_labs', 'Parallel integration lab', ('RUNNING','UNCERTAIN'), True),
    ('candidate_checks', 'Candidate verification', ('RUNNING','PROMOTION_INTENT','UNCERTAIN'), True),
    ('trials', 'Agent trial', ('LAUNCH_INTENT','RUNNING','UNCERTAIN'), True),
)
CHILDREN = (
    ('semantic_passes','job_id','semantic_jobs','lens'),
    ('general_check_workers','job_id','general_checks','case_id'),
    ('implementation_workers','batch_id','implementation_batches','unit_id'),
)


def fixture_intents(store):
    """Reconcile legacy fixture events globally, including failed/unknown closure.

    An aborted event records a failure, not a quiescence attestation. A malformed
    or contradictory journal is itself an unresolved blocker. No implicit clear.
    """
    pending={}; finished=set(); invalid=[]
    for row in store.db.execute("SELECT seq,run_id,kind,payload FROM events WHERE kind LIKE 'fixture_%' ORDER BY seq"):
        try:
            p=decode(row['payload']); lab=p['lab_id']
            if not isinstance(lab,str) or not lab:raise ValueError('bad lab id')
            key=(row['run_id'],lab); kind=row['kind']
            if kind=='fixture_lab_started':
                if key in pending or key in finished:raise ValueError('duplicate start')
                pending[key]={'id':lab,'state':'UNCERTAIN','run_id':row['run_id'],'kind':'Fixture lab','table':'fixture_events','source_seq':row['seq']}
            elif kind=='fixture_lab_finished':
                if key not in pending or pending[key].get('reason'):raise ValueError('finish without active start or after abort')
                # A normal completion record must point to a real report.
                report=decode(store.artifact(p['record_ref'],'fixture_lab_report'))
                if report.get('lab_id')!=lab or report.get('run_ref')!=row['run_id']:raise ValueError('report identity mismatch')
                del pending[key];finished.add(key)
            elif kind=='fixture_lab_aborted':
                if key not in pending:raise ValueError('abort without start')
                pending[key]['reason']='aborted_without_quiescence_evidence'
            elif kind=='fixture_lab_recovered':
                from .recovery import fixture_recovery_valid
                if key not in pending or not fixture_recovery_valid(store,pending[key],p):raise ValueError('invalid recovery receipt')
                del pending[key];finished.add(key)
            elif kind=='fixture_promotion_intent':
                if key not in pending:raise ValueError('promotion without start')
            else:raise ValueError('unknown fixture event')
        except (KeyError,TypeError,ValueError,AttributeError):
            invalid.append({'id':'EVENT-'+str(row['seq']),'state':'UNCERTAIN','run_id':row['run_id'],'kind':'Fixture journal','table':'fixture_events','reason':'unrecognized_or_inconsistent_record'})
    return list(pending.values())+invalid


def active(store):
    """Return all blocking operations, including orphan worker intents."""
    try:return _inventory(store)
    except sqlite3.Error as exc:
        raise ContractError('Execution admission inventory unavailable; execution blocked') from exc


def _inventory(store):
    out=[]
    if getattr(store,'mode',None)=='STAGED':
        out.append({'id':'STAGED-STATE','state':'STAGED','run_id':None,'kind':'Historical state copy','table':'authority_meta','reason':'inspection_only_activation_not_qualified'})
    for table,kind,states,has_run in SOURCES:
        cols='id,state,run_id' if has_run else 'id,state,NULL AS run_id'
        q=f"SELECT {cols} FROM {table} WHERE state IN ({','.join('?' for _ in states)}) ORDER BY id"
        for row in store.db.execute(q,states):
            out.append(dict(row,kind=kind,table=table))
    # Legacy semantic tables do not have CHECK constraints. Unknown states
    # must not disappear simply because they are absent from ACTIVE tuples.
    for table,cols,known in (
        ('semantic_jobs','id,run_id',('PREPARED','AUTHORIZED','RUNNING','UNCERTAIN','COLLECTED','FAILED','DISCARDED')),
        ('semantic_passes',"job_id||'/'||lens AS id,NULL AS run_id",('PENDING','LAUNCH_INTENT','RUNNING','UNCERTAIN','COLLECTED','FAILED')),
    ):
        for row in store.db.execute(f"SELECT {cols} FROM {table} WHERE state NOT IN ({','.join('?' for _ in known)})",known):
            out.append(dict(row,state='UNCERTAIN',kind='Unknown execution state',table=table,reason='state_not_recognized'))
    out.extend(fixture_intents(store))
    for child,parent_key,parent,unit_key in CHILDREN:
        for row in store.db.execute(f"SELECT c.{parent_key} AS owner,c.{unit_key} AS unit,p.run_id AS run_id FROM {child} c LEFT JOIN {parent} p ON c.{parent_key}=p.id WHERE c.state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN') AND (p.id IS NULL OR p.state NOT IN ('RUNNING','UNCERTAIN'))"):
            out.append({'id':str(row['owner'])+'/'+str(row['unit']),'state':'UNCERTAIN','run_id':row['run_id'],'kind':'Orphan worker','table':child,'reason':'parent_not_active'})
    return out


def assert_idle(store, *, exclude=None):
    """Call inside the same transaction as the new durable launch intent.

    An exact exclusion is solely for inspection-only promotion recovery, not
    scheduling or replay. Preflight callers may use this read-only check too.
    """
    store.assert_writable()
    blocked=[x for x in active(store) if (x['table'],x['id'])!=exclude]
    if blocked:
        x=blocked[0]
        # Preserve actionable category, not raw data. Keep historical message
        # conventions for the diagnostic interface.
        kind=x['kind']
        if kind=='Agent trial':raise ContractError('Another trial active or uncertain; no new execution ('+x['id']+')')
        if kind=='Runtime probe':raise ContractError('Prior runtime probe '+x['id']+' is '+x['state']+'; replay blocked pending reconciliation')
        raise ContractError(kind+' active or uncertain; no new execution ('+x['id']+')')
