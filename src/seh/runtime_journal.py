"""Durable ownership journal for *development-only* local App Server probes.

The journal does not protect against the same OS user, and coordination is scoped
 to a single state database. Unknown launches block future probes; there is no
 automatic clearance or recovery signal based on stored process IDs.
"""
from . import app_server
from .contracts import ContractError, LocalBoundary, encode, decode

ACTIVE=('LAUNCH_INTENT','RUNNING','UNCERTAIN')
DDL='''
CREATE TABLE IF NOT EXISTS runtime_probes (
 id TEXT PRIMARY KEY,
 state TEXT NOT NULL CHECK(state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN','FAILED','HANDSHAKE_OBSERVED')),
 plan_ref BLOB NOT NULL,
 process BLOB,
 result_ref BLOB,
 created TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS single_unresolved_runtime_probe
 ON runtime_probes ((1)) WHERE state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN');
'''

def init(store):
    store.db.executescript(DDL)


def inspect(store,probe_id):
    row=store.db.execute('SELECT * FROM runtime_probes WHERE id=?',(probe_id,)).fetchone()
    if row is None:raise ContractError('Unknown runtime probe')
    plan_ref=decode(row['plan_ref']); result_ref=decode(row['result_ref']) if row['result_ref'] is not None else None
    return {'id':row['id'],'state':row['state'],'plan_ref':plan_ref,
            'plan':decode(store.artifact(plan_ref,'runtime_probe_plan')),
            'process':decode(row['process']) if row['process'] is not None else None,
            'result_ref':result_ref,'result':decode(store.artifact(result_ref,'runtime_probe_result')) if result_ref else None,
            'created':row['created']}


def list_probes(store):
    return [dict(r) for r in store.db.execute('SELECT id,state,created FROM runtime_probes ORDER BY created DESC')]


def assert_idle(store):
    from .admission import assert_idle as common
    common(store)


def run_recorded(store,boundary,*,executable=None,timeout=8,cancelled=lambda:False):
    """Explicit internal qualification entry. Not wired to the ordinary UI."""
    from .store import new_id,now
    ident=app_server.resolve(boundary,executable,timeout)
    pid=new_id('RPC')
    plan={'executable':ident,'argv':[ident['path'],'app-server','--listen','stdio://'],
          'timeout_ms':round(timeout*1000),'max_output_bytes':app_server.MAX_BYTES,
          'scope':'initialization_only','model_turn_authorized':False,
          'production_acceptance':'NOT_EVALUATED','trust':'cooperative_local'}
    with store.tx():
        assert_idle(store)
        ref=store._put('runtime_probe_plan',encode(plan))
        store.db.execute('INSERT INTO runtime_probes VALUES(?,?,?,?,?,?)',(pid,'LAUNCH_INTENT',encode(ref),None,None,now()))
        from .recovery import record_origin
        record_origin(store,'runtime_probes',pid)
    def started(identity):
        with store.tx():
            result=store.db.execute("UPDATE runtime_probes SET state='RUNNING',process=? WHERE id=? AND state='LAUNCH_INTENT'",(encode(identity),pid))
            if result.rowcount!=1:raise ContractError('Runtime ownership receipt rejected')
    error=None
    try:
        obs=app_server.probe(boundary,executable=ident['path'],timeout=timeout,cancelled=cancelled,
                             started=started,expected_identity=ident)
    except app_server.ProbeFailure as exc:
        obs=exc.observation;error=exc
    except BaseException as exc:
        # No inference that the launch did not happen. An unresolved intent stays blocked.
        obs={'state':'UNCERTAIN','errors':[{'code':'UNKNOWN_COMPLETION','detail':type(exc).__name__}],
             'model_turn_executed':False,'production_acceptance':'NOT_EVALUATED'}
        error=exc
    state=obs.get('state')
    if state not in ('HANDSHAKE_OBSERVED','FAILED','UNCERTAIN'):
        state='UNCERTAIN';obs={'state':state,'errors':[{'code':'INVALID_OBSERVATION'}],
                             'production_acceptance':'NOT_EVALUATED','model_turn_executed':False}
        error=ContractError('Invalid runtime observation')
    with store.tx():
        # Bind final result to immutable plan and durable ownership receipt.
        row=store.db.execute('SELECT * FROM runtime_probes WHERE id=?',(pid,)).fetchone()
        if row is None or row['state'] not in ('LAUNCH_INTENT','RUNNING'):
            raise ContractError('Late or unknown runtime result')
        receipt=decode(row['process']) if row['process'] else None
        if state=='HANDSHAKE_OBSERVED' and (receipt is None or receipt!=obs.get('process') or obs.get('executable')!=ident or obs.get('exit_code')!=0 or not obs.get('observed_pipe_eof') or not obs.get('group_absence_observed') or obs.get('errors') or obs.get('signal_attempts') or obs.get('initialization_observed') is not True or obs.get('initialized_sent') is not True):
            state='UNCERTAIN';obs=dict(obs,state=state,errors=[{'code':'INCONSISTENT_RECEIPT'}]);error=ContractError('Runtime observation does not match ownership receipt')
        if state=='FAILED' and not obs.get('launch_skipped') and (receipt is None or receipt!=obs.get('process') or obs.get('exit_code') is None or not obs.get('observed_pipe_eof') or not obs.get('group_absence_observed')):
            state='UNCERTAIN';obs=dict(obs,state=state);error=ContractError('Failed runtime observation does not establish closure')
        result={'probe_id':pid,'plan_ref':ref,'state':state,'observation':obs,'production_acceptance':'NOT_EVALUATED'}
        result_ref=store._put('runtime_probe_result',encode(result))
        store.db.execute('UPDATE runtime_probes SET state=?,result_ref=? WHERE id=?',(state,encode(result_ref),pid))
    record=inspect(store,pid)
    if error is not None:
        # Provide the persisted record identity, not the raw server transcript.
        if isinstance(error,app_server.ProbeFailure):
            raise app_server.ProbeFailure(str(error)+'; recorded '+pid,obs) from error
        if not isinstance(error,Exception):raise error
        raise ContractError('Runtime probe blocked; recorded '+pid+' ('+state+')') from error
    return record
