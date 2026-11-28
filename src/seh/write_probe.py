"""Separately reviewed agent-mediated write diagnostic for an existing trial.

Never runs candidate code, escalates permissions or treats a write in the
probe's separate repository as proof of target-workspace permissions.
"""
from pathlib import Path
import secrets
from . import trial
from .agent import CodexAdapter, supervise, file_identity, config_identity
from .contracts import ContractError, LocalBoundary, digest, encode, decode
from .fixture_lab import FixtureRepo
from .store import new_id, now

ACTIVE=('LAUNCH_INTENT','RUNNING','UNCERTAIN')
DDL='''
CREATE TABLE IF NOT EXISTS write_probes (
 id TEXT PRIMARY KEY, trial_id TEXT NOT NULL UNIQUE REFERENCES trials(id),
 run_id TEXT NOT NULL REFERENCES runs(id),
 state TEXT NOT NULL CHECK(state IN ('PREPARED','LAUNCH_INTENT','RUNNING','OBSERVED','FAILED','UNCERTAIN','DISCARDED')),
 plan_ref BLOB NOT NULL, approval_ref BLOB, result_ref BLOB, pid INTEGER, created TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS write_probe_active ON write_probes((1)) WHERE state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN');
'''
TIMEOUT=45
MARKER='seh-write-check.txt'

def init(store):store.db.executescript(DDL)

def assert_idle(store):
    from .admission import assert_idle as common
    common(store)


def inspect(store,id):
    row=store.db.execute('SELECT * FROM write_probes WHERE id=?',(id,)).fetchone()
    if row is None:raise ContractError('Unknown write check')
    r=dict(row)
    for name in ('plan','approval','result'):
        ref=r[name+'_ref'];r[name+'_ref']=decode(ref) if ref else None
        r[name]=decode(store.artifact(r[name+'_ref'],'write_probe_'+name)) if ref else None
    r['generation']=r['plan']['generation'];return r

def latest(store,tid):
    r=store.db.execute('SELECT id FROM write_probes WHERE trial_id=?',(tid,)).fetchone()
    return inspect(store,r['id']) if r else None

def assert_trial_eligible(store,tid):
    p=latest(store,tid)
    if blocks_trial(p):
        raise ContractError('Write check '+p['state'].lower()+'; finish, discard unlaunched check, or explicitly replace failed trial. No automatic escalation.')

def blocks_trial(probe):
    return probe is not None and probe['state'] not in ('OBSERVED', 'DISCARDED')

def _current(store,plan):
    rec=trial.inspect(store,plan['trial_id']);snap=store.snapshot(plan['run_id'])
    rows=trial.trials(store,plan['run_id'])
    if not rows or rows[0]['id']!=rec['id'] or rec['state']!='PREPARED' or rec['plan_ref']!=plan['trial_plan_ref'] or rec['generation']!=plan['generation'] or snap['generation']!=plan['generation']:
        raise ContractError('Write check subject changed; prepare a new reviewed trial')
    if rec['plan']['backend']!=plan['backend'] or rec['plan']['runtime']!=plan['runtime']:raise ContractError('Write check backend or runtime mismatch; re-review trial')
    return rec

def _idle(store):
    assert_idle(store)

def prepare(store,tid,boundary):
    trial.local(boundary)
    with store.tx():
        _idle(store);t=trial.inspect(store,tid)
        plan={'trial_id':tid,'trial_plan_ref':t['plan_ref'],'generation':t['generation'],'run_id':t['plan']['run_id'],'backend':t['plan']['backend'],'runtime':trial.runtime_identity()}
        _current(store,plan)
        existing=latest(store,tid)
        if existing:return existing
        id=new_id('WRT');root=store.path.resolve().parent/'write-checks'
        if root.is_symlink():raise ContractError('Unexpected write-check parent symlink')
        root=root/id;root.mkdir(parents=True,mode=0o700,exist_ok=False);repo=FixtureRepo(root)
        value=secrets.token_hex(24)+'\n'
        prompt=('Perform only a write capability diagnostic in the current disposable repository. '
                'Create the regular file '+MARKER+' containing exactly this ASCII value followed by a newline: '+value.strip()+'. '
                'Do not modify any other file, use other paths, install dependencies, or execute generated code. '
                'A text reply is not sufficient. Stop after creating the marker, or report why writing failed.')
        plan.update(id=id,workspace=str(repo.repo),base_inventory=trial.inventory(repo.repo,content=True),marker=MARKER,expected_sha256=digest(value.encode()),prompt=prompt,timeout_seconds=TIMEOUT,scope='separate disposable repo; not target-workspace attestation',production_acceptance='NOT_EVALUATED')
        ref=store._put('write_probe_plan',encode(plan))
        store.db.execute('INSERT INTO write_probes VALUES(?,?,?,?,?,?,?,?,?)',(id,tid,plan['run_id'],'PREPARED',encode(ref),None,None,None,now()))
        store._event(plan['run_id'],plan['generation'],'write_probe_prepared',{'probe_id':id,'plan_ref':ref})
        return inspect(store,id)

def challenge(record):return 'WRITE CHECK '+record['plan_ref']['sha256']

def discard(store,rec,boundary):
    trial.local(boundary)
    with store.tx():
        current=inspect(store,rec['id'])
        if current['state']!='PREPARED' or current['plan_ref']!=rec['plan_ref']:raise ContractError('Write check changed or already launched')
        store.db.execute("UPDATE write_probes SET state='DISCARDED' WHERE id=?",(rec['id'],))
        store._event(current['run_id'],current['generation'],'write_probe_discarded',{'probe_id':rec['id']})
    return inspect(store,rec['id'])

def run(store,rec,boundary,*,confirmation,cancelled=lambda:False,adapter=None,runner=supervise,live=None,progress=None):
    trial.local(boundary);adapter=adapter or CodexAdapter()
    current=inspect(store,rec['id']);p=current['plan']
    if current['state']!='PREPARED' or current['plan_ref']!=rec['plan_ref'] or confirmation!=challenge(current):raise ContractError('Separate exact write-check review required')
    _idle(store)
    if p['runtime']!=trial.runtime_identity() or adapter.probe(p['backend']['profile'])!=p['backend']:raise ContractError('Write-check runtime or configuration changed; review again')
    with store.tx():
        _idle(store);_current(store,p)
        current=inspect(store,rec['id'])
        if current['state']!='PREPARED' or current['plan_ref']!=rec['plan_ref']:raise ContractError('Write-check authorization stale or consumed')
        if trial.inventory(p['workspace'],content=True)!=p['base_inventory']:raise ContractError('Write-check workspace changed')
        if cancelled():raise ContractError('Cancelled before write-check launch')
        ref=store._put('write_probe_approval',encode({'probe_id':rec['id'],'plan_ref':rec['plan_ref'],'actor':boundary.actor,'scope':'one marker-writing model turn'}))
        store.db.execute("UPDATE write_probes SET state='LAUNCH_INTENT',approval_ref=? WHERE id=?",(encode(ref),rec['id']))
        from .recovery import record_origin
        record_origin(store,'write_probes',rec['id'])
        store._event(p['run_id'],p['generation'],'write_probe_launch_intent',{'probe_id':rec['id'],'approval_ref':ref})
    def started(pid):
        with store.tx():
            if store.db.execute("UPDATE write_probes SET state='RUNNING',pid=? WHERE id=? AND state='LAUNCH_INTENT'",(pid,rec['id'])).rowcount!=1:raise ContractError('Write-check launch receipt rejected')
            store._event(p['run_id'],p['generation'],'write_probe_started',{'probe_id':rec['id']})
    counts={};events=0
    def event(e):
        nonlocal events
        events+=1
        from . import activity
        with store.tx():
            row=store.db.execute('SELECT state,plan_ref FROM write_probes WHERE id=?',(rec['id'],)).fetchone()
            if row is None or row['state']!='RUNNING' or decode(row['plan_ref'])!=rec['plan_ref']:raise ContractError('Late write-check activity')
            activity.append(store,p['run_id'],p['generation'],rec['id'],e,parent=p['trial_id'])
        if progress is not None:
            from .presentation import protocol_activity
            item=protocol_activity(e)
            if item is not None:
                try:progress(item)
                except Exception:pass
        k=e.get('diagnostic')
        if k in ('REPORTED_READ_ONLY_DENIAL','REPORTED_PERMISSION_DENIED','REPORTED_COMMAND_FAILURE'):counts[k]=counts.get(k,0)+1
    error=None
    try:
        if file_identity(p['backend']['executable']['path'])!=p['backend']['executable'] or config_identity()!=p['backend']['config']:raise ContractError('Backend identity changed before write-check launch')
        obs=runner(adapter.argv(p['backend'],p['prompt']),p['workspace'],timeout_seconds=TIMEOUT,cancelled=cancelled,started=started,event=event,**({'live':live} if live is not None else {}))
        state='UNCERTAIN';reason='PROCESS_STATE_UNCERTAIN'
        marker=False;unchanged=False
        if obs.get('quiescence')=='observed_group_absent':
            state='FAILED';reason='EXECUTION_NOT_SUCCESSFUL'
            if obs.get('reason') is None and obs.get('exit_code')==0 and obs.get('telemetry',{}).get('terminal_success'):
                try:
                    items=trial.inventory(p['workspace'],content=True)
                    if items!=trial.inventory(p['workspace'],content=True):raise ContractError('Probe workspace unstable')
                    m=[x for x in items if x['path']==MARKER]
                    marker=len(m)==1 and m[0]['sha256']==p['expected_sha256']
                    unchanged=[x for x in items if x['path']!=MARKER]==p['base_inventory']
                    if marker and unchanged:state='OBSERVED';reason='MARKER_OBSERVED'
                    elif not unchanged:reason='UNEXPECTED_WORKSPACE_CHANGES'
                    else:reason='MARKER_MISSING_OR_INCORRECT'
                except (OSError,ValueError):reason='INVENTORY_UNAVAILABLE'
        result={'state':state,'reason':reason,'marker_matches':marker,'other_files_unchanged':unchanged,'execution':obs,'reported_diagnostics':counts,'event_count':events}
    except BaseException as exc:
        error=exc;state='UNCERTAIN';result={'state':state,'reason':'UNKNOWN_COMPLETION','error_type':type(exc).__name__,'reported_diagnostics':counts,'event_count':events}
    with store.tx():
        row=inspect(store,rec['id'])
        if row['state'] not in ('LAUNCH_INTENT','RUNNING'):raise ContractError('Late write-check result')
        if state in ('OBSERVED','FAILED') and row['state']!='RUNNING':state='UNCERTAIN';result={'state':state,'reason':'MISSING_OWNERSHIP_RECEIPT'}
        result.update(probe_id=rec['id'],plan_ref=rec['plan_ref'],scope=p['scope'],production_acceptance='NOT_EVALUATED')
        ref=store._put('write_probe_result',encode(result));store.db.execute('UPDATE write_probes SET state=?,result_ref=? WHERE id=?',(state,encode(ref),rec['id']))
        store._event(p['run_id'],p['generation'],'write_probe_finished',{'probe_id':rec['id'],'state':state,'result_ref':ref})
    if error is not None and not isinstance(error,Exception):raise error
    return inspect(store,rec['id'])
