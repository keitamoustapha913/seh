"""W5B.2: cooperative advisory dispatch gate and immutable recovery evidence.

This is not containment, a durable external supervisor, or proof of remote
closure. Only two same-boot abandonment paths are supported: no gate release
was authorized, or the owned-child supervisor committed its scoped terminal
observation before result acceptance. Both require a terminal controller,
exact local review and residual-effect attestation. No persisted PID signals.
The journal uses schema-14 immutable origin/event records; no backfill.
"""
import os
from pathlib import Path
import sys
from .contracts import ContractError, decode, digest, encode
from . import lifecycle

PROFILE = 'advisory-gated-owned-child-v1'
EVENT = 'advisory_ownership_v1'
STAGES = ('BOUND', 'RELEASE_AUTHORIZED', 'TRANSPORT_OBSERVED')
# The child has no backend work before the one-byte authorization. EOF or any
# other byte means exit; backend stdin remains /dev/null. Popen's pipe is
# close-on-exec in the parent. No shell, inherited gate fd or temp gate file.
GATE_CODE = """import os,sys
if os.read(0,1)!=b'\\x01':
    os._exit(125)
fd=os.open(os.devnull,os.O_RDONLY)
if fd!=0:
    os.dup2(fd,0)
    os.close(fd)
os.execvpe(sys.argv[1],sys.argv[1:],os.environ)
"""
GATE_SHA = digest(GATE_CODE.encode())


def gate_argv(argv):
    return [sys.executable, '-I', '-S', '-c', GATE_CODE, *argv]


def namespace():
    # Match the proc and PID/mount namespace of the recorded controller.
    # Explicitly restricted proc view is not sufficient even for this profile.
    if sys.platform != 'linux' or not lifecycle._proc_visibility():
        raise ContractError('Advisory ownership requires visible Linux proc scope')
    try:
        if os.readlink('/proc/self')!=str(os.getpid()):
            raise ContractError('Proc PID namespace does not match controller')
        return {key: os.readlink('/proc/'+name) for key,name in
                (('pid','self/ns/pid'),('mount','self/ns/mnt'))}
    except OSError as exc:
        raise ContractError('Ownership namespace observation unavailable') from exc


def profile(store):
    return {'profile': PROFILE, 'version': 1, 'gate_sha256': GATE_SHA,
            'namespace': namespace(), 'state_file_key': list(store.file_key),
            'containment_established': False, 'external_effects_excluded': False}


def _origin(store, oid):
    from .recovery import _row, _jsonrow, _anchor
    row = _row(store,'advisory_jobs',oid)
    raw = store.db.execute('SELECT receipt FROM operation_origins WHERE operation_table=? AND operation_id=?',('advisory_jobs',oid)).fetchone()
    if raw is None:
        raise ContractError('Ownership origin missing')
    origin = decode(raw['receipt'])
    if (origin.get('id') != oid or origin.get('table') != 'advisory_jobs' or
        origin.get('epoch') != store.epoch or
        origin.get('anchor_sha256') != digest(encode(_anchor(_jsonrow(row),'advisory_jobs'))) or
        origin.get('ownership') != profile(store)):
        raise ContractError('Ownership origin, namespace or authority mismatch')
    return row, origin


def _binding(row, origin):
    return {'operation_id': row['id'], 'run_id': row['run_id'],
            'epoch': origin['epoch'], 'origin_sha256': digest(encode(origin)),
            'plan_ref': decode(row['plan_ref']), 'approval_ref': decode(row['approval_ref'])}


def _valid_identity(identity, origin):
    return (type(identity) is dict and set(identity)=={'pid','pgid','sid','start_ticks','boot_id'} and
            type(identity['pid']) is int and identity['pid']>0 and
            type(identity['pgid']) is int and type(identity['sid']) is int and
            identity['pid']==identity['pgid']==identity['sid'] and
            type(identity['start_ticks']) is int and identity['start_ticks']>=0 and
            identity['boot_id']==origin.get('boot_id'))


def journal(store, row, origin):
    binding = _binding(row, origin)
    entries = []
    for r in store.db.execute('SELECT seq,payload FROM events WHERE run_id=? AND kind=? ORDER BY seq',(row['run_id'],EVENT)):
        event = decode(r['payload'])
        if not isinstance(event,dict) or not isinstance(event.get('operation_id'),str):
            raise ContractError('Invalid ownership event')
        if event['operation_id'] != row['id']:
            continue
        n=len(entries)
        if n>=len(STAGES) or event.get('phase')!=STAGES[n] or any(event.get(k)!=v for k,v in binding.items()):
            raise ContractError('Ownership journal order or binding mismatch')
        expected=set(binding)|{'phase','identity'}|({'observation'} if n==2 else set())
        if set(event)!=expected or not _valid_identity(event['identity'],origin) or (entries and entries[0]['record']['identity']!=event['identity']):
            raise ContractError('Ownership journal identity mismatch')
        if n==2 and not isinstance(event['observation'],dict):
            raise ContractError('Invalid ownership transport observation')
        entries.append({'seq':r['seq'],'record':event})
    if (entries and row['pid']!=entries[0]['record']['identity']['pid']) or (not entries and row['pid'] is not None):
        raise ContractError('Ownership journal contradicts operation PID')
    if (row['state']=='LAUNCH_INTENT' and entries) or (row['state']=='RUNNING' and not entries):
        raise ContractError('Ownership journal contradicts operation state')
    return entries


def _controller_status(origin):
    owner = origin['controller']
    try:
        current = lifecycle.process_stat(owner['pid'])
    except (FileNotFoundError, ProcessLookupError):
        return 'owner_absent_in_matching_proc_scope'
    except (OSError, ValueError, IndexError, KeyError):
        return 'owner_identity_unavailable'
    if (current['start_ticks']!=owner['start_ticks'] or current['pid']!=owner['pid'] or
        current['pgid']!=owner['process_group_id'] or current['sid']!=owner['session_id']):
        return 'owner_identity_mismatch'
    return 'owner_terminal' if current['state'] in ('Z','X','x') else 'owner_live'


def _gate_status(identity):
    try:
        current=lifecycle.process_stat(identity['pid'])
    except (FileNotFoundError,ProcessLookupError):
        return 'unreleased_gate_absent'
    except (OSError,ValueError,IndexError,KeyError):
        return 'unreleased_gate_identity_unavailable'
    if any(current[k]!=identity[k] for k in ('pid','pgid','sid','start_ticks')):
        return 'unreleased_gate_identity_mismatch'
    return 'unreleased_gate_terminal' if current['state'] in ('Z','X','x') else 'unreleased_gate_live'


def append(store, oid, phase, identity, observation=None):
    """Append exactly one stage in a full synchronous transaction.

    BOUND and the existing RUNNING/PID acknowledgement are atomic. The gate
    byte is sent only after RELEASE_AUTHORIZED has committed. A committed
    release receipt is *possible* release, not proof of exec.
    """
    from .recovery import boot_context
    with store.tx():
        row,origin=_origin(store,oid)
        ctx=boot_context()
        if any(origin.get(k)!=ctx[k] for k in ('controller','boot_id','machine_sha256')):
            raise ContractError('Only original controller may commit ownership evidence')
        if row['state'] not in ('LAUNCH_INTENT','RUNNING'):
            raise ContractError('Late ownership receipt rejected')
        entries=journal(store,row,origin);n=len(entries)
        if n>=len(STAGES) or phase!=STAGES[n] or not _valid_identity(identity,origin) or (entries and entries[0]['record']['identity']!=identity):
            raise ContractError('Invalid ownership phase or identity')
        if n<2:
            # An intervening authoritative generation change revokes the
            # reviewed release. A later transport observation is historical
            # and must still be recordable even if facts have changed.
            from .advisory import inspect
            plan=inspect(store,oid)['plan']
            generation=store.db.execute('SELECT generation FROM runs WHERE id=?',(row['run_id'],)).fetchone()[0]
            if plan['epoch']!=store.epoch or plan['generation']!=generation:
                raise ContractError('Advisory generation changed before authorized release')
            from .evidence_context import require_current
            require_current(store,plan)
        if n==0:
            try: child=lifecycle.process_stat(identity['pid'])
            except (OSError,ValueError,IndexError,KeyError) as exc:raise ContractError('Gated child identity unavailable') from exc
            if child['ppid']!=os.getpid() or any(child[k]!=identity[k] for k in ('pid','pgid','sid','start_ticks')) or child['state'] in ('Z','X','x'):
                raise ContractError('Gated child not owned and live')
            cur=store.db.execute("UPDATE advisory_jobs SET state='RUNNING',pid=? WHERE id=? AND state='LAUNCH_INTENT' AND pid IS NULL",(identity['pid'],oid))
            if cur.rowcount!=1:raise ContractError('Gated launch acknowledgement rejected')
        event={**_binding(row,origin),'phase':phase,'identity':identity}
        if phase=='TRANSPORT_OBSERVED':
            if not isinstance(observation,dict):raise ContractError('Ownership transport observation missing')
            event['observation']=observation
        elif observation is not None:raise ContractError('Unexpected ownership observation')
        gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(row['run_id'],)).fetchone()[0]
        store._event(row['run_id'],gen,EVENT,event)


def terminal_scoped(obs, identity):
    """Validate the positive scoped W5B.1 receipt, never just group absence."""
    if not isinstance(obs,dict):return False
    lc=obs.get('lifecycle');tr=obs.get('transport')
    if not isinstance(lc,dict) or not isinstance(tr,dict):return False
    sample=lc.get('last_sample')
    return (type(obs.get('exit_code')) is int and obs.get('observed_pipe_eof') is True and
            obs.get('process_group_id')==identity['pgid'] and obs.get('process_group_present') is False and
            obs.get('quiescence')=='observed_group_absent' and obs.get('escaped_descendants_excluded') is False and
            obs.get('authority')=='execution_observation_only' and
            tr.get('exit_code')==obs['exit_code'] and tr.get('observed_pipe_eof') is True and
            lc.get('version')==1 and lc.get('scope')=='visible_linux_session_and_group_cooperative' and
            lc.get('leader_identity')==identity and lc.get('identity_error') is None and
            lc.get('leader_exit_observed') is True and lc.get('leader_reaped') is True and
            lc.get('classification')=='leader_only' and lc.get('outcome')=='leader_only_observed' and
            type(lc.get('sample_count')) is int and lc['sample_count']>=1 and
            lc.get('group_probe_error') is None and lc.get('stop_errors')==[] and
            sample=={'members':[],'errors':[],'classification':'leader_only'} and
            lc.get('containment_established') is False and lc.get('external_effects_excluded') is False)


def assessment(store, oid):
    """Stable, read-only evidence projection; no recovery based on absence alone."""
    result={'eligible':False,'assessment':'same_boot_unresolved','journal':[],
            'owner_status':None,'gate_status':None,'blocker':'Same boot: no qualified ownership evidence'}
    try:
        row,origin=_origin(store,oid)
        entries=journal(store,row,origin);result['journal']=entries
        owner=_controller_status(origin);result['owner_status']=owner
        if owner not in ('owner_terminal','owner_absent_in_matching_proc_scope'):
            result['blocker']='Same boot: original controller is live or its identity is unresolved';return result
        if len(entries)<2:
            # No authorized release, even if the gated child was forked. This
            # does not prove no local setup or capability probe effects.
            if row['result_ref']:
                recorded=decode(store.artifact(decode(row['result_ref']),'advisory_result'))
                if recorded.get('observation') is not None or recorded.get('response') is not None:
                    raise ContractError('Unreleased gate contradicts recorded result')
            if entries:
                state=_gate_status(entries[0]['record']['identity']);result['gate_status']=state
                if state not in ('unreleased_gate_absent','unreleased_gate_terminal'):
                    result['blocker']='Same boot: bound gate still live or identity unresolved';return result
            result.update(eligible=True,assessment='same_boot_release_not_authorized',blocker=None)
        elif len(entries)==3:
            event=entries[-1]['record'];obs=event['observation']
            if not terminal_scoped(obs,event['identity']):
                result['blocker']='Same boot: durable transport receipt does not establish scoped terminal observation';return result
            if row['result_ref']:
                recorded=decode(store.artifact(decode(row['result_ref']),'advisory_result'))
                if recorded.get('observation')!=obs or recorded.get('response') is not None:
                    raise ContractError('Terminal receipt contradicts recorded result')
            result.update(eligible=True,assessment='same_boot_scoped_terminal_receipt',blocker=None)
        else:
            result['blocker']='Same boot: release possibly occurred without durable scoped terminal evidence'
    except (ContractError, OSError, KeyError, TypeError, ValueError, IndexError):
        result['blocker']='Same boot: missing, inconsistent or unavailable ownership evidence'
    return result
