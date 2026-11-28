"""Opt-in persistent owners for reviewed flat-project workers (Linux).

One private socketpair releases one reserved worker. The owner derives work
from the immutable approved parent, never from a supplied executable/request.
Each agent/control/candidate/mutant child is independently gated and observed.
No reconnectable IPC, automatic replay, containment, or remote-effect proof.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from . import lifecycle, ownership
from .contracts import ContractError, decode, digest, encode
from .store import Store

PROFILE='reviewed-project-worker-guardian-v1'
EVENT='project_worker_guardian_v1'
AGGREGATION='project_worker_guardian_composition_intent_v1'
TABLES={'implementation_batches':('implementation_workers','batch_id','unit_id'),
        'general_checks':('general_check_workers','job_id','case_id')}
GATE_SECONDS=10
MAX_REQUEST=16384


class WorkerGuardianError(ContractError):
    """Fixed, non-sensitive controller-side guardian failure category."""
    MESSAGES={
        'guardian_child_mismatch':'Worker guardian child mismatch',
        'guardian_exit_without_terminal':'Worker guardian exited without accepted terminal receipt',
        'guardian_lifecycle_uncertain':'Worker lifecycle uncertain',
        'guardian_wait_budget_exceeded':'Worker guardian wait budget exceeded',
    }

    def __init__(self,code):
        if code not in self.MESSAGES:raise ValueError('Unknown worker guardian failure category')
        self.code=code
        super().__init__(self.MESSAGES[code])


def profile(store):
    return {**ownership.profile(store),'profile':PROFILE,'protocol':1,
            'client_loss':'finish_reviewed_worker_within_existing_budgets',
            'control':'inherited_unix_seqpacket_v1'}


def _identity(pid):
    return {**lifecycle._identity(lifecycle.process_stat(pid)),'boot_id':lifecycle.boot_id()}


def _parent(store,table,oid):
    from .recovery import _row,_anchor,_jsonrow
    if table not in TABLES:raise ContractError('Unknown guardian parent')
    row=_row(store,table,oid)
    raw=store.db.execute('SELECT receipt FROM operation_origins WHERE operation_table=? AND operation_id=?',(table,oid)).fetchone()
    if raw is None:raise ContractError('Worker origin missing')
    o=decode(raw['receipt'])
    if (o.get('table')!=table or o.get('id')!=oid or o.get('epoch')!=store.epoch or
        o.get('boot_id')!=lifecycle.boot_id() or o.get('ownership')!=profile(store) or
        o.get('anchor_sha256')!=digest(encode(_anchor(_jsonrow(row),table)))):
        raise ContractError('Worker origin, database or authority mismatch')
    from . import implementation_batch as ib, general_verification as gv
    rec=(ib.inspect if table=='implementation_batches' else gv.inspect)(store,oid)
    p=rec['plan']
    if p.get('worker_ownership')!=PROFILE or not p.get('project_review_ref') or not rec['approval_ref']:
        raise ContractError('Worker ownership profile not reviewed')
    keys=TABLES[table][2]
    expected=p['units'] if table=='implementation_batches' else [c['id'] for c in p['contract']['cases']]
    if len(rec['workers'])!=len(expected) or {w[keys] for w in rec['workers']}!=set(expected) or len({w['attempt_id'] for w in rec['workers']})!=len(expected):
        raise ContractError('Worker reservation inventory mismatch')
    return rec,o


def _worker(rec,table,key):
    field=TABLES[table][2]
    matches=[w for w in rec['workers'] if w[field]==key]
    if len(matches)!=1:raise ContractError('Exact worker reservation unavailable')
    return matches[0]


def descriptor(store,table,oid,key):
    rec,o=_parent(store,table,oid);w=_worker(rec,table,key);p=rec['plan']
    steps=[]
    if table=='implementation_batches':
        from .agent import CodexAdapter
        steps=[{'role':'backend','argv_sha256':digest(encode(CodexAdapter().argv(p['backend'],p['prompts'][key])))}]
        budget=p['timeout_seconds']+45
    else:
        from . import general_verification as gv
        case=next(c for c in p['contract']['cases'] if c['id']==key)
        def step(role,raw,files=None):
            steps.append({'role':role,'code_sha256':digest(raw),'case_sha256':digest(encode(case)),
                          'project_snapshot_sha256':digest(encode(files)) if files is not None else None})
        from . import module_diagnostic as md
        if md.enabled(p):steps=md.descriptor_steps(p,key)
        else:
            for fault in [None]+[c['kind'] for c in case['checks']]:step('control-'+(fault or 'positive'),gv.control(case,fault))
            step('candidate',store.artifact(p['candidate_ref'],'general_cli_candidate'),p['project_files'])
            for m in p['mutants']:step('mutant-'+m['id'],bytes.fromhex(m['files'][p['entrypoint']]),m['files'])
        budget=len(steps)*(case['timeout_seconds']+3)+45
    desc={'version':1,'profile':PROFILE,'table':table,'parent_id':oid,'run_id':rec['run_id'],
          'epoch':store.epoch,'store_file_key':list(store.file_key),'origin_sha256':digest(encode(o)),
          'plan_ref':rec['plan_ref'],'approval_ref':rec['approval_ref'],'worker':key,'attempt_id':w['attempt_id'],
          'steps':steps,'wait_seconds':budget}
    return desc,rec,o,w


def _scoped(obs,identity,table):
    if not isinstance(obs,dict) or not isinstance(identity,dict):return False
    if table=='implementation_batches':return ownership.terminal_scoped(obs,identity)
    # Native collector exposes EOF in its transport record, not the agent
    # telemetry envelope. Check the same lifecycle conditions without claiming
    # native observations have an agent authority field.
    if obs.get('launched') is not True:return False
    return ownership.terminal_scoped({**obs,'process_group_id':identity['pgid'],
        'observed_pipe_eof':obs.get('transport',{}).get('observed_pipe_eof'),
        'authority':'execution_observation_only'},identity)


def _result_observations(table,result):
    if table=='implementation_batches':
        return [('backend',result['observation'])] if isinstance(result.get('observation'),dict) else []
    if 'diagnostic_roles' in result:return [(key,r['observation']) for key,r in result['diagnostic_roles'].items()]
    out=[('control-'+key,r['observation']) for key,r in result.get('controls',{}).items()]
    if result.get('candidate') is not None:out.append(('candidate',result['candidate']['observation']))
    out.extend(('mutant-'+key,r['observation']) for key,r in result.get('mutants',{}).items())
    return out


def journal(store,table,oid,key):
    desc,rec,o,w=descriptor(store,table,oid,key);entries=[];prior=None;gid=None;phase=None
    cursor=0;child=None;observations={};terminal=None
    for row in store.db.execute('SELECT seq,payload FROM events WHERE run_id=? AND kind=? ORDER BY seq',(rec['run_id'],EVENT)):
        e=decode(row['payload'])
        if not isinstance(e,dict):raise ContractError('Invalid worker receipt')
        if (e.get('table'),e.get('parent_id'),e.get('worker'))!=(table,oid,key):continue
        fields={'table','parent_id','worker','attempt_id','descriptor_sha256','index','prior_sha256','phase','guardian_identity','step','child_identity','artifact_ref','receipt_sha256'}
        if (set(e)!=fields or e['attempt_id']!=w['attempt_id'] or e['descriptor_sha256']!=digest(encode(desc)) or
            e['index']!=len(entries)+1 or e['prior_sha256']!=prior or
            e['receipt_sha256']!=digest(encode({k:v for k,v in e.items() if k!='receipt_sha256'})) or
            not ownership._valid_identity(e['guardian_identity'],o)):
            raise ContractError('Invalid worker receipt chain')
        if gid is None:gid=e['guardian_identity']
        if e['guardian_identity']!=gid:raise ContractError('Worker guardian identity changed')
        nxt=e['phase'];ref=e['artifact_ref']
        allowed={None:('BOUND',),'BOUND':('RELEASE_AUTHORIZED','UNRELEASED'),
            'RELEASE_AUTHORIZED':('CHILD_BOUND','TERMINAL_UNCERTAIN'),
            'CHILD_BOUND':('CHILD_RELEASE_AUTHORIZED',),
            'CHILD_RELEASE_AUTHORIZED':('CHILD_TERMINAL',),
            'CHILD_TERMINAL':('CHILD_BOUND','TERMINAL_SCOPED','TERMINAL_UNCERTAIN')}
        if nxt not in allowed.get(phase,()):raise ContractError('Invalid worker receipt transition')
        if nxt in ('CHILD_BOUND','CHILD_RELEASE_AUTHORIZED','CHILD_TERMINAL'):
            if cursor>=len(desc['steps']) or e['step']!=desc['steps'][cursor]:raise ContractError('Unexpected worker step')
            if nxt=='CHILD_BOUND':
                child=e['child_identity']
                if not ownership._valid_identity(child,o) or child==gid:raise ContractError('Invalid worker child identity')
            if e['child_identity']!=child:raise ContractError('Worker child identity changed')
            if nxt=='CHILD_TERMINAL':
                obs=decode(store.artifact(ref,'worker_guardian_observation'))
                if table=='general_checks' and (obs.get('code_sha256')!=e['step']['code_sha256'] or obs.get('project_snapshot_sha256')!=e['step']['project_snapshot_sha256'] or ('entrypoint' in e['step'] and obs.get('project_entrypoint')!=e['step']['entrypoint'])):
                    raise ContractError('Worker observation input identity mismatch')
                observations[e['step']['role']]=(obs,child);cursor+=1;child=None
            elif ref is not None:raise ContractError('Unexpected child artifact')
        else:
            if e['step'] is not None or e['child_identity'] is not None:raise ContractError('Unexpected worker step fields')
            if nxt.startswith('TERMINAL_'):
                terminal=decode(store.artifact(ref,'worker_guardian_result'))
                actual=dict(_result_observations(table,terminal))
                matched=actual=={k:v[0] for k,v in observations.items()}
                good=(bool(observations) and matched and all(_scoped(obs,ident,table) for obs,ident in observations.values()) and
                      (terminal.get('state')!='UNCERTAIN' if table=='implementation_batches' else terminal.get('uncertain') is False))
                if (nxt=='TERMINAL_SCOPED')!=good:raise ContractError('Worker terminal receipt disposition mismatch')
                if not matched and nxt=='TERMINAL_SCOPED':raise ContractError('Worker result does not match collected observations')
            elif ref is not None:raise ContractError('Unexpected worker artifact')
        phase=nxt;prior=e['receipt_sha256'];entries.append(e)
    if table=='implementation_batches':
        if observations and w['pid']!=observations['backend'][1]['pid']:raise ContractError('Worker PID contradicts observed child')
        if phase=='UNRELEASED' and w['pid'] is not None:raise ContractError('Unreleased worker has a backend PID')
    if entries and w['state']=='PENDING':raise ContractError('Pending worker has guardian receipts')
    if phase=='UNRELEASED' and w['state'] in ('CAPTURED','COLLECTED'):raise ContractError('Unreleased worker has accepted result')
    return desc,entries,terminal


def _current(store,table,rec):
    from . import implementation_batch as ib, general_verification as gv
    (ib._current if table=='implementation_batches' else gv._current)(store,rec)
    if table=='implementation_batches':
        from .agent import file_identity, config_identity
        backend=rec['plan']['backend']
        if file_identity(backend['executable']['path'])!=backend['executable'] or config_identity()!=backend['config']:
            raise ContractError('Worker backend changed before release')


def _append(store,desc,gid,phase,*,step=None,child=None,artifact=None):
    table,oid,key=desc['table'],desc['parent_id'],desc['worker']
    with store.tx():
        current,entries,_=journal(store,table,oid,key);rec,o=_parent(store,table,oid);w=_worker(rec,table,key)
        if current!=desc or _identity(os.getpid())!=gid or rec['state'] not in ('RUNNING','UNCERTAIN') or w['state'] not in ('LAUNCH_INTENT','RUNNING','UNCERTAIN'):
            raise ContractError('Late or mismatched worker receipt')
        if phase in ('BOUND','RELEASE_AUTHORIZED'):
            if rec['state']!='RUNNING' or w['state']!='LAUNCH_INTENT' or ownership._controller_status(o)!='owner_live':raise ContractError('Worker release stale or client lost')
            _current(store,table,rec)
        if phase=='CHILD_RELEASE_AUTHORIZED':
            # The initial worker release covers only this exact finite schedule.
            # A lost client does not authorize a new worker or a different plan.
            if rec['state']!='RUNNING':raise ContractError('Worker parent no longer running')
            _current(store,table,rec)
        if phase=='CHILD_BOUND':
            stat=lifecycle.process_stat(child['pid'])
            if stat['ppid']!=os.getpid() or _identity(child['pid'])!=child or stat['state'] in ('Z','X','x'):
                raise ContractError('Worker does not own live gated child')
        ref=None
        if artifact is not None:
            ref=store._put('worker_guardian_observation' if phase=='CHILD_TERMINAL' else 'worker_guardian_result',encode(artifact))
        e={'table':table,'parent_id':oid,'worker':key,'attempt_id':desc['attempt_id'],
           'descriptor_sha256':digest(encode(desc)),'index':len(entries)+1,
           'prior_sha256':entries[-1]['receipt_sha256'] if entries else None,'phase':phase,
           'guardian_identity':gid,'step':step,'child_identity':child,'artifact_ref':ref}
        e['receipt_sha256']=digest(encode(e));gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(rec['run_id'],)).fetchone()[0]
        store._event(rec['run_id'],gen,EVENT,e)
        journal(store,table,oid,key)


def entry(fd):
    with socket.socket(fileno=fd) as channel:
        channel.settimeout(GATE_SECONDS);raw=channel.recv(MAX_REQUEST+1)
        if not raw or len(raw)>MAX_REQUEST:raise ContractError('Worker request budget exceeded')
        req=decode(raw)
        if set(req)!={'database','table','parent_id','worker','descriptor_sha256','store_file_key'}:raise ContractError('Invalid worker request')
        path=Path(req['database']);st=path.lstat()
        if not path.is_absolute() or path.is_symlink() or not path.is_file() or [st.st_dev,st.st_ino]!=req['store_file_key']:raise ContractError('Worker database identity changed')
        with Store(path) as store:
            table,oid,key=req['table'],req['parent_id'],req['worker'];desc,rec,o,w=descriptor(store,table,oid,key)
            pid,uid,_=struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if pid!=o['controller']['pid'] or uid!=os.getuid() or digest(encode(desc))!=req['descriptor_sha256']:raise ContractError('Worker peer or descriptor mismatch')
            gid=_identity(os.getpid());_append(store,desc,gid,'BOUND')
            try:token=channel.recv(2)
            except (OSError,TimeoutError):token=b''
            if token!=b'R':_append(store,desc,gid,'UNRELEASED');return
            _append(store,desc,gid,'RELEASE_AUTHORIZED');channel.setblocking(False)
            stop=False;cursor=0;collected=[]
            def cancelled():
                nonlocal stop
                try:
                    token=channel.recv(2)
                    if token==b'C':stop=True
                    elif token:stop=True # unexpected repeated release or message
                except (BlockingIOError,OSError):pass
                return stop
            def observe_step(step,runner):
                nonlocal cursor
                if cursor>=len(desc['steps']) or step!=desc['steps'][cursor]:raise ContractError('Worker execution differs from reviewed step')
                child=None
                def gate(identity):
                    nonlocal child
                    child=identity;_append(store,desc,gid,'CHILD_BOUND',step=step,child=child)
                    _append(store,desc,gid,'CHILD_RELEASE_AUTHORIZED',step=step,child=child)
                obs=runner(gate)
                if child is None:raise ContractError('No qualified child launch observation')
                _append(store,desc,gid,'CHILD_TERMINAL',step=step,child=child,artifact=obs)
                collected.append((obs,child));cursor+=1;return obs
            with tempfile.TemporaryDirectory(prefix='seh-worker-owner-') as td:
                root=Path(td)/'work'
                if table=='implementation_batches':
                    from . import implementation_batch as ib
                    from .agent import supervise,CodexAdapter
                    def supervisor(argv,cwd,**kw):
                        started=kw.pop('started')
                        def run(gate):
                            def bind(ident):started(ident['pid']);gate(ident)
                            return supervise(argv,cwd,started=lambda _:None,gate=bind,**kw)
                        return observe_step({'role':'backend','argv_sha256':digest(encode(argv))},run)
                    result=ib._worker(store.path,oid,key,root,rec['plan'],CodexAdapter(),cancelled,supervisor=supervisor)
                else:
                    from . import general_verification as gv, implementation_batch as ib
                    case=next(c for c in rec['plan']['contract']['cases'] if c['id']==key);root.mkdir(mode=0o700)
                    from . import module_diagnostic as md
                    def collector(where,code,scenario,**kw):
                        files=kw.get('project_files');step={'role':Path(where).name,'code_sha256':digest(code),
                            'case_sha256':digest(encode(scenario)),'project_snapshot_sha256':digest(encode(ib.snapshot(files,nested=any("/" in n for n in files)))) if files is not None else None}
                        if md.enabled(rec['plan']):step['entrypoint']=kw.get('entrypoint')
                        return observe_step(step,lambda gate:gv.observe(where,code,scenario,gate=gate,**kw))
                    code=store.artifact(rec['plan']['candidate_ref'],'general_cli_candidate')
                    result=gv._case(root,case,code,cancelled,project=rec['plan'],collector=collector)
            good=(bool(collected) and all(_scoped(obs,ident,table) for obs,ident in collected) and
                  (result.get('state')!='UNCERTAIN' if table=='implementation_batches' else result.get('uncertain') is False))
            _append(store,desc,gid,'TERMINAL_SCOPED' if good else 'TERMINAL_UNCERTAIN',artifact=result)


def run(dbpath,table,oid,key,cancelled):
    """Only the original client may release a guardian; no attach/replay API."""
    with Store(dbpath) as store:
        desc,rec,o,w=descriptor(store,table,oid,key)
        if w['state']!='LAUNCH_INTENT' or rec['state']!='RUNNING' or o['controller']['pid']!=os.getpid():raise ContractError('Worker reservation not owned')
        if journal(store,table,oid,key)[1]:raise ContractError('Worker already has ownership history')
        a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        with a,b:
            proc=subprocess.Popen([sys.executable,'-I','-c','import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("seh.worker_guardian",run_name="__main__")',str(Path(__file__).resolve().parent.parent),str(b.fileno())],
                pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            b.close();a.settimeout(GATE_SECONDS)
            a.sendall(encode({'database':str(store.path),'table':table,'parent_id':oid,'worker':key,'descriptor_sha256':digest(encode(desc)),'store_file_key':list(store.file_key)}))
            sent=False;stop=False;end=time.monotonic()+desc['wait_seconds']
            while time.monotonic()<end:
                store.db.execute('BEGIN')
                try:_,entries,result=journal(store,table,oid,key)
                finally:store.db.execute('ROLLBACK')
                if entries:
                    if entries[0]['guardian_identity']['pid']!=proc.pid:raise WorkerGuardianError('guardian_child_mismatch')
                    if not sent:
                        stop=bool(cancelled());a.sendall(b'C' if stop else b'R');sent=True
                    elif not stop and cancelled():
                        try:a.sendall(b'C')
                        except OSError:pass
                        stop=True
                if proc.poll() is not None:
                    # Receipt may have committed just after the snapshot.
                    store.db.execute('BEGIN')
                    try:_,entries,result=journal(store,table,oid,key)
                    finally:store.db.execute('ROLLBACK')
                    if proc.returncode!=0 or not entries or entries[-1]['phase'] not in ('TERMINAL_SCOPED','TERMINAL_UNCERTAIN') or entries[0]['guardian_identity']['pid']!=proc.pid:
                        raise WorkerGuardianError('guardian_exit_without_terminal')
                    if entries[-1]['phase']=='TERMINAL_UNCERTAIN':raise WorkerGuardianError('guardian_lifecycle_uncertain')
                    return result
                time.sleep(.04)
            raise WorkerGuardianError('guardian_wait_budget_exceeded')


def assessment(store,table,oid):
    result={'eligible':False,'assessment':'same_boot_unresolved','blocker':'Worker guardian recovery evidence incomplete','workers':[]}
    try:
        rec,o=_parent(store,table,oid)
        result['owner_status']=ownership._controller_status(o)
        if result['owner_status'] not in ('owner_absent_in_matching_proc_scope','owner_terminal'):return result
        if table=='implementation_batches':
            intents=[decode(row['payload']) for row in store.db.execute('SELECT payload FROM events WHERE run_id=? AND kind=?',(rec['run_id'],AGGREGATION))]
            relevant=[e for e in intents if e.get('parent_id')==oid]
            from . import composition_guardian as cg
            receipts=[decode(row['payload']) for row in store.db.execute('SELECT payload FROM events WHERE run_id=? AND kind=?',(rec['run_id'],cg.EVENT))]
            if relevant or any(e.get('batch_id')==oid for e in receipts):
                if rec['plan'].get('composition_ownership')!=cg.PROFILE:
                    result['blocker']='Client Git composition may have been interrupted; separate effects unresolved';return result
                evidence=cg.assessment(store,oid);result['composition']=evidence
                if not evidence['eligible']:
                    result['blocker']='Composition ownership or terminal evidence incomplete';return result
        field=TABLES[table][2]
        for w in rec['workers']:
            key=w[field];_,entries,terminal=journal(store,table,oid,key)
            if not entries:
                result['workers'].append({'worker':key,'phase':'NO_RECEIPT','state':w['state']})
                if w['state'] not in ('PENDING','SKIPPED'):return result
                continue
            phase=entries[-1]['phase'];status=ownership._gate_status(entries[0]['guardian_identity'])
            result['workers'].append({'worker':key,'phase':phase,'guardian_status':status,'receipt_sha256':entries[-1]['receipt_sha256']})
            if phase not in ('TERMINAL_SCOPED','UNRELEASED') or status not in ('unreleased_gate_absent','unreleased_gate_terminal'):return result
            if w['state']=='PENDING':return result
            if w['state'] in ('CAPTURED','COLLECTED'):
                if phase!='TERMINAL_SCOPED' or not w['result_ref']:return result
                if table=='implementation_batches':
                    ordinary=decode(store.artifact(w['result_ref'],'implementation_worker_result'))
                    if ordinary.get('batch_id')!=oid or ordinary.get('attempt_id')!=w['attempt_id'] or ordinary.get('plan_ref')!=rec['plan_ref']:return result
                    ordinary={k:v for k,v in ordinary.items() if k not in ('batch_id','attempt_id','plan_ref')}
                else:
                    ordinary=decode(store.artifact(w['result_ref'],'general_case_observation'))
                    if ordinary.get('job_id')!=oid or ordinary.get('attempt_id')!=w['attempt_id'] or ordinary.get('plan_ref')!=rec['plan_ref']:return result
                    ordinary=ordinary.get('case')
                if ordinary!=terminal:return result
        result.update(eligible=True,assessment='same_boot_scoped_worker_receipts',blocker=None)
    except (ContractError,OSError,ValueError,KeyError,TypeError,IndexError) as exc:result['blocker']='Worker recovery evidence rejected: '+str(exc)
    return result


def require_result(store,table,oid,key,result):
    _,entries,recorded=journal(store,table,oid,key)
    if not entries or entries[-1]['phase']!='TERMINAL_SCOPED' or recorded!=result:
        raise ContractError('Worker guardian terminal result mismatch')


if __name__=='__main__':entry(int(sys.argv[1]))
