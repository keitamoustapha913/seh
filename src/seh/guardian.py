"""W5C.1 advisory-only persistent-owner pilot (cooperative Linux).

A private inherited Unix socketpair is the one-use launch capability. A
separate process owns the gated backend and writes immutable SQLite receipts.
After client loss it continues only within the already approved supervisor
budget. Recovery is read-only journal observation plus reviewed abandonment;
there is no reconnectable control socket, remote-effect or containment proof.
"""
from contextlib import contextmanager
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from . import ownership, lifecycle
from .contracts import ContractError, decode, digest, encode
from .store import Store

PROFILE='advisory-persistent-guardian-v1'
EVENT='advisory_guardian_v1'
MAX_REQUEST=16384
GATE_SECONDS=8
TERMINAL=('TERMINAL_SCOPED','TERMINAL_UNCERTAIN','UNRELEASED')
NEXT={None:('GUARDIAN_BOUND',),'GUARDIAN_BOUND':('CHILD_BOUND','UNRELEASED'),
      'CHILD_BOUND':('RELEASE_AUTHORIZED','UNRELEASED'),
      'RELEASE_AUTHORIZED':TERMINAL[:2]}


def profile(store):
    return {**ownership.profile(store),'profile':PROFILE,'protocol':1,
            'control':'inherited_unix_seqpacket_v1','gate_seconds':GATE_SECONDS}


def origin(store,oid):
    from .recovery import _row,_anchor,_jsonrow
    row=_row(store,'advisory_jobs',oid)
    rec=store.db.execute('SELECT receipt FROM operation_origins WHERE operation_table=? AND operation_id=?',('advisory_jobs',oid)).fetchone()
    if rec is None:raise ContractError('Guardian origin missing')
    o=decode(rec['receipt'])
    if (o.get('id')!=oid or o.get('table')!='advisory_jobs' or o.get('epoch')!=store.epoch
        or o.get('anchor_sha256')!=digest(encode(_anchor(_jsonrow(row),'advisory_jobs')))
        or o.get('ownership')!=profile(store) or o.get('boot_id')!=lifecycle.boot_id()):
        raise ContractError('Guardian store, authority or namespace mismatch')
    from .advisory import inspect
    plan=inspect(store,oid)['plan']
    if plan.get('ownership_profile')!=PROFILE:raise ContractError('Guardian profile not reviewed')
    return row,o,plan


def _identity(pid):
    return {**lifecycle._identity(lifecycle.process_stat(pid)),'boot_id':lifecycle.boot_id()}


def _key(path):
    st=path.lstat()
    if path.is_symlink():raise ContractError('Guardian path is a symlink')
    return [st.st_dev,st.st_ino]


def descriptor(store,row,o,plan,root):
    from .agent import CodexAdapter
    from .advisory import _read,MAX_ANSWER
    root=Path(root)
    if not root.is_absolute() or root.parent!=store.path.parent.resolve() or not root.name.startswith('seh-advice-'):
        raise ContractError('Guardian workspace not a private advisory directory')
    cwd=root/'workspace'; schema=root/'schema.json'; output=root/'answer.json'
    if not root.is_dir() or not cwd.is_dir() or _read(schema,MAX_ANSWER)!=encode(plan['schema']):
        raise ContractError('Guardian reviewed input mismatch')
    args=CodexAdapter().argv(plan['backend'],plan['prompt']);args[-1:-1]=['--output-schema',str(schema),'--output-last-message',str(output)]
    desc={**ownership._binding(row,o),'protocol':1,'store_file_key':list(store.file_key),
          'root':str(root),'root_key':_key(root),'cwd_key':_key(cwd),
          'argv_sha256':digest(encode(args)),'schema_sha256':digest(encode(plan['schema'])),
          'timeout_seconds':plan['timeout_seconds'],'profile':PROFILE,
          'client_loss':'continue_after_authorized_release_within_supervisor_budget'}
    return desc,args,cwd


def journal(store,row,o,plan):
    """Verify immutable ordered receipt chain; no imports or reconstructed evidence."""
    binding=ownership._binding(row,o); entries=[]; prior=None; gid=None; child=None; desc=None
    for r in store.db.execute('SELECT seq,payload FROM events WHERE run_id=? AND kind=? ORDER BY seq',(row['run_id'],EVENT)):
        e=decode(r['payload'])
        if not isinstance(e,dict) or not isinstance(e.get('operation_id'),str):raise ContractError('Invalid guardian receipt')
        if e['operation_id']!=row['id']:continue
        phase=e.get('phase'); expected=NEXT.get(entries[-1]['record']['phase'] if entries else None,())
        base=set(binding)|{'version','index','prior_sha256','receipt_sha256','phase','guardian_identity','child_identity','descriptor_sha256','observation'}
        if not entries:base|={'descriptor'}
        if (set(e)!=base or phase not in expected or e.get('version')!=1 or e.get('index')!=len(entries)+1
            or e.get('prior_sha256')!=prior or any(e.get(k)!=v for k,v in binding.items())
            or e.get('receipt_sha256')!=digest(encode({k:v for k,v in e.items() if k!='receipt_sha256'}))):
            raise ContractError('Guardian receipt chain invalid')
        if not ownership._valid_identity(e['guardian_identity'],o):raise ContractError('Guardian identity invalid')
        if not entries:
            gid=e['guardian_identity'];desc=e['descriptor']
            expected_desc=set(binding)|{'protocol','store_file_key','root','root_key','cwd_key','argv_sha256','schema_sha256','timeout_seconds','profile','client_loss'}
            if (not isinstance(desc,dict) or set(desc)!=expected_desc or any(desc.get(k)!=v for k,v in binding.items())
                or desc.get('protocol')!=1 or desc.get('profile')!=PROFILE or desc.get('store_file_key')!=list(store.file_key)
                or desc.get('schema_sha256')!=digest(encode(plan['schema'])) or desc.get('timeout_seconds')!=plan['timeout_seconds']
                or desc.get('client_loss')!='continue_after_authorized_release_within_supervisor_budget'):
                raise ContractError('Guardian descriptor invalid')
            from .agent import CodexAdapter
            root=Path(desc['root'])
            args=CodexAdapter().argv(plan['backend'],plan['prompt']);args[-1:-1]=['--output-schema',str(root/'schema.json'),'--output-last-message',str(root/'answer.json')]
            if (not root.is_absolute() or root.parent!=store.path.parent.resolve() or not root.name.startswith('seh-advice-')
                or desc['argv_sha256']!=digest(encode(args)) or any(type(desc[k]) is not list or len(desc[k])!=2 or any(type(x) is not int for x in desc[k]) for k in ('root_key','cwd_key'))):
                raise ContractError('Guardian descriptor path or argv mismatch')
        if gid!=e['guardian_identity'] or e['descriptor_sha256']!=digest(encode(desc)):
            raise ContractError('Guardian receipt identity changed')
        if phase=='CHILD_BOUND':
            child=e['child_identity']
            if not ownership._valid_identity(child,o) or child==gid:raise ContractError('Guardian child identity invalid')
        if e['child_identity']!=child:raise ContractError('Guardian child receipt mismatch')
        if phase in TERMINAL[:2]:
            obs=e['observation']
            if not isinstance(obs,dict) or (phase=='TERMINAL_SCOPED')!=ownership.terminal_scoped(obs,child):
                raise ContractError('Guardian terminal receipt invalid')
        elif e['observation'] is not None:raise ContractError('Unexpected guardian observation')
        prior=e['receipt_sha256'];entries.append({'seq':r['seq'],'record':e})
    if row['pid']!=(child['pid'] if child else None):raise ContractError('Guardian receipt contradicts job PID')
    if row['state']=='RUNNING' and child is None or row['state']=='LAUNCH_INTENT' and child is not None:
        raise ContractError('Guardian receipt contradicts job state')
    return entries


def _append(store,oid,desc,gid,phase,child=None,obs=None):
    with store.tx():
        row,o,plan=origin(store,oid);entries=journal(store,row,o,plan)
        if _identity(os.getpid())!=gid or row['state'] not in ('LAUNCH_INTENT','RUNNING','UNCERTAIN'):
            raise ContractError('Late or unowned guardian receipt')
        prior=entries[-1]['record'] if entries else None
        if phase not in NEXT.get(prior['phase'] if prior else None,()):raise ContractError('Invalid guardian transition')
        if prior and (prior['guardian_identity']!=gid or prior['descriptor_sha256']!=digest(encode(desc))):
            raise ContractError('Guardian identity changed')
        gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(row['run_id'],)).fetchone()[0]
        if phase in ('GUARDIAN_BOUND','CHILD_BOUND','RELEASE_AUTHORIZED'):
            if row['state']=='UNCERTAIN' or gen!=plan['generation'] or ownership._controller_status(o)!='owner_live':
                raise ContractError('Guardian release stale or controller lost')
            from .evidence_context import require_current
            require_current(store,plan)
        if phase=='CHILD_BOUND':
            stat=lifecycle.process_stat(child['pid'])
            if stat['ppid']!=os.getpid() or _identity(child['pid'])!=child or stat['state'] in ('Z','X','x'):
                raise ContractError('Guardian does not own live gated child')
            if store.db.execute("UPDATE advisory_jobs SET state='RUNNING',pid=? WHERE id=? AND state='LAUNCH_INTENT' AND pid IS NULL",(child['pid'],oid)).rowcount!=1:
                raise ContractError('Guardian child reservation rejected')
        elif prior and child!=prior['child_identity']:raise ContractError('Guardian child changed')
        e={**ownership._binding(row,o),'version':1,'index':len(entries)+1,
           'prior_sha256':prior['receipt_sha256'] if prior else None,'phase':phase,
           'guardian_identity':gid,'child_identity':child,'descriptor_sha256':digest(encode(desc)),
           'observation':obs}
        if not prior:e['descriptor']=desc
        e['receipt_sha256']=digest(encode(e));store._event(row['run_id'],gen,EVENT,e)
        # Validate the exact just-written chain before committing.
        row,o,plan=origin(store,oid);journal(store,row,o,plan)


def worker_entry(fd):
    from .agent import supervise,file_identity,config_identity
    with socket.socket(fileno=fd) as channel:
        channel.settimeout(GATE_SECONDS)
        raw=channel.recv(MAX_REQUEST+1)
        if not raw or len(raw)>MAX_REQUEST:raise ContractError('Guardian request budget exceeded')
        req=decode(raw)
        if not isinstance(req,dict) or set(req)!= {'store','operation','root','descriptor_sha256','store_file_key'}:raise ContractError('Invalid guardian request')
        oid=req['operation']
        # Do not allow opening/creating an arbitrary missing state file.
        path=Path(req['store']);
        if not path.is_absolute() or not path.is_file() or _key(path)!=req['store_file_key']:raise ContractError('Guardian database identity changed')
        with Store(path) as store:
            if list(store.file_key)!=req['store_file_key']:raise ContractError('Guardian database identity changed')
            row,o,plan=origin(store,oid)
            pid,uid,_=struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if pid!=o['controller']['pid'] or uid!=os.getuid() or ownership._controller_status(o)!='owner_live':
                raise ContractError('Guardian client peer mismatch')
            desc,args,cwd=descriptor(store,row,o,plan,Path(req['root']))
            if digest(encode(desc))!=req['descriptor_sha256']:raise ContractError('Guardian descriptor mismatch')
            gid=_identity(os.getpid());child=None;released=False;stop=False
            _append(store,oid,desc,gid,'GUARDIAN_BOUND')
            def gate(identity):
                nonlocal child,released
                _append(store,oid,desc,gid,'CHILD_BOUND',identity);child=identity
                if channel.recv(2)!=b'R':raise ContractError('No authorized guardian release')
                if descriptor(store,*origin(store,oid),Path(req['root']))[0]!=desc:
                    raise ContractError('Guardian input changed before release')
                if file_identity(plan['backend']['executable']['path'])!=plan['backend']['executable'] or config_identity()!=plan['backend']['config']:
                    raise ContractError('Guardian backend changed before release')
                _append(store,oid,desc,gid,'RELEASE_AUTHORIZED',child)
                released=True;channel.setblocking(False)
            def cancelled():
                nonlocal stop
                if not released:return False
                try:
                    if channel.recv(2)==b'C':stop=True
                except BlockingIOError:pass
                except OSError:pass
                # A lost client after release does not cancel or replay work.
                return stop
            def event(e):
                from . import activity
                with store.tx():
                    current=store.db.execute('SELECT state,plan_ref FROM advisory_jobs WHERE id=?',(oid,)).fetchone()
                    if current is None or current['state'] not in ('RUNNING','UNCERTAIN') or current['plan_ref']!=row['plan_ref']:
                        raise ContractError('Late guardian activity')
                    activity.append(store,row['run_id'],plan['generation'],oid,e)
            try:
                obs=supervise(args,cwd,timeout_seconds=plan['timeout_seconds'],cancelled=cancelled,
                    started=lambda _:None,event=event,env=os.environ.copy(),gate=gate)
            except Exception:
                if not released:
                    # Only journaled no-release evidence; child status still checked in recovery.
                    _append(store,oid,desc,gid,'UNRELEASED',child)
                    return
                raise
            phase='TERMINAL_SCOPED' if ownership.terminal_scoped(obs,child) else 'TERMINAL_UNCERTAIN'
            _append(store,oid,desc,gid,phase,child,obs)


def _snapshot(store,oid):
    store.db.execute('BEGIN')
    try:
        row,o,plan=origin(store,oid)
        return row,o,plan,journal(store,row,o,plan)
    finally:store.db.execute('ROLLBACK')

def run(store,oid,root,*,env,cancelled,phase_hook,progress=None):
    """Original client only. On disconnect the guardian keeps the approved budget."""
    row,o,plan=origin(store,oid);desc,_,_=descriptor(store,row,o,plan,root)
    with _pair() as (client,peer):
        proc=subprocess.Popen([sys.executable,'-I','-c','import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("seh.guardian",run_name="__main__")',str(Path(__file__).resolve().parent.parent),str(peer.fileno())],pass_fds=(peer.fileno(),),
             stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,env=env)
        peer.close();phase_hook('guardian_spawned')
        req={'store':str(store.path),'operation':oid,'root':str(root),'descriptor_sha256':digest(encode(desc)),'store_file_key':list(store.file_key)}
        client.settimeout(GATE_SECONDS);client.sendall(encode(req))
        seen=0;sent=False;stop_sent=False;end=time.monotonic()+plan['timeout_seconds']+35
        while time.monotonic()<end:
            row,o,plan,entries=_snapshot(store,oid)
            for entry in entries[seen:]:
                e=entry['record'];phase=e['phase']
                if e['guardian_identity']['pid']!=proc.pid or e['descriptor_sha256']!=digest(encode(desc)):
                    raise ContractError('Guardian child or descriptor mismatch')
                phase_hook('guardian_'+phase.lower())
                if progress:
                    try:progress({'kind':'protocol','text':'Guardian: '+phase.lower().replace('_',' ')})
                    except Exception:pass
                if phase=='CHILD_BOUND' and not sent:
                    if cancelled():client.sendall(b'C');stop_sent=True
                    else:client.sendall(b'R');sent=True
                seen+=1
            if sent and not stop_sent and cancelled():
                try:client.sendall(b'C')
                except OSError:pass
                stop_sent=True
            if proc.poll() is not None:
                # A commit may have raced the read immediately above.
                row,o,plan,entries=_snapshot(store,oid)
                if proc.returncode!=0 or not entries or entries[-1]['record']['phase'] not in TERMINAL[:2]:
                    raise ContractError('Guardian exited without execution receipt')
                e=entries[-1]['record'];
                if e['guardian_identity']['pid']!=proc.pid or e['descriptor_sha256']!=digest(encode(desc)):
                    raise ContractError('Guardian terminal identity mismatch')
                if len(entries)>seen:phase_hook('guardian_'+e['phase'].lower())
                phase_hook('guardian_before_result')
                return e['observation'],e['child_identity']
            time.sleep(.05)
        raise ContractError('Guardian wait budget exceeded; inspect durable ownership')


@contextmanager
def _pair():
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    with a,b:yield a,b


def assessment(store,oid):
    result={'eligible':False,'assessment':'same_boot_unresolved','journal':[],
            'owner_status':None,'guardian_status':None,'gate_status':None,
            'blocker':'Same boot: guardian evidence unavailable'}
    try:
        row,o,plan=origin(store,oid);entries=journal(store,row,o,plan);result['journal']=entries
        result['owner_status']=ownership._controller_status(o)
        if not entries:return result
        last=entries[-1]['record'];result['guardian_status']=ownership._gate_status(last['guardian_identity'])
        if result['owner_status'] not in ('owner_terminal','owner_absent_in_matching_proc_scope'):
            result['blocker']='Same boot: original client still live or identity unresolved';return result
        if result['guardian_status'] not in ('unreleased_gate_absent','unreleased_gate_terminal'):
            result['blocker']='Same boot: guardian still owns operation or identity unresolved';return result
        if last['phase']=='UNRELEASED':
            if last['child_identity']:
                result['gate_status']=ownership._gate_status(last['child_identity'])
                if result['gate_status'] not in ('unreleased_gate_absent','unreleased_gate_terminal'):return result
            basis='same_boot_release_not_authorized'
        elif last['phase']=='TERMINAL_SCOPED':basis='same_boot_scoped_terminal_receipt'
        else:
            result['blocker']='Same boot: guardian has no qualified terminal receipt';return result
        if row['result_ref']:
            recorded=decode(store.artifact(decode(row['result_ref']),'advisory_result'))
            if recorded.get('response') is not None or recorded.get('observation') not in (None,last['observation']):
                raise ContractError('Guardian receipt contradicts result')
        result.update(eligible=True,assessment=basis,blocker=None)
    except (ContractError,OSError,ValueError,TypeError,KeyError,IndexError):pass
    return result


if __name__=='__main__':
    try:worker_entry(int(sys.argv[1]))
    except Exception:sys.exit(70)
