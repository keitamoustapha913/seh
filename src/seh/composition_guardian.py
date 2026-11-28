"""Opt-in owner for the bounded, private Git integration recipe.

Only a reviewed, already reserved batch can launch this recipe. The owner
supervises a single trusted recipe child (including its ordinary Git children),
then commits an immutable observation and optional bundle. It never publishes
an implementation result or grants recovery/acceptance authority.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from . import ownership, worker_guardian as wg, implementation_batch as ib
from .contracts import ContractError, decode, digest, encode, LocalBoundary
from .store import Store

PROFILE = 'reviewed-private-composition-guardian-v1'
EVENT = 'composition_guardian_v1'
SECONDS = 180
LAUNCH = 'import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("seh.composition_guardian",run_name="__main__")'


def descriptor(store, bid):
    rec, origin = wg._parent(store, 'implementation_batches', bid)
    p = rec['plan']
    if p.get('composition_ownership') != PROFILE or rec['approval'] != ib._approval(rec, LocalBoundary()):
        raise ContractError('Composition owner requires exact reviewed batch')
    intents = [decode(row['payload']) for row in store.db.execute('SELECT payload FROM events WHERE run_id=? AND kind=?', (rec['run_id'], wg.AGGREGATION))]
    if [x for x in intents if x.get('parent_id') == bid] != [{'parent_id':bid,'plan_ref':rec['plan_ref']}]:
        raise ContractError('Exact composition intent required')
    candidates = {}; refs = {}
    for w in rec['workers']:
        uid = w['unit_id']
        if w['state'] != 'CAPTURED' or not w['result_ref']:
            raise ContractError('Composition requires every captured worker')
        item = decode(store.artifact(w['result_ref'], 'implementation_worker_result'))
        if any(item.get(k) != v for k,v in {'unit_id':uid,'batch_id':bid,'plan_ref':rec['plan_ref'],'attempt_id':w['attempt_id'],'state':'CAPTURED'}.items()):
            raise ContractError('Composition worker receipt mismatch')
        wg.require_result(store, 'implementation_batches', bid, uid, {k:v for k,v in item.items() if k not in ('batch_id','plan_ref','attempt_id')})
        from .project_review import reconcile_scope
        reconcile_scope(p,uid,item)
        candidates[uid] = item['files']; refs[uid] = w['result_ref']
    merged = ib.compose(p['seed'], candidates)
    if merged['conflicts'] or merged['files'] is None:
        raise ContractError('Composition conflict')
    recipe = {'seed':p['seed'],'files':merged['files'],'runtime':p['runtime']}
    desc = {'profile':PROFILE,'batch_id':bid,'run_id':rec['run_id'],'epoch':store.epoch,
            'store_file_key':list(store.file_key),'plan_ref':rec['plan_ref'],'approval_ref':rec['approval_ref'],
            'origin_sha256':digest(encode(origin)),'worker_refs':refs,'recipe_sha256':digest(encode(recipe)), 'timeout_seconds':SECONDS}
    return desc, rec, origin, recipe


def journal(store, bid):
    desc, rec, origin, recipe = descriptor(store,bid)
    entries=[]; guardian=None; child=None; result=None
    for row in store.db.execute('SELECT payload FROM events WHERE run_id=? AND kind=? ORDER BY seq',(rec['run_id'],EVENT)):
        e=decode(row['payload'])
        if e.get('batch_id')!=bid:continue
        fields={'batch_id','descriptor_sha256','index','prior_sha256','phase','guardian_identity','child_identity','result_ref','receipt_sha256'}
        if (set(e)!=fields or e['descriptor_sha256']!=digest(encode(desc)) or e['index']!=len(entries)+1 or
            e['prior_sha256']!=(entries[-1]['receipt_sha256'] if entries else None) or
            e['receipt_sha256']!=digest(encode({k:v for k,v in e.items() if k!='receipt_sha256'})) or
            not ownership._valid_identity(e['guardian_identity'],origin)):
            raise ContractError('Composition receipt chain mismatch')
        if guardian is None:guardian=e['guardian_identity']
        if e['guardian_identity']!=guardian:raise ContractError('Composition owner identity changed')
        last=entries[-1]['phase'] if entries else None
        phase=e['phase']; allowed={None:('BOUND',),'BOUND':('RELEASE_AUTHORIZED','UNRELEASED'),
            'RELEASE_AUTHORIZED':('CHILD_BOUND',),'CHILD_BOUND':('CHILD_RELEASE_AUTHORIZED',),
            'CHILD_RELEASE_AUTHORIZED':('TERMINAL_SCOPED','TERMINAL_UNCERTAIN')}
        if phase not in allowed.get(last,()):raise ContractError('Composition phase mismatch')
        if phase=='CHILD_BOUND':
            child=e['child_identity']
            if not ownership._valid_identity(child,origin) or child==guardian:raise ContractError('Composition child identity invalid')
        if e['child_identity']!=child:raise ContractError('Composition child identity changed')
        if phase.startswith('TERMINAL_'):
            result=decode(store.artifact(e['result_ref'],'composition_guardian_result'))
            if set(result)!={'observation','integration'}:raise ContractError('Invalid composition result')
            obs=result['observation']; scoped=ownership.terminal_scoped(obs,child)
            if scoped!=(phase=='TERMINAL_SCOPED'):raise ContractError('Composition lifecycle mismatch')
            integration=result['integration']
            if integration is not None:
                if not scoped or obs.get('exit_code')!=0 or obs.get('reason') is not None or set(integration)!={'files','conflicts','git','bundle_ref'} or integration['files']!=recipe['files'] or integration['conflicts']!=[]:
                    raise ContractError('Composition result does not reconcile')
                git=integration['git']; raw=store.artifact(integration['bundle_ref'],'implementation_preview_bundle')
                if (set(git)!={'commit','tree','snapshot_sha256','base_commit'} or git['snapshot_sha256']!=digest(encode(recipe['files'])) or not 0<len(raw)<=2_000_000):
                    raise ContractError('Composition bundle identity mismatch')
        elif e['result_ref'] is not None:raise ContractError('Unexpected composition result')
        entries.append(e)
    return desc, entries, result


def _append(store, desc, guardian, phase, child=None, obs=None, output=None):
    bid=desc['batch_id']
    with store.tx():
        current,entries,_=journal(store,bid); _,rec,origin,recipe=descriptor(store,bid)
        if current!=desc or wg._identity(os.getpid())!=guardian or rec['state']!='RUNNING':raise ContractError('Stale composition owner')
        if phase in ('BOUND','RELEASE_AUTHORIZED'):
            if ownership._controller_status(origin)!='owner_live':raise ContractError('Composition client lost before release')
        if phase in ('BOUND','RELEASE_AUTHORIZED','CHILD_RELEASE_AUTHORIZED'):
            ib._current(store,rec)
        if phase=='CHILD_BOUND':
            from . import lifecycle
            if lifecycle.process_stat(child['pid'])['ppid']!=os.getpid() or wg._identity(child['pid'])!=child:raise ContractError('Composition child not owned')
        ref=None
        if obs is not None:
            integration=None
            if output is not None:
                git,raw=output
                integration={'files':recipe['files'],'conflicts':[],'git':git,'bundle_ref':store._put('implementation_preview_bundle',raw)}
            ref=store._put('composition_guardian_result',encode({'observation':obs,'integration':integration}))
        e={'batch_id':bid,'descriptor_sha256':digest(encode(desc)),'index':len(entries)+1,'prior_sha256':entries[-1]['receipt_sha256'] if entries else None,
           'phase':phase,'guardian_identity':guardian,'child_identity':child,'result_ref':ref}
        e['receipt_sha256']=digest(encode(e));ib._event(store,rec['run_id'],EVENT,e)
        journal(store,bid)


def _recipe(path, expected):
    # Fixed trusted recipe; no arbitrary command line or destination is accepted.
    from .trial import runtime_identity
    from .general_verification import read_selected
    root=Path.cwd(); raw=read_selected(root/'recipe.json',3_000_000)
    if path!='recipe.json' or digest(raw)!=expected:raise ContractError('Recipe identity changed')
    recipe=decode(raw)
    if set(recipe)!={'seed','files','runtime'} or runtime_identity()!=recipe['runtime']:raise ContractError('Recipe runtime changed')
    seed=ib.unpack(recipe['seed']); files=ib.unpack(recipe['files'])
    work=root/'candidate';work.mkdir(mode=0o700)
    repo,base=ib._materialize(work,seed)
    git=ib._commit_snapshot(repo,files,'Unverified composed candidate')
    if repo.head(git['commit']+'^')!=base['commit']:raise ContractError('Unexpected integration parent')
    git['base_commit']=base['commit']
    repo.run('update-ref','refs/heads/seh-unverified-preview',git['commit'])
    bundle=root/'preview.bundle';repo.run('bundle','create',str(bundle),'refs/heads/seh-unverified-preview');repo.run('bundle','verify',str(bundle))
    if not 0<bundle.stat().st_size<=2_000_000:raise ContractError('Preview bundle budget exceeded')
    (root/'result.json').write_bytes(encode(git))


def entry(fd):
    from .agent import supervise
    from .general_verification import read_selected
    with socket.socket(fileno=fd) as channel:
        channel.settimeout(wg.GATE_SECONDS); raw=channel.recv(wg.MAX_REQUEST+1)
        if not raw or len(raw)>wg.MAX_REQUEST:raise ContractError('Composition request budget exceeded')
        req=decode(raw)
        if set(req)!={'database','batch_id','descriptor_sha256','store_file_key'}:raise ContractError('Invalid composition request')
        path=Path(req['database']);st=path.lstat()
        if not path.is_absolute() or path.is_symlink() or not path.is_file() or [st.st_dev,st.st_ino]!=req['store_file_key']:raise ContractError('Composition store changed')
        with Store(path) as store:
            desc,rec,origin,recipe=descriptor(store,req['batch_id'])
            pid,uid,_=struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if pid!=origin['controller']['pid'] or uid!=os.getuid() or digest(encode(desc))!=req['descriptor_sha256']:raise ContractError('Composition peer mismatch')
            gid=wg._identity(os.getpid());_append(store,desc,gid,'BOUND')
            try:token=channel.recv(2)
            except (OSError,TimeoutError):token=b''
            if token!=b'R':_append(store,desc,gid,'UNRELEASED');return
            _append(store,desc,gid,'RELEASE_AUTHORIZED');channel.setblocking(False)
            stop=False;child=None
            def cancelled():
                nonlocal stop
                try:
                    token=channel.recv(2)
                    if token:stop=True
                except (BlockingIOError,OSError):pass
                return stop
            def gate(identity):
                nonlocal child
                child=identity;_append(store,desc,gid,'CHILD_BOUND',child);_append(store,desc,gid,'CHILD_RELEASE_AUTHORIZED',child)
            output=None
            with tempfile.TemporaryDirectory(prefix='seh-composition-owner-') as td:
                root=Path(td);(root/'recipe.json').write_bytes(encode(recipe))
                argv=[sys.executable,'-I','-c',LAUNCH,str(Path(__file__).resolve().parent.parent),'recipe','recipe.json',desc['recipe_sha256']]
                obs=supervise(argv,root,timeout_seconds=SECONDS,cancelled=cancelled,started=lambda _:None,event=lambda _:None,gate=gate)
                scoped=ownership.terminal_scoped(obs,child)
                if scoped and obs['exit_code']==0 and obs['reason'] is None:
                    output=(decode(read_selected(root/'result.json',8192)),read_selected(root/'preview.bundle',2_000_000))
            # The trusted recipe and its visible session/group have terminated;
            # private-directory cleanup finished. This is not external closure.
            _append(store,desc,gid,'TERMINAL_SCOPED' if scoped else 'TERMINAL_UNCERTAIN',child,obs,output)


def run(store,bid,cancelled):
    desc,rec,origin,_=descriptor(store,bid)
    if rec['state']!='RUNNING' or origin['controller']['pid']!=os.getpid() or journal(store,bid)[1]:raise ContractError('Composition reservation not owned')
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    with a,b:
        proc=subprocess.Popen([sys.executable,'-I','-c',LAUNCH,str(Path(__file__).resolve().parent.parent),'owner',str(b.fileno())],
            pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        b.close();a.settimeout(wg.GATE_SECONDS)
        a.sendall(encode({'database':str(store.path),'batch_id':bid,'descriptor_sha256':digest(encode(desc)),'store_file_key':list(store.file_key)}))
        sent=False;stop=False;end=time.monotonic()+SECONDS+45
        while time.monotonic()<end:
            store.db.execute('BEGIN')
            try:_,entries,result=journal(store,bid)
            finally:store.db.execute('ROLLBACK')
            if entries:
                if entries[0]['guardian_identity']['pid']!=proc.pid:raise ContractError('Composition guardian child mismatch')
                if not sent:
                    stop=bool(cancelled());a.sendall(b'C' if stop else b'R');sent=True
                elif not stop and cancelled():
                    try:a.sendall(b'C')
                    except OSError:pass
                    stop=True
            if proc.poll() is not None:
                store.db.execute('BEGIN')
                try:_,entries,result=journal(store,bid)
                finally:store.db.execute('ROLLBACK')
                if proc.returncode!=0 or not entries or entries[-1]['phase']!='TERMINAL_SCOPED' or entries[0]['guardian_identity']['pid']!=proc.pid or not result or result['integration'] is None or stop or cancelled():
                    raise ContractError('Composition not accepted; inspect recovery')
                return result['integration']
            time.sleep(.04)
        raise ContractError('Composition guardian wait budget exceeded')


def require_result(store,bid,integration):
    _,entries,result=journal(store,bid)
    if not entries or entries[-1]['phase']!='TERMINAL_SCOPED' or result is None or result['integration']!=integration:
        raise ContractError('Composition terminal receipt mismatch')


def assessment(store,bid):
    _,entries,_=journal(store,bid)
    result={'eligible':False,'phase':entries[-1]['phase'] if entries else 'NO_RECEIPT'}
    if entries:
        result['guardian_status']=ownership._gate_status(entries[0]['guardian_identity'])
        result['receipt_sha256']=entries[-1]['receipt_sha256']
        result['eligible']=result['phase'] in ('UNRELEASED','TERMINAL_SCOPED') and result['guardian_status'] in ('unreleased_gate_absent','unreleased_gate_terminal')
    return result


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='recipe':_recipe(sys.argv[2],sys.argv[3])
    elif len(sys.argv)==3 and sys.argv[1]=='owner':entry(int(sys.argv[2]))
    else:raise SystemExit(2)
