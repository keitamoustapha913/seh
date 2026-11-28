"""Reviewed, disposable implementation wave. No production dispatch or promotion.

Workers get separate native Git repositories; the controller captures bytes,
composes nonoverlapping changes, and creates a NEW unverified Git candidate.
Same-user authority and observation are cooperative; no containment is claimed.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import os
import re
import stat
import shutil
import tempfile
import threading
from . import execution_plan as ep, general_compilation as gc
from .agent import CodexAdapter, supervise
from .contracts import ContractError, decode, digest, encode
from .fixture_lab import FixtureRepo
from .store import new_id, now
from .trial import inventory, runtime_identity

MAX_FILES=64
MAX_BYTES=512_000
MAX_PROMPT=90_000
MAX_BATCHES=12
ACTIVE=('RUNNING','UNCERTAIN')
AUTHORITY='cooperative_disposable_implementation_batch_only'
WORKER_UMASK=0o077
NAME=re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}\Z')
DDL='''CREATE TABLE IF NOT EXISTS implementation_batches(
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
 state TEXT NOT NULL CHECK(state IN ('PREPARED','AUTHORIZED','RUNNING','CAPTURED','REJECTED','UNCERTAIN','DISCARDED')),
 plan_ref BLOB NOT NULL, approval_ref BLOB, result_ref BLOB, created TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS implementation_batch_active ON implementation_batches((1)) WHERE state IN ('RUNNING','UNCERTAIN');
CREATE UNIQUE INDEX IF NOT EXISTS implementation_batch_prepared ON implementation_batches(run_id) WHERE state IN ('PREPARED','AUTHORIZED');
CREATE TABLE IF NOT EXISTS implementation_workers(
 batch_id TEXT NOT NULL REFERENCES implementation_batches(id), unit_id TEXT NOT NULL,
 attempt_id TEXT NOT NULL UNIQUE, state TEXT NOT NULL CHECK(state IN ('PENDING','LAUNCH_INTENT','RUNNING','CAPTURED','FAILED','SKIPPED','UNCERTAIN')),
 pid INTEGER, result_ref BLOB, PRIMARY KEY(batch_id,unit_id));'''


def init(store): store.db.executescript(DDL)


def assert_idle(store):
    from .admission import assert_idle as common
    common(store)


def _event(store,rid,kind,payload):
    gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(rid,)).fetchone()[0]
    store._event(rid,gen,kind,payload)


def snapshot(files, *, nested=False):
    """Exact bounded UTF-8 file inventory; nested paths require explicit opt-in."""
    if type(files) is not dict or len(files)>MAX_FILES:raise ContractError('Unsupported project inventory')
    out={};total=0;nodes={}
    for name,raw in files.items():
        if type(name) is not str or type(raw) is not bytes:raise ContractError('Unsupported project file')
        parts=name.split('/')
        if (not nested and len(parts)!=1) or len(parts)>8 or len(name)>512 or any(not NAME.fullmatch(x) for x in parts) or Path(name).suffix not in ('.py','.md','.txt','.json'):
            raise ContractError('Unsupported project file; bounded .py/.md/.txt/.json paths only')
        if nested:
            if parts[0].casefold() in ('home','tmp') or any(x.casefold() in ('.git','__pycache__') for x in parts):raise ContractError('Reserved project path')
            for i in range(1,len(parts)+1):
                path='/'.join(parts[:i]);key=path.casefold();kind='file' if i==len(parts) else 'dir'
                if key in nodes and nodes[key]!=(path,kind):raise ContractError('Conflicting or case-folded project path')
                nodes[key]=(path,kind)
            if len(nodes)>MAX_FILES*8:raise ContractError('Directory inventory exceeds budget')
        total+=len(raw)
        if total>MAX_BYTES:raise ContractError('Project snapshot exceeds byte budget')
        try:raw.decode('utf-8')
        except UnicodeError as e:raise ContractError('Project files must be UTF-8') from e
        out[name]=raw.hex()
    return dict(sorted(out.items()))


def unpack(records):
    try: files={k:bytes.fromhex(v) for k,v in records.items()}
    except (AttributeError,TypeError,ValueError) as e:raise ContractError('Invalid snapshot bytes') from e
    if snapshot(files,nested=any("/" in n for n in files))!=records:raise ContractError('Noncanonical snapshot')
    return files


def read_seed(path):
    from .general_verification import read_selected
    p=Path(path).expanduser()
    if p.is_symlink() or not p.is_dir():raise ContractError('Select a regular flat seed directory, not a repository')
    entries=sorted(p.iterdir()); files={}
    if len(entries)>MAX_FILES:raise ContractError('Too many seed files')
    total=0
    for f in entries:
        # Never silently exclude directories, metadata or unsupported files.
        if not NAME.fullmatch(f.name) or f.suffix not in ('.py','.md','.txt','.json') or not stat.S_ISREG(f.lstat().st_mode) or f.lstat().st_mode&0o111:
            raise ContractError('Unsupported seed entry: '+f.name)
        files[f.name]=read_selected(f,MAX_BYTES-total);total+=len(files[f.name])
    return unpack(snapshot(files))


def _committed_bytes_match(repo,commit,files):
    if not files:
        return True
    requests=b''.join(f'{commit}:{name}\n'.encode() for name in files)
    output=repo.run('cat-file','--batch=%(objecttype) %(objectsize)',input_bytes=requests).stdout
    offset=0
    for raw in files.values():
        header=f'blob {len(raw)}\n'.encode()
        if not output.startswith(header,offset):
            return False
        start=offset+len(header)
        end=start+len(raw)
        if output[start:end]!=raw or output[end:end+1]!=b'\n':
            return False
        offset=end+1
    return offset==len(output)


def _commit_snapshot(repo,files,message):
    for path in repo.repo.iterdir():
        if path.name!='.git':
            if path.is_dir() and not path.is_symlink():shutil.rmtree(path)
            else:path.unlink()
    for name,raw in files.items():
        target=repo.repo/name;target.parent.mkdir(parents=True,exist_ok=True)
        # These are newly created private seed/composition files, never a
        # captured candidate. Do not inherit a group-writable caller umask.
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            os.fchmod(stream.fileno(),0o600);stream.write(raw)
    # The private Git environment excludes caller Git routing, hooks and config.
    repo.run('add','-A');repo.run('commit','--allow-empty','-qm',message)
    head, tree = repo.run('show', '--no-patch', '--no-show-signature', '--format=%H%n%T', 'HEAD').stdout.decode('ascii').splitlines()
    names=repo.run('ls-tree','-r','--name-only','-z',head).stdout.rstrip(b'\0').split(b'\0')
    if set(names if names!=[b''] else [])!={k.encode() for k in files} or not _committed_bytes_match(repo,head,files):
        raise ContractError('Git snapshot differs from captured bytes')
    return {'commit':head,'tree':tree,'snapshot_sha256':digest(encode(snapshot(files,nested=any("/" in n for n in files))))}


def _materialize(root,files):
    repo=FixtureRepo(root)
    return repo,_commit_snapshot(repo,files,'Exact seed snapshot')


def _prompt(packet,unit,seed):
    # Candidate-only authorization is outside this packet. Preserve original
    # semantics verbatim and explicitly separate the requested ownership scope.
    payload=packet['payload']['context']['payload']
    fields={k:v for k,v in payload.items() if k not in ('dispatch_authorized','limitations')}
    body={'unit':unit,'context':fields,'context_sha256':packet['sha256'],'seed_sha256':digest(encode(seed))}
    text=('Implement ONLY the owning obligations of this unit in the disposable Git project. '
          'Respect all original source text, governing constraints and shared interfaces. '
          'Other units may be implemented concurrently; avoid duplicating their work. '
          'Use ordinary engineering discretion within those obligations. Do not deploy, push, change authority records, '
          'or access unrelated resources. This is an operator-authorized diagnostic, not production acceptance. '
          'Leave your changes in the working directory. No completion statement is verification.\n'
          'EXACT UNIT CONTRACT (JSON):\n'+encode(body).decode())
    if len(text.encode())>MAX_PROMPT:raise ContractError('Mandatory unit prompt exceeds budget; no truncation')
    return text


def inspect(store,bid):
    row=store.db.execute('SELECT * FROM implementation_batches WHERE id=?',(bid,)).fetchone()
    if row is None:raise ContractError('Unknown implementation batch')
    rec={k:row[k] for k in ('id','run_id','state','created')}
    for kind in ('plan','approval','result'):
        ref=decode(row[kind+'_ref']) if row[kind+'_ref'] else None
        rec[kind+'_ref']=ref;rec[kind]=decode(store.artifact(ref,'implementation_batch_'+kind)) if ref else None
    rec['workers']=[{**dict(w),'result_ref':decode(w['result_ref']) if w['result_ref'] else None} for w in store.db.execute('SELECT * FROM implementation_workers WHERE batch_id=? ORDER BY unit_id',(bid,))]
    rec['production_acceptance']='NOT_EVALUATED';return rec


def latest(store,rid):
    row=store.db.execute('SELECT id FROM implementation_batches WHERE run_id=? ORDER BY rowid DESC LIMIT 1',(rid,)).fetchone()
    return inspect(store,row['id']) if row else None


def bound_worker_result(store, batch, worker):
    """Read a recorded worker result with its exact batch and attempt binding."""
    if batch['plan'].get('worker_receipt_version') != 1 or not worker['result_ref']:
        raise ContractError('Exact implementation worker result unavailable')
    result = decode(store.artifact(worker['result_ref'], 'implementation_worker_result'))
    expected = {'batch_id': batch['id'], 'plan_ref': batch['plan_ref'], 'attempt_id': worker['attempt_id'],
                'unit_id': worker['unit_id'], 'state': worker['state']}
    if not isinstance(result, dict) or any(result.get(key) != value for key, value in expected.items()):
        raise ContractError('Implementation worker receipt mismatch')
    return result


def _assert_controller_composition_current(store, bid, boundary, authorization, merged):
    """Fence legacy in-process composition against current reviewed authority."""
    with store.tx():
        rec=inspect(store,bid);p=_current(store,rec,allow_observation_generation=True)
        if (rec['state']!='RUNNING' or rec['approval']!=_approval(rec,boundary) or
                rec['approval']!=authorization['approval'] or rec['approval_ref']!=authorization['approval_ref'] or
                rec['approval_ref'] is None or len(rec['workers'])!=len(p['units']) or
                any(w['state']!='CAPTURED' for w in rec['workers'])):
            raise ContractError('Current authorized captured workers required for composition')
        captured={}
        for worker in rec['workers']:
            captured[worker['unit_id']]=bound_worker_result(store,rec,worker)['files']
        durable_merge=compose(p['seed'],captured)
        if durable_merge!=merged or durable_merge['files'] is None:
            raise ContractError('Controller composition differs from durable worker receipts')


def challenge(rec):return 'IMPLEMENT '+rec['plan_ref']['sha256']


def _inputs(store,rid,seed,project_review_ref=None,checkpoint_ref=None,*,successor_id=None):
    in_snapshot = store.db.in_transaction
    if in_snapshot:
        rec, review = ep._latest_with_review(store, rid)
    else:
        rec, review = ep.latest(store, rid), gc.latest(store, rid)
    if not rec or not rec['current'] or not review or not review['acknowledgement_ref']:
        raise ContractError('Current plan and exact candidate review acknowledgement required')
    plan=rec['plan'];selected=ep.reconcile_initial_schedule(plan)['eligible_now']
    units={u['id']:u for u in plan['units']};completed=[];scoped={}
    from . import project_review as pr
    if project_review_ref is not None or pr.latest_ref(store,rid) is not None:
        policy=pr.current(store,rid,project_review_ref)
        layout=policy.get('continuation')
        if layout:
            from . import verified_checkpoint as vc
            if checkpoint_ref is not None:
                receipt,base=vc.require(store,rid,project_review_ref,checkpoint_ref,fresh=True,successor_id=successor_id)
                if seed!=base:raise ContractError('Successor seed differs from verified checkpoint')
                completed=receipt['verified_units'];selected=receipt['successor_units']
                if selected!=ep.ready_batch(plan,checkpointed=completed)['eligible_now']:raise ContractError('Successor scheduling changed')
                scoped.update(wave_index=1,completed_units=completed,checkpoint_ref=checkpoint_ref)
            else:
                if vc.latest_ref(store,rid,project_review_ref) is not None:raise ContractError('Verified checkpoint must be selected for successor; no first-wave replay')
                if seed!=policy['seed']:raise ContractError('Seed differs from exact reviewed project')
                scoped.update(wave_index=0,completed_units=[],checkpoint_ref=None)
        elif checkpoint_ref is not None:raise ContractError('Checkpoint requires reviewed continuation profile')
        elif seed!=policy['seed']:raise ContractError('Seed differs from exact reviewed project')
        scoped.update(project_review_ref=project_review_ref,project_scope=policy['allowed'],protected_paths=policy['protected'])
    elif checkpoint_ref is not None:raise ContractError('Checkpoint requires reviewed project')
    if not selected:raise ContractError('No units ready for a disposable implementation wave')
    prompts = {}
    for uid in selected:
        unit = units[uid]
        if in_snapshot:
            context = ep._unit_context(store, rid, rec, uid, review=review)
        else:
            context = ep.unit_context(store, rid, uid)
        prompts[uid] = _prompt(context, unit, seed)
    if project_review_ref is not None:
        for uid in selected:
            prompts[uid]='REVIEWED FILE SCOPE (only these changes permitted): '+encode(policy['allowed'][uid]).decode()+'\n'+prompts[uid]
            if len(prompts[uid].encode())>MAX_PROMPT:raise ContractError('Scoped prompt exceeds budget')
    gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(rid,)).fetchone()[0]
    return {**scoped,'execution_plan_ref':rec['plan_ref'],'review_ref':review['package_ref'],'acknowledgement_ref':review['acknowledgement_ref'],
            'generation':gen,'units':selected,'pending_units':sorted(set(units)-set(selected)-set(completed)),
            'prompts':prompts,'seed':seed,'max_workers':plan['max_workers']}


def prepare(store,rid,files,boundary,profile='configured',*,adapter=None,project_review_ref=None,worker_ownership=None,checkpoint_ref=None,composition_ownership=None):
    from .semantic_analysis import _all_idle
    from . import worker_guardian as wg
    if worker_ownership is not None and (worker_ownership!=wg.PROFILE or not project_review_ref):raise ContractError("Worker guardian requires reviewed project profile")
    from . import composition_guardian as cg
    if composition_ownership is not None and (composition_ownership!=cg.PROFILE or worker_ownership!=wg.PROFILE):raise ContractError("Composition guardian requires reviewed worker ownership")
    gc._local(boundary);adapter=adapter or CodexAdapter()
    from . import project_review as pr
    nested=bool(project_review_ref and pr.current(store,rid,project_review_ref)['profile']==pr.NESTED_PROFILE)
    seed=snapshot(files,nested=nested)
    # Local source and readiness checks before backend probes.
    with store.tx():_all_idle(store);inputs=_inputs(store,rid,seed,project_review_ref,checkpoint_ref)
    if "wave_index" in inputs and worker_ownership!=wg.PROFILE:raise ContractError("Continuation requires guarded worker profile")
    backend=adapter.probe(profile);runtime=runtime_identity()
    with store.tx():
        _all_idle(store)
        if _inputs(store,rid,seed,project_review_ref,checkpoint_ref)!=inputs:raise ContractError('Plan changed during backend probe')
        if store.db.execute('SELECT count(*) FROM implementation_batches WHERE run_id=?',(rid,)).fetchone()[0]>=MAX_BATCHES:raise ContractError('Batch preparation budget exhausted')
        if store.db.execute("SELECT 1 FROM implementation_batches WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED')",(rid,)).fetchone():raise ContractError('Resolve previous unlaunched batch')
        bid=new_id('BAT');p={**inputs,'batch_id':bid,'run_id':rid,'backend':backend,'runtime':runtime,'authority':AUTHORITY,'timeout_seconds':180,'worker_receipt_version':1,'worker_umask':'0077',
            'limitations':['Candidate acknowledgement is not semantic approval. Only current reviewed ready units; checkpoints do not authorize execution.', 'Native workers can access host data and tools; disposable directories are not containment.', 'Bounded reviewed UTF-8 project profile; only disjoint or identical whole-file changes composed.', 'All integrated candidates are unverified; no production promotion or acceptance.']}
        if worker_ownership is not None:p['worker_ownership']=worker_ownership
        if composition_ownership is not None:p['composition_ownership']=composition_ownership
        ref=store._put('implementation_batch_plan',encode(p));store.db.execute('INSERT INTO implementation_batches VALUES(?,?,?,?,?,?,?)',(bid,rid,'PREPARED',encode(ref),None,None,now()))
        for uid in p['units']:store.db.execute('INSERT INTO implementation_workers VALUES(?,?,?,?,?,?)',(bid,uid,new_id('ATT'),'PENDING',None,None))
        _event(store,rid,'implementation_batch_prepared',{'batch_id':bid,'plan_ref':ref})
    return inspect(store,bid)


def _current(store,rec,*,allow_observation_generation=False):
    p=rec['plan']
    if p.get('worker_umask')!='0077':raise ContractError('Unsupported implementation worker file-creation mask')
    if p.get('composition_ownership') is not None:
        from . import composition_guardian as cg, worker_guardian as wg
        if p['composition_ownership']!=cg.PROFILE or p.get('worker_ownership')!=wg.PROFILE:raise ContractError('Invalid composition profile')
    inputs=_inputs(store,rec['run_id'],p['seed'],p.get('project_review_ref'),p.get('checkpoint_ref'),successor_id=rec['id'])
    if 'wave_index' in inputs:
        from .worker_guardian import PROFILE
        if p.get('worker_ownership')!=PROFILE:raise ContractError('Continuation requires guarded worker profile')
    if allow_observation_generation:
        # Read-only reports can advance the run counter during a live batch;
        # derived context receipts change with it. Keep the approved prompts and
        # counter while still comparing all immutable plan/review/scope inputs.
        inputs={**inputs,'generation':p.get('generation'),'prompts':p.get('prompts')}
    if p['batch_id']!=rec['id'] or p['run_id']!=rec['run_id'] or any(p[k]!=v for k,v in inputs.items()) or p['runtime']!=runtime_identity():raise ContractError('Stale implementation batch or runtime')
    unpack(p['seed']);return p


def _approval(rec,boundary):return {'batch_id':rec['id'],'plan_ref':rec['plan_ref'],'actor':boundary.actor,'authority':AUTHORITY}


def authorize(store,bid,boundary,*,reviewed_plan_ref,confirmation):
    from .semantic_analysis import _all_idle
    gc._local(boundary)
    with store.tx():
        _all_idle(store);rec=inspect(store,bid);_current(store,rec)
        if rec['state']!='PREPARED' or rec['plan_ref']!=reviewed_plan_ref or confirmation!=challenge(rec):raise ContractError('Exact implementation batch approval required')
        ref=store._put('implementation_batch_approval',encode(_approval(rec,boundary)))
        store.db.execute("UPDATE implementation_batches SET state='AUTHORIZED',approval_ref=? WHERE id=?",(encode(ref),bid));_event(store,rec['run_id'],'implementation_batch_authorized',{'batch_id':bid,'approval_ref':ref})
    return inspect(store,bid)


def discard(store,bid,boundary):
    gc._local(boundary)
    with store.tx():
        r=inspect(store,bid)
        if r['state'] not in ('PREPARED','AUTHORIZED'):raise ContractError('Only unlaunched batches can be discarded')
        store.db.execute("UPDATE implementation_batches SET state='DISCARDED' WHERE id=?",(bid,));_event(store,r['run_id'],'implementation_batch_discarded',{'batch_id':bid})


def compose(seed,candidates):
    """Conservative three-way composition on whole files; never infer equivalence."""
    base=unpack(seed);changes={};conflicts=[]
    for uid,records in sorted(candidates.items()):
        candidate=unpack(records)
        for name in sorted(set(base)|set(candidate)):
            old,new=base.get(name),candidate.get(name)
            if old==new:continue
            if name in changes and changes[name][0]!=new:
                conflicts.append({'path':name,'units':[changes[name][1],uid]})
            else:changes[name]=(new,uid)
    if conflicts:return {'conflicts':conflicts,'files':None}
    result=dict(base)
    for name,(value,_) in changes.items():
        if value is None:result.pop(name,None)
        else:result[name]=value
    return {'conflicts':[],'files':snapshot(result,nested=any('/' in n for n in result))}


def _worker(dbpath,bid,uid,root,p,adapter,cancelled,*,supervisor=None,authorization=None):
    from .store import Store
    with Store(dbpath) as store:
        # A durable intent precedes this worker's process creation.
        def started(pid):
            with store.tx():
                cur=store.db.execute("UPDATE implementation_workers SET state='RUNNING',pid=? WHERE batch_id=? AND unit_id=? AND state='LAUNCH_INTENT'",(pid,bid,uid))
                if cur.rowcount!=1:raise ContractError('Stale worker launch receipt')
                _event(store,p['run_id'],'implementation_worker_started',{'batch_id':bid,'unit_id':uid,'pid':pid})
        def release(identity):
            from .agent import config_identity, file_identity
            with store.tx():
                rec=inspect(store,bid);current=_current(store,rec,allow_observation_generation=True)
                if not isinstance(authorization,dict):raise ContractError('Worker release authorization unavailable')
                approved=authorization.get('approval')
                expected={'batch_id':rec['id'],'plan_ref':rec['plan_ref'],
                    'actor':approved.get('actor') if isinstance(approved,dict) else None,'authority':AUTHORITY}
                if (rec['state']!='RUNNING' or rec['approval']!=authorization.get('approval') or
                        rec['approval_ref']!=authorization.get('approval_ref') or rec['approval']!=expected or
                        current!=p):raise ContractError('Implementation authority changed before worker release')
                backend=p['backend'];executable=backend['executable']
                if file_identity(executable['path'])!=executable or config_identity()!=backend['config']:
                    raise ContractError('Backend identity changed before worker release')
                started_in_transaction(identity['pid'])
        def started_in_transaction(pid):
            cur=store.db.execute("UPDATE implementation_workers SET state='RUNNING',pid=? WHERE batch_id=? AND unit_id=? AND state='LAUNCH_INTENT'",(pid,bid,uid))
            if cur.rowcount!=1:raise ContractError('Stale worker launch receipt')
            _event(store,p['run_id'],'implementation_worker_started',{'batch_id':bid,'unit_id':uid,'pid':pid})
        if cancelled():return {'unit_id':uid,'state':'FAILED','reason':'cancelled_before_materialization','files':None}
        root.mkdir(mode=0o700);repo,base=_materialize(root,unpack(p['seed']))
        if cancelled():return {'unit_id':uid,'state':'FAILED','reason':'cancelled_before_dispatch','files':None}
        if p.get('project_review_ref'):
            from . import project_review as pr
            policy=pr.current(store,p['run_id'],p['project_review_ref'])
            capture=pr.capture_nested if policy['profile']==pr.NESTED_PROFILE else pr.capture_flat
            before,before_modes=capture(repo.repo,git=True)
            if before!=p['seed']:raise ContractError('Materialized seed differs from reviewed project')
            pr.current(store,p['run_id'],p['project_review_ref'])
        # Keep ordinary host configuration except Git routing variables.
        env={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
        if supervisor is None:
            observed=supervise(adapter.argv(p['backend'],p['prompts'][uid]),repo.repo,timeout_seconds=p['timeout_seconds'],cancelled=cancelled,started=started,event=lambda _:None,env=env,gate=release,umask=WORKER_UMASK)
        else:
            observed=supervisor(adapter.argv(p['backend'],p['prompts'][uid]),repo.repo,timeout_seconds=p['timeout_seconds'],cancelled=cancelled,started=started,event=lambda _:None,env=env,umask=WORKER_UMASK)
        result={'unit_id':uid,'base':base,'observation':observed,'files':None,'state':'UNCERTAIN' if observed['quiescence']=='uncertain' else 'FAILED'}
        if result['state']=='UNCERTAIN' or observed['reason'] or observed['exit_code']!=0 or not observed['telemetry']['terminal_success']:return result
        try:
            if not p.get('project_review_ref') and any(x.name!='.git' and (x.is_symlink() or not x.is_file()) for x in repo.repo.iterdir()):raise ContractError('Non-flat candidate inventory')
            if p.get('project_review_ref'):
                files,modes=capture(repo.repo,git=True)
                if capture(repo.repo,git=True)!=(files,modes):raise ContractError('Scoped candidate changed during capture')
                result['scope_observation']={'changes':pr.check_scope(p['seed'],files,p['project_scope'][uid]),'before_modes':before_modes,'after_modes':modes}
                pr.reconcile_scope(p,uid,{**result,'files':files})
            else:
                rows=inventory(repo.repo,content=True)
                if inventory(repo.repo,content=True)!=rows:raise ContractError('Candidate changed between captures')
                if any(r['mode']&0o111 for r in rows):raise ContractError('Executable mode unsupported in batch snapshot')
                files=snapshot({r['path']:bytes.fromhex(r['content_hex']) for r in rows})
            if files==p['seed']:raise ContractError('No candidate change captured; no checkpoint inferred')
        except (ContractError,OSError) as e:result['capture_error']=str(e);return result
        result.update(state='CAPTURED',files=files);return result


def run(store,bid,boundary,*,adapter=None,cancelled=lambda:False,after_intent=lambda:None):
    from .semantic_analysis import _all_idle
    gc._local(boundary);adapter=adapter or CodexAdapter();initial=inspect(store,bid)
    _all_idle(store)
    cap=adapter.probe(initial['plan']['backend']['profile'])
    with store.tx():
        _all_idle(store);rec=inspect(store,bid);p=_current(store,rec)
        if rec['state']!='AUTHORIZED' or rec['approval']!=_approval(rec,boundary) or p['backend']!=cap:raise ContractError('Current authorized batch and backend required')
        store.db.execute("UPDATE implementation_batches SET state='RUNNING' WHERE id=?",(bid,))
        from .recovery import record_origin
        from . import worker_guardian as wg
        guarded=p.get('worker_ownership')==wg.PROFILE
        record_origin(store,'implementation_batches',bid,ownership=wg.profile(store) if guarded else None)
        _event(store,p['run_id'],'implementation_batch_intent',{'batch_id':bid,'plan_ref':rec['plan_ref'],'approval_ref':rec['approval_ref']})
    results={};stop=threading.Event();merged=None
    try:
        after_intent()
        with tempfile.TemporaryDirectory(prefix='seh-implementation-wave-') as td, ThreadPoolExecutor(max_workers=p['max_workers']) as pool:
            root=Path(td);futures={}
            for i,uid in enumerate(p['units']):
                if cancelled() or stop.is_set():break
                with store.tx():
                    cur=store.db.execute("UPDATE implementation_workers SET state='LAUNCH_INTENT' WHERE batch_id=? AND unit_id=? AND state='PENDING'",(bid,uid))
                    if cur.rowcount!=1:raise ContractError('Stale implementation worker reservation')
                    _event(store,p['run_id'],'implementation_worker_intent',{'batch_id':bid,'unit_id':uid})
                future=pool.submit(wg.run,store.path,'implementation_batches',bid,uid,lambda:stop.is_set() or cancelled()) if guarded else pool.submit(_worker,store.path,bid,uid,root/str(i),p,adapter,lambda:stop.is_set() or cancelled(),authorization={'approval_ref':rec['approval_ref'],'approval':rec['approval']})
                futures[future]=uid
            for f in as_completed(futures):
                uid=futures[f]
                try:r=f.result()
                except Exception as e:
                    guardian_error=isinstance(e,wg.WorkerGuardianError)
                    code=getattr(e,'code',None) if guardian_error else None
                    known=type(code) is str and code in wg.WorkerGuardianError.MESSAGES
                    r={'unit_id':uid,'state':'UNCERTAIN','error':'ContractError' if guardian_error else type(e).__name__,
                       'error_code':code if known else 'unknown_worker_exception','files':None}
                if r['state']=='UNCERTAIN':stop.set()
                results[uid]=r
                with store.tx():
                    if guarded and r['state']!='UNCERTAIN':wg.require_result(store,'implementation_batches',bid,uid,r)
                    attempt=store.db.execute('SELECT attempt_id FROM implementation_workers WHERE batch_id=? AND unit_id=?',(bid,uid)).fetchone()
                    if not attempt:raise ContractError('Worker reservation missing')
                    r={**r,'batch_id':bid,'plan_ref':rec['plan_ref'],'attempt_id':attempt['attempt_id']}
                    ref=store._put('implementation_worker_result',encode(r))
                    cur=store.db.execute("UPDATE implementation_workers SET state=?,result_ref=? WHERE batch_id=? AND unit_id=? AND state IN ('LAUNCH_INTENT','RUNNING')",(r['state'],encode(ref),bid,uid))
                    if cur.rowcount!=1:raise ContractError('Stale implementation worker result')
                    _event(store,p['run_id'],'implementation_worker_result',{'batch_id':bid,'unit_id':uid,'result_ref':ref,'state':r['state']})
            if not cancelled() and set(results)==set(p['units']) and all(r['state']=='CAPTURED' for r in results.values()):
                merged=compose(p['seed'],{u:r['files'] for u,r in results.items()})
                if merged['files'] is not None:
                    if guarded:
                        with store.tx():_event(store,p['run_id'],wg.AGGREGATION,{'parent_id':bid,'plan_ref':rec['plan_ref']})
                    if p.get('composition_ownership'):
                        from . import composition_guardian as cg
                        merged=cg.run(store,bid,cancelled)
                    else:
                        _assert_controller_composition_current(store,bid,boundary,
                            {'approval_ref':rec['approval_ref'],'approval':rec['approval']},merged)
                        path=root/'controller-candidate';path.mkdir(mode=0o700)
                        controller,base=_materialize(path,unpack(p['seed']))
                        merged['git']=_commit_snapshot(controller,unpack(merged['files']),'Unverified composed candidate')
                        if controller.head(merged['git']['commit']+'^')!=base['commit']:raise ContractError('Unexpected integration parent')
                        merged['git']['base_commit']=base['commit']
                        controller.run('update-ref','refs/heads/seh-unverified-preview',merged['git']['commit'])
                        bundle=path/'preview.bundle'
                        controller.run('bundle','create',str(bundle),'refs/heads/seh-unverified-preview')
                        controller.run('bundle','verify',str(bundle))
                        raw=bundle.read_bytes()
                        if len(raw)>2_000_000:raise ContractError('Preview Git bundle exceeds budget')
                        with store.tx():merged['bundle_ref']=store._put('implementation_preview_bundle',raw)
        uncertain=any(r['state']=='UNCERTAIN' for r in results.values())
        state='UNCERTAIN' if uncertain else 'CAPTURED' if merged is not None and merged['files'] is not None else 'REJECTED'
        result={'batch_id':bid,'plan_ref':rec['plan_ref'],'worker_states':{u:r['state'] for u,r in results.items()},'integration':merged,
                'pending_units':p['pending_units'],'all_obligations_verification':'NOT_EVALUATED','promotion':'NOT_AUTHORIZED','production_acceptance':'NOT_EVALUATED'}
        with store.tx():
            if state=='CAPTURED' and p.get('composition_ownership') and cancelled():raise ContractError('Composition publication cancelled; inspect recovery')
            current=inspect(store,bid)
            if current['state']!='RUNNING' or current['plan_ref']!=rec['plan_ref'] or current['approval_ref']!=rec['approval_ref']:
                raise ContractError('Late or conflicting implementation result')
            # An explicitly recorded read-only report may advance the run generation
            # during a batch. Reconcile immutable input identities, not that counter.
            if p.get('project_review_ref'):
                from . import project_review as pr
                pr.current(store,rec['run_id'],p['project_review_ref'])
            latest_plan=ep.latest(store,rec['run_id']);latest_review=gc.latest(store,rec['run_id'])
            if not latest_plan or not latest_plan['current'] or latest_plan['plan_ref']!=p['execution_plan_ref'] or not latest_review or latest_review['package_ref']!=p['review_ref'] or latest_review['acknowledgement_ref']!=p['acknowledgement_ref'] or p['runtime']!=runtime_identity():
                raise ContractError('Implementation inputs changed before terminal capture')
            store.db.execute("UPDATE implementation_workers SET state='SKIPPED' WHERE batch_id=? AND state='PENDING'",(bid,))
            ref=store._put('implementation_batch_result',encode(result))
            cur=store.db.execute("UPDATE implementation_batches SET state=?,result_ref=? WHERE id=? AND state='RUNNING'",(state,encode(ref),bid))
            if cur.rowcount!=1:raise ContractError('Stale implementation result')
            if state=='CAPTURED' and p.get('worker_receipt_version')==1:
                from .general_assurance import reconcile_batch
                reconcile_batch(store,inspect(store,bid))
            _event(store,p['run_id'],'implementation_batch_result',{'batch_id':bid,'state':state,'result_ref':ref})
    except BaseException:
        # A crash can leave RUNNING durably recorded. No automatic replay or PID signalling.
        with store.tx():
            store.db.execute("UPDATE implementation_batches SET state='UNCERTAIN' WHERE id=? AND state='RUNNING'",(bid,))
            store.db.execute("UPDATE implementation_workers SET state='UNCERTAIN' WHERE batch_id=? AND state IN ('LAUNCH_INTENT','RUNNING')",(bid,))
        raise
    return inspect(store,bid)


def verification_source(store,rid,bid):
    """Return exact integrated bytes only for current single-file CLI profile."""
    r=inspect(store,bid);p=r['plan'];current=ep.latest(store,rid)
    if r['run_id']!=rid or r['state']!='CAPTURED' or not current or not current['current'] or current['plan_ref']!=p['execution_plan_ref']:
        raise ContractError('Current captured integration required')
    from .general_assurance import reconcile_batch
    integrated=r['result']['integration'];files=unpack(reconcile_batch(store,r))
    if p.get('project_review_ref'):
        from . import project_review as pr
        policy=pr.current(store,rid,p['project_review_ref']);entry=policy['entrypoint'];base=policy['seed']
        extra={}
        if policy.get('continuation'):
            if p.get('wave_index')==0:entry=policy['continuation']['predecessor']['entrypoint']
            elif p.get('wave_index')==1:
                # reconcile_batch already established the immutable checkpoint seed and chronology.
                base=p['seed']
            else:raise ContractError('Missing continuation wave identity')
            extra={'wave_index':p['wave_index'],'checkpoint_ref':p['checkpoint_ref']}
        if p['seed']!=base or p['project_scope']!=policy['allowed'] or p['protected_paths']!=policy['protected']:raise ContractError('Batch scope differs from reviewed project')
        pr.checked_snapshot(files,nested=policy['profile']==pr.NESTED_PROFILE)
        if entry not in files:raise ContractError('Reviewed entrypoint missing')
        return files[entry],{'batch_id':bid,'result_ref':r['result_ref'],'path':entry,'git':integrated['git'],'scope':policy['profile'],'project_review_ref':p['project_review_ref'],**extra}
    py=[k for k in files if k.endswith('.py')]
    if len(py)!=1 or any(not k.endswith(('.py','.md')) for k in files):raise ContractError('Existing verifier only supports a standalone Python program; other project files cannot be silently dropped')
    if digest(encode(integrated['files']))!=integrated['git']['snapshot_sha256']:raise ContractError('Integrated snapshot identity mismatch')
    return files[py[0]],{'batch_id':bid,'result_ref':r['result_ref'],'path':py[0],'git':integrated['git'],'scope':'standalone_cli_only'}


def export_bundle(store,bid,path,boundary):
    """Explicit, exclusive local copy of a diagnostic candidate, never a promotion."""
    gc._local(boundary);r=inspect(store,bid)
    if r['state']!='CAPTURED':raise ContractError('No captured integration bundle')
    raw=store.artifact(r['result']['integration']['bundle_ref'],'implementation_preview_bundle')
    fd=os.open(Path(path).expanduser(),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(raw)
    return digest(raw)
