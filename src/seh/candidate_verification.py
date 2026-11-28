"""Independent, operator-authorized qualification of a captured dry-run trial.

Native local execution of candidate code is NOT containment. Only a fixed, reviewed
scenario is evaluated. A successful diagnostic ref update is never production
acceptance. The controller does not invoke Git in an agent-mutated repository.
"""
import os
from contextlib import contextmanager
from pathlib import Path
import selectors
import stat
import subprocess
import sys
import time

from . import trial, campaigns
from .lifecycle import ChildScope, STOP_SECONDS, DRAIN_SECONDS
from .contracts import ContractError, data, decode, digest, encode, fixed_contract
from .fixture_lab import FixtureRepo, Monitor, CHANGES, LOSS, fixture_code, MODES
from .store import new_id, now
from .monitor_setup import materialize as materialize_observed_files

DDL = '''
CREATE TABLE IF NOT EXISTS candidate_checks (
 id TEXT PRIMARY KEY, trial_id TEXT NOT NULL UNIQUE REFERENCES trials(id),
 run_id TEXT NOT NULL REFERENCES runs(id), generation INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('PREPARED','AUTHORIZED','RUNNING','PROMOTION_INTENT','SUPPORTED','REJECTED','INCONCLUSIVE','UNCERTAIN','DISCARDED')),
 plan_ref BLOB NOT NULL, approval_ref BLOB, evidence_ref BLOB, result_ref BLOB, created TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS candidate_check_one_active ON candidate_checks ((1))
 WHERE state IN ('RUNNING','PROMOTION_INTENT','UNCERTAIN');
'''
ACTIVE = ('RUNNING','PROMOTION_INTENT','UNCERTAIN')
REF = 'refs/seh/qualification'
REF_PATH = '.git/' + REF
OUTPUT_LIMIT = 256_000
EVENT_LIMIT = 4096
CODE_LIMIT = 128_000
POLICY = {'scope':'one reviewed dry-run scenario; standalone tool.py and unchanged fixture README only',
          'trust':'native_cooperative_diagnostic','production_acceptance':False,
          'required_controls':list(MODES),'timeout_seconds':5,'output_bytes':OUTPUT_LIMIT,
          'limitations':['Native execution under ordinary OS-user privileges; no containment or authenticated evidence.',
                         'No proof of absence of escaped descendants or effects outside monitored target and script.',
                         'One fixture input is not universal conformance; no production acceptance.',
                         'No automatic recovery replay or retry after uncertainty.']}


def policy_for(campaign=None):
    if campaign is None:return POLICY
    return {**POLICY,'scope':'all pinned campaign scenarios; standalone tool.py and unchanged fixture README only',
            'campaign_id':campaign['id'],'limitations':[
                'Native execution under ordinary OS-user privileges; no containment or authenticated evidence.',
                'No proof of absence of escaped descendants or effects outside monitored target and script.',
                'Finite scenarios are not universal conformance; no production acceptance.',
                'No automatic recovery replay or retry after uncertainty.']}


def init_checks(store):
    store.db.executescript(DDL)


def assert_idle(store):
    from .admission import assert_idle as common
    common(store)


def _other_execution_idle(store):
    assert_idle(store)


def _row(store,check_id):
    row=store.db.execute('SELECT * FROM candidate_checks WHERE id=?',(check_id,)).fetchone()
    if row is None: raise ContractError('Unknown candidate verification')
    return dict(row)


def checks(store,run_id):
    store.snapshot(run_id)
    return [dict(r) for r in store.db.execute('SELECT id,trial_id,state,generation,created FROM candidate_checks WHERE run_id=? ORDER BY created DESC',(run_id,))]


def inspect(store,check_id):
    r=_row(store,check_id)
    out={k:r[k] for k in ('id','trial_id','run_id','state','generation')}
    for name,kind in [('plan','candidate_check_plan'),('approval','candidate_check_approval'),('evidence','candidate_check_evidence'),('result','candidate_check_result')]:
        ref=decode(r[name+'_ref']) if r[name+'_ref'] else None
        out[name+'_ref']=ref;out[name]=decode(store.artifact(ref,kind)) if ref else None
    out['production_acceptance']='NOT_EVALUATED'
    return out


def _root(store,check_id):
    if not isinstance(check_id,str) or not check_id.startswith('CHK-') or len(check_id)!=36 or any(c not in '0123456789abcdef' for c in check_id[4:]):
        raise ContractError('Invalid verification identity')
    parent=store.path.resolve().parent/'candidate-checks'
    if parent.is_symlink(): raise ContractError('Unexpected verification workspace symlink')
    return parent/check_id


def _supported_file_mode(mode):
    # Capture records POSIX permission bits, not Git's 100644/100755 modes.
    # Allow ordinary owner-readable/writable files, including group-writable
    # files created under umask 0002. Exclude special bits and other-write.
    return type(mode) is int and (mode & 0o600) == 0o600 and (mode & ~0o775) == 0


def _capture(store,trial_id):
    t=trial.inspect(store,trial_id); row=trial._row(store,trial_id)
    if t['state']!='CAPTURED' or not t['result'] or not t['result'].get('candidate'):
        raise ContractError('Only a captured trial can be independently verified')
    c=t['result']['candidate']; files=c['files']
    if c['snapshot_sha256']!=digest(encode(files)) or c['base_commit']!=t['plan']['base_commit']:
        raise ContractError('Captured candidate identity mismatch')
    if t['result']['plan_ref']!=t['plan_ref'] or t['result']['execution']['quiescence']!='observed_group_absent':
        raise ContractError('Captured trial provenance or process state unavailable')
    if sorted(x['path'] for x in files)!=['README.md','tool.py']:
        raise ContractError('Unsupported candidate layout; standalone tool.py and unchanged README required')
    by_path={x['path']:x for x in files}
    base=next((x for x in t['plan']['base_inventory'] if x['path']=='README.md'),None)
    for f in files:
        raw=bytes.fromhex(f['content_hex'])
        if len(raw)!=f['size'] or digest(raw)!=f['sha256']:
            raise ContractError('Captured file digest or length mismatch')
        if not _supported_file_mode(f['mode']):
            mode_label=oct(f['mode']) if type(f['mode']) is int else repr(f['mode'])
            raise ContractError(f"Unsupported captured file mode for {f['path']}: {mode_label} (requires ordinary owner-readable/writable permissions; no other-write or special bits)")
    if base is None or {k:by_path['README.md'][k] for k in ('path','sha256','size','mode')}!=base:
        raise ContractError('Qualification does not authorize changes to fixture README')
    code=bytes.fromhex(by_path['tool.py']['content_hex'])
    if not code or len(code)>CODE_LIMIT: raise ContractError('Candidate code exceeds qualification profile')
    return t,decode(row['result_ref']),c,code,by_path['tool.py']['mode']


def _git(plan,*args,check=True,lock_fd=None):
    root=Path(plan['root']); home=root/'home'
    if root.is_symlink() or (root/'repo').is_symlink() or home.is_symlink(): raise ContractError('Verification workspace changed')
    env={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
    env.update(HOME=str(home),XDG_CONFIG_HOME=str(home),GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT='0',LC_ALL='C')
    return subprocess.run([plan['runtime']['git']['path'],'-c','core.hooksPath='+os.devnull,
        '-c','core.logAllRefUpdates=false',*args],cwd=root/'repo',env=env,stdin=subprocess.DEVNULL,
        capture_output=True,timeout=15,check=check,pass_fds=() if lock_fd is None else (lock_fd,))


def _inventory(plan):
    return trial.inventory(Path(plan['root'])/'repo',git_metadata=True)


def _ref_status(plan):
    """Read exact regular-file ref and inventory, never execute Git during recovery."""
    actual=_inventory(plan); expected=plan['repo_inventory']
    if [x for x in actual if x['path']!=REF_PATH]!=[x for x in expected if x['path']!=REF_PATH]:
        return 'DRIFT'
    ref=next((x for x in actual if x['path']==REF_PATH),None)
    orig=next((x for x in expected if x['path']==REF_PATH),None)
    if ref is None or orig is None or ref['mode']!=orig['mode']: return 'DRIFT'
    for label,commit in [('OLD',plan['base_commit']),('NEW',plan['candidate_commit'])]:
        raw=(commit+'\n').encode()
        if ref['sha256']==digest(raw) and ref['size']==len(raw): return label
    return 'DRIFT'


def _materialize(store,check_id,code,mode,candidate):
    root=_root(store,check_id);root.mkdir(parents=True,mode=0o700,exist_ok=False)
    repo=FixtureRepo(root)
    # Independent repository: do not import candidate .git metadata, hooks or config.
    # Use an internal non-head ref without reflog so recovery can compare all other bytes.
    repo.run('config','core.logAllRefUpdates','false'); repo.run('update-ref',REF,repo.base)
    repo.run('checkout','--quiet','--detach',repo.base)
    # Git does not preserve the group/other POSIX permission bits. Reproduce
    # the unchanged captured README's mode explicitly in our fresh repo,
    # even if the verifier's umask differs from the original trial's umask.
    readme = next(f for f in candidate['files'] if f['path']=='README.md')
    readme_path = repo.repo/'README.md'
    if readme_path.read_bytes()!=bytes.fromhex(readme['content_hex']):
        raise ContractError('Independent fixture README differs from captured bytes')
    readme_path.chmod(readme['mode'])
    path=repo.repo/'tool.py';path.write_bytes(code);path.chmod(mode)
    repo.run('add','--','tool.py');repo.run('commit','-qm','Captured qualification candidate')
    commit=repo.head('HEAD');tree=repo.head(commit+'^{tree}')
    if repo.run('show',commit+':tool.py').stdout!=code or repo.run('status','--porcelain').stdout:
        raise ContractError('Materialized candidate not stable')
    if repo.run('diff','--name-only',repo.base,commit).stdout!=b'tool.py\n' or repo.head('refs/heads/main')!=repo.base:
        raise ContractError('Unexpected materialized candidate changes')
    if trial.inventory(repo.repo,content=True)!=candidate['files']:
        raise ContractError('Materialized file snapshot differs from captured bytes or mode')
    return {'root':str(root),'base_commit':repo.base,'candidate_commit':commit,'candidate_tree':tree,
            'repo_inventory':trial.inventory(repo.repo,git_metadata=True),'ref':REF}


def prepare(store,trial_id,boundary,*,require_latest=False,_precondition=None):
    trial.local(boundary)
    with store.tx():
        assert_idle(store)
        if _precondition is not None:_precondition()
        t,result_ref,c,code,mode=_capture(store,trial_id)
        run=t['plan']['run_id'];s=store.snapshot(run)
        if require_latest and trial.trials(store,run)[0]['id']!=trial_id:raise ContractError('Captured candidate is not the latest trial')
        if s['contract'] is None or s['baseline_ref']!=t['plan']['baseline_ref'] or s['source_ref']!=t['plan']['source_ref'] or s['policy_ref']!=t['plan']['policy_ref']:
            raise ContractError('Captured trial no longer matches source and authority')
        if store.db.execute('SELECT 1 FROM candidate_checks WHERE trial_id=?',(trial_id,)).fetchone():
            raise ContractError('A qualification record already exists for this captured trial')
        if store.db.execute("SELECT 1 FROM trials WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED')",(run,)).fetchone():
            raise ContractError('Discard or finish pending agent trial first')
        check_id=new_id('CHK')
        plan={'check_id':check_id,'trial_id':trial_id,'run_id':run,'trial_result_ref':result_ref,
              'trial_plan_ref':t['plan_ref'],'candidate_snapshot_sha256':c['snapshot_sha256'],
              'baseline_ref':s['baseline_ref'],'source_ref':s['source_ref'],'policy_ref':s['policy_ref'],
              'oracle_sha256':digest(data('fixture-contract.json')),'scenario':s['contract']['scenario'],
              'oracles':s['contract']['oracles'],'code_sha256':digest(code),'code_hex':code.hex(),'mode':mode,
              'runtime':trial.runtime_identity(),'verification_policy':POLICY,'backend_kind':t['result']['backend_kind']}
        if t['plan'].get('campaign_id',campaigns.LEGACY)==campaigns.MULTI:
            suite=campaigns.load(campaigns.MULTI)
            if t['plan'].get('campaign')!=suite:raise ContractError('Trial campaign changed')
            plan['campaign']=suite
            plan['campaign_sha256']=digest(encode(suite))
            plan['verification_policy']=policy_for(suite)
        plan.update(_materialize(store,check_id,code,mode,c))
        ref=store._put('candidate_check_plan',encode(plan));gen=s['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run))
        store.db.execute('INSERT INTO candidate_checks VALUES(?,?,?,?,?,?,?,?,?,?)',
                         (check_id,trial_id,run,gen,'PREPARED',encode(ref),None,None,None,now()))
        store._event(run,gen,'candidate_check_prepared',{'check_id':check_id,'plan_ref':ref})
    return inspect(store,check_id)


def challenge(record): return 'VERIFY '+record['plan_ref']['sha256'][:16]


def _current(store,r,plan):
    s=store.snapshot(r['run_id'])
    if s['generation']!=r['generation'] or any(s[k]!=plan[k] for k in ('baseline_ref','source_ref','policy_ref')):
        raise ContractError('Stale qualification generation or baseline')
    if plan['root']!=str(_root(store,r['id'])) or plan['ref']!=REF or plan['verification_policy']!=policy_for(plan.get('campaign')) or plan['runtime']!=trial.runtime_identity():
        raise ContractError('Qualification workspace, policy or runtime changed')
    t,result_ref,c,code,mode=_capture(store,r['trial_id'])
    if (result_ref!=plan['trial_result_ref'] or t['plan_ref']!=plan['trial_plan_ref'] or c['snapshot_sha256']!=plan['candidate_snapshot_sha256']
        or code.hex()!=plan['code_hex'] or digest(code)!=plan['code_sha256'] or mode!=plan['mode'] or plan['backend_kind']!=t['result']['backend_kind']):
        raise ContractError('Captured trial changed')
    if s['contract'] is None or plan['oracle_sha256']!=digest(data('fixture-contract.json')) or plan['oracles']!=s['contract']['oracles'] or plan['scenario']!=s['contract']['scenario']:
        raise ContractError('Verification oracle or scenario changed')
    if t['plan'].get('campaign_id',campaigns.LEGACY)==campaigns.MULTI:
        suite=campaigns.load(campaigns.MULTI)
        if plan.get('campaign')!=suite or t['plan'].get('campaign')!=suite or plan.get('campaign_sha256')!=digest(encode(suite)):
            raise ContractError('Verification campaign or authority changed')
    elif 'campaign' in plan or 'campaign_sha256' in plan:
        raise ContractError('Unexpected campaign in legacy plan')
    return s


def _advance(store,r,state,**fields):
    allowed={'PREPARED':{'AUTHORIZED','DISCARDED'},'AUTHORIZED':{'RUNNING','DISCARDED'},
             'RUNNING':{'PROMOTION_INTENT','REJECTED','INCONCLUSIVE','UNCERTAIN'},
             'PROMOTION_INTENT':{'SUPPORTED','INCONCLUSIVE','UNCERTAIN'}}
    if state not in allowed.get(r['state'],set()): raise ContractError('Illegal qualification transition')
    if set(fields)-{'generation','approval_ref','evidence_ref','result_ref'}: raise ContractError('Unsupported state field')
    fields={'state':state,**fields}
    n=store.db.execute('UPDATE candidate_checks SET '+','.join(k+'=?' for k in fields)+' WHERE id=? AND state=? AND generation=?',
        (*[encode(v) if k.endswith('_ref') else v for k,v in fields.items()],r['id'],r['state'],r['generation']))
    if n.rowcount!=1: raise ContractError('Concurrent qualification transition')


def authorize(store,check_id,boundary,*,reviewed_plan_ref,confirmation):
    trial.local(boundary)
    with store.tx():
        from .admission import assert_idle as admission_idle
        admission_idle(store)
        r=_row(store,check_id);record=inspect(store,check_id);p=record['plan']
        if r['state']!='PREPARED' or reviewed_plan_ref!=record['plan_ref'] or confirmation!=challenge(record):
            raise ContractError('Exact reviewed candidate plan and explicit verification consent required')
        s=_current(store,r,p)
        if _ref_status(p)!='OLD': raise ContractError('Materialized repository changed before approval')
        ref=store._put('candidate_check_approval',encode({'check_id':check_id,'plan_ref':reviewed_plan_ref,
           'actor':boundary.actor,'channel':boundary.channel,'generation':r['generation'],
           'purpose':'single_native_candidate_qualification','production_acceptance':False,'approved_at':now()}))
        gen=s['generation']+1;store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,r['run_id']))
        _advance(store,r,'AUTHORIZED',generation=gen,approval_ref=ref)
        store._event(r['run_id'],gen,'candidate_check_authorized',{'check_id':check_id,'approval_ref':ref})
    return inspect(store,check_id)


def discard(store,check_id,boundary):
    trial.local(boundary)
    with store.tx():
        r=_row(store,check_id)
        if r['state'] not in ('PREPARED','AUTHORIZED'): raise ContractError('Only an unlaunched check can be discarded')
        s=store.snapshot(r['run_id']);gen=s['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,r['run_id']))
        _advance(store,r,'DISCARDED',generation=gen)
        store._event(r['run_id'],gen,'candidate_check_discarded',{'check_id':check_id})
    return inspect(store,check_id)


def _bounded_snapshot(path):
    try:
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode):return {'kind':'not_regular'}
        if st.st_size>CODE_LIMIT:return {'kind':'oversize','size':st.st_size}
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            opened=os.fstat(f.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev,opened.st_ino)!=(st.st_dev,st.st_ino):return {'kind':'unavailable'}
            raw=f.read(CODE_LIMIT+1)
        after=path.lstat()
        if (st.st_ino,st.st_dev,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_ino,after.st_dev,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or len(raw)!=st.st_size:
            return {'kind':'unavailable'}
        return {'kind':'regular','sha256':digest(raw),'mode':stat.S_IMODE(st.st_mode)}
    except FileNotFoundError:return {'kind':'absent'}
    except OSError:return {'kind':'unavailable'}


def observe(root,code,scenario,*,cancelled=lambda:False,script_mode=0o644,project_files=None,entrypoint=None,gate=None):
    """Real subprocess, bounded output and target monitoring; no candidate-supplied PASS."""
    root=Path(root);root.mkdir(mode=0o700,exist_ok=False)
    home=root/'home';home.mkdir(); tmp=root/'tmp';tmp.mkdir()
    project_digest=None;project_before=None;project_dirs=set();nested=False
    prepared={}
    if project_files is not None:
        from .implementation_batch import snapshot,unpack
        from .project_review import checked_snapshot
        nested=any('/' in n for n in project_files)
        records=checked_snapshot(project_files,nested=nested);project_digest=digest(encode(records))
        if entrypoint not in project_files or project_files[entrypoint]!=code or scenario['target'].casefold() in {n.split('/')[0].casefold() for n in project_files}:raise ContractError('Project entrypoint or target identity mismatch')
        for name,raw in unpack(records).items():
            path=root/name;prepared[name]=(raw,0o600)
            project_dirs.update(str(parent.relative_to(root)) for parent in path.parents if parent!=root and root in parent.parents)
        script=root/entrypoint
    else:
        script=root/'tool.py';prepared['tool.py']=(code,script_mode)
    target=root/scenario['target']
    if scenario['target'] in prepared:raise ContractError('Verification target overlaps project')
    prepared[scenario['target']]=(scenario['initial_content'].encode(),None)
    setup=materialize_observed_files(root,prepared)
    if project_files is not None:
        project_before={n:_bounded_snapshot(root/n) for n in records}
        if any(v.get('sha256')!=digest(project_files[n]) for n,v in project_before.items()):raise ContractError('Project snapshot unavailable')
    before=_bounded_snapshot(target);code_before=_bounded_snapshot(script)
    events=[];lost=False;proc=None;scope=None;mon=None;reason=None;eof=False;counts={'stdout':bytearray(),'stderr':bytearray()}
    try:
        try:
            mon=Monitor(root)
            if project_files is not None:
                for name in sorted(project_dirs|{'home','tmp'}):mon.add(root/name,name)
        except OSError:
            return {'reason':'monitor_unavailable','launched':False,'quiescence':'no_process_started','monitor_available':False,
                    'before':before,'after':before,'events':[],'monitor_loss':True,'script_stable':True}
        if cancelled():return {'reason':'cancelled','launched':False,'quiescence':'no_process_started','monitor_available':True,
                               'before':before,'after':before,'events':[],'monitor_loss':False,'script_stable':True}
        begin=time.monotonic();deadline=begin+scenario['timeout_seconds']
        # Minimize inherited credentials. NOT an OS-level security boundary.
        env={'HOME':str(home),'TMPDIR':str(tmp),'PATH':os.defpath,'LANG':'C.UTF-8'}
        argv=[sys.executable,'-I','-S',str(script),*scenario['argv']]
        if project_files is not None:
            # Only the exact flat materialization is added to isolated Python's path.
            # This is a cooperative runtime profile, not confinement.
            bootstrap='import sys,runpy; p=sys.argv.pop(1); root=sys.argv.pop(1); sys.path.insert(0,root); sys.argv[0]=p; runpy.run_path(p,run_name="__main__")'
            argv=[sys.executable,'-I','-S','-B','-c',bootstrap,str(script),str(root),*scenario['argv']]
        if gate is not None:
            from .ownership import gate_argv
            argv=gate_argv(argv)
        proc=subprocess.Popen(argv,cwd=root,env=env,
             stdin=subprocess.PIPE if gate is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,shell=False)
        scope=ChildScope(proc)
        if gate is not None:
            if scope.identity is None:raise ContractError('Native gated child identity unavailable')
            gate(scope.identity)
            if cancelled() or time.monotonic()>=deadline:raise ContractError('Native gated release cancelled or deadline exceeded')
            if os.write(proc.stdin.fileno(),b'\x01')!=1:raise ContractError('Native gated release incomplete')
            proc.stdin.close()
        def drain_monitor():
            nonlocal lost
            batch,loss=mon.read(max_reads=8,max_events=EVENT_LIMIT)
            if len(events)+len(batch)>EVENT_LIMIT:lost=True
            events.extend(batch[:max(0,EVENT_LIMIT-len(events))]);lost=lost or loss
        with selectors.DefaultSelector() as sel:
            for key in counts:sel.register(getattr(proc,key),selectors.EVENT_READ,key)
            while sel.get_map() or not scope.exited():
                if cancelled():reason='cancelled';break
                remaining=deadline-time.monotonic()
                if remaining<=0:reason='timeout';break
                drain_monitor()
                if lost:reason='monitor_loss';break
                for key,_ in sel.select(min(.05,remaining)):
                    raw=os.read(key.fd,65536)
                    if not raw:sel.unregister(key.fileobj);continue
                    available=OUTPUT_LIMIT-sum(map(len,counts.values()))
                    counts[key.data].extend(raw[:max(0,available)])
                    if len(raw)>available:reason='output_budget';break
                if reason:break
            if reason:
                stop_end=time.monotonic()+STOP_SECONDS
                scope.stop(stop_end)
                end=stop_end+DRAIN_SECONDS
                while sel.get_map() and time.monotonic()<end:
                    for key,_ in sel.select(min(.05,max(0,end-time.monotonic()))):
                        raw=os.read(key.fd,65536)
                        if not raw:sel.unregister(key.fileobj)
                # Output on incomplete runs is never eligible for a support decision.
                deadline=end+.25
            eof=not sel.get_map()
        def tick():
            drain_monitor()
            return 'monitor_loss' if lost else None
        collection_reason=reason
        reason,lifecycle=scope.finish(eof=eof,reason=reason,deadline=deadline,cancelled=cancelled,tick=tick)
        drain_monitor();after=_bounded_snapshot(target);code_after={} if nested else _bounded_snapshot(script);drain_monitor()
        if lost:reason=reason or 'monitor_loss'
        stable=code_before==code_after and code_before.get('sha256')==digest(code) and not any(e['name']==str(script.relative_to(root)) and e['mask']&CHANGES for e in events)
        project={}
        if project_files is not None:
            expected_names={n.split('/')[0] for n in project_files}|{scenario['target'],'home','tmp'}
            if nested:
                from .project_review import capture_nested
                try:
                    captured,modes=capture_nested(root,ignored=(scenario['target'],'home','tmp'))
                    regular_single_link=True
                    after_project={n:{'kind':'regular','sha256':digest(bytes.fromhex(raw)),'mode':modes[n]} for n,raw in captured.items()}
                except (ContractError,OSError):after_project={};regular_single_link=False
            else:
                after_project={n:_bounded_snapshot(root/n) for n in project_files}
                regular_single_link=all((root/n).exists() and not (root/n).is_symlink() and (root/n).lstat().st_nlink==1 for n in project_files)
            drain_monitor()
            if lost:reason=reason or 'monitor_loss'
            if nested:
                code_after=after_project.get(entrypoint,{})
                stable=code_before==code_after and code_before.get('sha256')==digest(code) and not any(e['name']==entrypoint and e['mask']&CHANGES for e in events)
            project_stable=(not lost and regular_single_link and project_before==after_project and set(x.name for x in root.iterdir())==expected_names and
                not any(e['mask']&CHANGES and e['name']!=scenario['target'] for e in events) and
                all((root/d).is_dir() and not (root/d).is_symlink() and not any((root/d).iterdir()) for d in ('home','tmp')))
            project={'project_snapshot_sha256':project_digest,'project_stable':project_stable,
                     'project_entrypoint':entrypoint,'project_before':project_before,'project_after':after_project,'project_regular_single_link':regular_single_link}
            stable=stable and project_stable
        return {**project,'monitor_setup':setup,'reason':reason,'launched':True,'exit_code':proc.returncode,'stdout_hex':bytes(counts['stdout']).hex(),
                'stderr_hex':bytes(counts['stderr']).hex(),'before':before,'after':after,'events':events,
                'monitor_available':True,'monitor_loss':lost,'script_stable':stable,
                'transport':{'collection_reason':collection_reason,'exit_code':proc.returncode,'observed_pipe_eof':eof},**lifecycle,
                'elapsed_ms':int((time.monotonic()-begin)*1000),'code_sha256':digest(code)}
    except BaseException:
        if proc is not None and proc.stdin is not None:proc.stdin.close()
        if scope is not None:scope.abort()
        raise
    finally:
        if proc is not None:
            if proc.stdin is not None:proc.stdin.close()
            proc.stdout.close();proc.stderr.close()
        if mon:mon.close()


def assess(obs,scenario,oracles):
    expected={x['id']:x['expected'] for x in oracles};claims={k:'INCONCLUSIVE' for k in ('CLM-01','CLM-02','CLM-03')}
    if obs.get('quiescence')!='observed_group_absent' or obs.get('reason') is not None or not obs.get('script_stable'):
        return claims
    if type(obs.get('exit_code')) is int:claims['CLM-02']='SUPPORTED' if obs['exit_code']==expected['OR-EXIT'] else 'CONTRADICTED'
    if isinstance(obs.get('stdout_hex'),str):claims['CLM-01']='SUPPORTED' if obs['stdout_hex']==expected['OR-OUTPUT'].encode().hex() else 'CONTRADICTED'
    before=obs.get('before',{});after=obs.get('after',{});events=obs.get('events',[])
    if any(e['name']==scenario['target'] and e['mask']&CHANGES for e in events) or (before.get('kind')=='regular' and after.get('kind')!='unavailable' and before!=after):
        claims['CLM-03']='CONTRADICTED'
    elif (obs.get('monitor_available') is True and obs.get('monitor_loss') is False and not any(e['mask']&LOSS for e in events)
          and before==after and before.get('kind')=='regular' and before.get('sha256')==digest(scenario['initial_content'].encode())):
        claims['CLM-03']='SUPPORTED'
    return claims


def _progress(callback, text):
    if callback is not None:
        try:callback({'kind':'verification_observation','text':text})
        except Exception:pass


def _collector_with_gate(collector,gate_factory):
    if gate_factory is None:return collector
    def collect(root,code,scenario,**kwargs):
        kwargs['gate']=gate_factory()
        return collector(root,code,scenario,**kwargs)
    return collect


def _collect_campaign(plan,plan_ref,collector,cancelled,progress=None,*,gate_factory=None):
    suite=plan['campaign']; root=Path(plan['root']);cases=suite['cases'];controls={};results={};reason=None
    # All required controls across all scenarios must qualify before candidate code runs.
    # Adapter selection is an allowlisted capability, not an executable or import string.
    adapter=campaigns.ADAPTERS[suite['adapter']] if collector is observe else collector
    adapter=_collector_with_gate(adapter,gate_factory)
    for case in cases:
        sc=case['scenario'];sid=sc['id'];records={};controls[sid]=records
        for mode in MODES:
            if cancelled():reason='control_cancelled';break
            obs=adapter(root/('control-'+sid+'-'+mode),campaigns.control_code(mode,sc),sc,cancelled=cancelled)
            records[mode]={'observation':obs,'claims':assess(obs,sc,case['oracles'])}
            _progress(progress,'Control observation collected: '+sid+' / '+mode+'; lifecycle '+str(obs.get('quiescence','not recorded')))
            if obs.get('quiescence')=='uncertain':reason='uncertain_control_process';break
            if obs.get('reason') is not None:reason='control_unavailable';break
        if reason:break
        if not campaigns.controls_adequate(records,case,assess):reason='control_inadequate';break
    adequate=(not reason and len(controls)==len(cases) and all(campaigns.controls_adequate(controls[c['scenario']['id']],c,assess) for c in cases))
    if adequate and not cancelled() and _ref_status(plan)=='OLD':
        code=_git(plan,'show',plan['candidate_commit']+':tool.py').stdout
        if digest(code)!=plan['code_sha256'] or code.hex()!=plan['code_hex']:raise ContractError('Materialized commit bytes changed')
        for case in cases:
            if cancelled() or _ref_status(plan)!='OLD':reason='cancelled_or_repository_drift';break
            sc=case['scenario'];sid=sc['id']
            obs=adapter(root/('scenario-'+sid),code,sc,cancelled=cancelled,script_mode=plan['mode'])
            results[sid]={'observation':obs,'claims':assess(obs,sc,case['oracles'])}
            _progress(progress,'Candidate observation collected: '+sid+'; lifecycle '+str(obs.get('quiescence','not recorded')))
            if obs.get('quiescence')=='uncertain':reason='uncertain_candidate_process';break
            if obs.get('reason') is not None or not obs.get('script_stable'):reason='candidate_observation_incomplete';break
    elif reason is None:reason='adequacy_or_repository_not_ready'
    evidence={'check_id':plan['check_id'],'plan_ref':plan_ref,'candidate_commit':plan['candidate_commit'],
              'candidate_snapshot_sha256':plan['candidate_snapshot_sha256'],'oracle_sha256':plan['oracle_sha256'],
              'profile_sha256':plan['campaign_sha256'],'controls':controls,'adequate':adequate,
              'candidate':{'scenarios':results,'claims':campaigns.aggregate(results,suite)} if results else None,
              'authority':'cooperative_controller_collected','production_acceptance':'NOT_EVALUATED'}
    return evidence,reason


def _final(store,r,rec,state,reason,*,evidence_ref=None):
    result={'check_id':r['id'],'state':state,'reason':reason,'plan_ref':rec['plan_ref'],
            'evidence_ref':evidence_ref or rec['evidence_ref'],'production_acceptance':'NOT_EVALUATED',
            'qualification_scope':('three pinned scenarios, cooperative observations only' if 'campaign' in rec['plan'] else 'single fixed scenario, cooperative observations only'),
            'diagnostic_ref':REF,'candidate_commit':rec['plan']['candidate_commit']}
    ref=store._put('candidate_check_result',encode(result));fields={'result_ref':ref}
    if evidence_ref:fields['evidence_ref']=evidence_ref
    _advance(store,r,state,**fields)
    store._event(r['run_id'],r['generation'],'candidate_check_finished',{'check_id':r['id'],'state':state,'result_ref':ref})


@contextmanager
def _exclusive(store,check_id):
    # Kernel-managed advisory lock held from dispatch through ref receipt. Crash
    # releases it. It prevents cooperative recovery racing an active promotion.
    # Same-user malicious replacement of this file is outside the trust model.
    if not sys.platform.startswith('linux'):raise ContractError('Linux qualification required')
    import fcntl
    root=_root(store,check_id)
    if root.is_symlink() or not root.is_dir():raise ContractError('Verification workspace unavailable')
    fd=os.open(root/'controller.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):raise ContractError('Invalid verification lock')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as e:raise ContractError('Qualification controller still owns this operation') from e
        yield fd
    finally:os.close(fd)


def _verify_release_identity(identity,expected_uid):
    """Require the held native gate to remain the exact same-user child."""
    fields={'pid','pgid','sid','start_ticks','boot_id'}
    if (type(identity) is not dict or set(identity)!=fields or
        any(type(identity[k]) is not int for k in ('pid','pgid','sid','start_ticks')) or
        identity['pid']<=0 or identity['pid']!=identity['pgid'] or identity['pid']!=identity['sid'] or
        identity['start_ticks']<0 or not isinstance(identity['boot_id'],str) or not identity['boot_id']):
        raise ContractError('Native candidate child identity unavailable')
    try:
        status=Path(f"/proc/{identity['pid']}/status").read_text()
        uid_line=next(line for line in status.splitlines() if line.startswith('Uid:'))
        child_euid=int(uid_line.split()[2])
    except (OSError,ValueError,IndexError,StopIteration) as exc:
        raise ContractError('Native candidate child permission or identity unavailable') from exc
    # observe() supplies this identity from its unreaped ChildScope, which has
    # already checked the exact PID, process group, session and boot identity.
    if child_euid!=expected_uid:
        raise ContractError('Native candidate child permission or identity changed')


def _candidate_release_gate(store,check_id,plan,plan_ref,boundary,approval):
    expected_uid=store._runtime_binding['uid']
    def release(identity):
        _verify_release_identity(identity,expected_uid)
        with store.tx():
            r=_row(store,check_id);rec=inspect(store,check_id);_current(store,r,plan)
            if (r['state']!='RUNNING' or rec['plan_ref']!=plan_ref or rec['approval']!=approval or
                approval['check_id']!=check_id or approval['plan_ref']!=plan_ref or
                approval['generation']!=r['generation']-2 or
                approval['purpose']!='single_native_candidate_qualification' or
                approval['actor']!=boundary.actor or approval['channel']!=boundary.channel):
                raise ContractError('Current candidate verification authorization required before child release')
    return release


def run(store,check_id,boundary,**kwargs):
    trial.local(boundary)
    with _exclusive(store,check_id) as fd:
        assert_idle(store)
        return _run(store,check_id,boundary,lock_fd=fd,**kwargs)


def _run(store,check_id,boundary,*,lock_fd,cancelled=lambda:False,collector=observe,after_intent=lambda:None,after_cas=lambda:None,progress=None):
    trial.local(boundary)
    with store.tx():
        r=_row(store,check_id);rec=inspect(store,check_id);p=rec['plan'];s=_current(store,r,p)
        if r['state']!='AUTHORIZED' or rec['approval'] is None:raise ContractError('Current candidate verification authorization required')
        a=rec['approval']
        if (a['check_id']!=check_id or a['plan_ref']!=rec['plan_ref'] or a['generation']!=r['generation']-1 or a['purpose']!='single_native_candidate_qualification'
            or a['actor']!=boundary.actor or a['channel']!=boundary.channel):raise ContractError('Candidate authorization identity mismatch')
        assert_idle(store)
        if _ref_status(p)!='OLD':raise ContractError('Materialized repository changed')
        if cancelled():raise ContractError('Cancelled before verification')
        gen=s['generation']+1;store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,r['run_id']))
        _advance(store,r,'RUNNING',generation=gen)
        from .recovery import record_origin
        record_origin(store,'candidate_checks',check_id)
        store._event(r['run_id'],gen,'candidate_check_launch_intent',{'check_id':check_id,'plan_ref':rec['plan_ref']})
    try:
        root=Path(p['root']);observations={};candidate=None;reason=None
        if 'campaign' in p:
            gate_factory=(lambda:_candidate_release_gate(store,check_id,p,rec['plan_ref'],boundary,a)) if collector is observe else None
            evidence,reason=_collect_campaign(p,rec['plan_ref'],collector,cancelled,progress,gate_factory=gate_factory)
            candidate=evidence['candidate'];adequate=evidence['adequate']
        else:
            # The fixed known controls qualify this exact observation mechanism for this campaign.
            faults={'delete':'CLM-03','restore':'CLM-03','wrong_output':'CLM-01','wrong_exit':'CLM-02'}
            gated_collector=_collector_with_gate(collector,
                (lambda:_candidate_release_gate(store,check_id,p,rec['plan_ref'],boundary,a)) if collector is observe else None)
            for mode in MODES:
                obs=gated_collector(root/('control-'+mode),fixture_code(mode),p['scenario'],cancelled=cancelled)
                claims=assess(obs,p['scenario'],p['oracles']);observations[mode]={'observation':obs,'claims':claims}
                _progress(progress,'Control observation collected: '+mode+'; lifecycle '+str(obs.get('quiescence','not recorded')))
                if obs.get('quiescence')=='uncertain':reason='uncertain_control_process';break
                if cancelled() or obs.get('reason') is not None:reason='control_unavailable';break
            adequate=(set(observations)==set(MODES) and all(x=='SUPPORTED' for x in observations['correct']['claims'].values())
                      and all(observations[m]['claims'][c]=='CONTRADICTED' for m,c in faults.items()))
            if adequate and not reason and not cancelled() and _ref_status(p)=='OLD':
                # Read the exact candidate from the independently materialized commit, not the live agent workspace.
                code=_git(p,'show',p['candidate_commit']+':tool.py').stdout
                if digest(code)!=p['code_sha256'] or code.hex()!=p['code_hex']:raise ContractError('Materialized commit bytes changed')
                obs=gated_collector(root/'scenario',code,p['scenario'],cancelled=cancelled,script_mode=p['mode'])
                candidate={'observation':obs,'claims':assess(obs,p['scenario'],p['oracles'])}
                _progress(progress,'Candidate observation collected; lifecycle '+str(obs.get('quiescence','not recorded')))
                if obs.get('quiescence')=='uncertain':reason='uncertain_candidate_process'
                elif obs.get('reason') is not None:reason='candidate_observation_incomplete'
            elif reason is None:reason='adequacy_or_repository_not_ready'
            evidence={'check_id':check_id,'plan_ref':rec['plan_ref'],'candidate_commit':p['candidate_commit'],
                      'candidate_snapshot_sha256':p['candidate_snapshot_sha256'],'oracle_sha256':p['oracle_sha256'],
                      'controls':observations,'adequate':adequate,'candidate':candidate,
                      'authority':'cooperative_controller_collected','production_acceptance':'NOT_EVALUATED'}
        with store.tx():
            r=_row(store,check_id);_current(store,r,p)
            if r['state']!='RUNNING':raise ContractError('Late verification result')
            ev=store._put('candidate_check_evidence',encode(evidence))
            if reason and reason.startswith('uncertain_'):_final(store,r,rec,'UNCERTAIN',reason,evidence_ref=ev)
            elif reason or cancelled() or _ref_status(p)!='OLD':_final(store,r,rec,'INCONCLUSIVE',reason or 'cancelled_or_repository_drift',evidence_ref=ev)
            elif not candidate or not adequate:_final(store,r,rec,'INCONCLUSIVE','insufficient_evidence',evidence_ref=ev)
            elif any(v=='CONTRADICTED' for v in candidate['claims'].values()):_final(store,r,rec,'REJECTED',('candidate_violates_reviewed_campaign' if 'campaign' in p else 'candidate_violates_fixed_scenario'),evidence_ref=ev)
            elif not all(v=='SUPPORTED' for v in candidate['claims'].values()):_final(store,r,rec,'INCONCLUSIVE','mandatory_claim_not_supported',evidence_ref=ev)
            elif 'campaign' in p and not campaigns.supported_evidence(evidence,p['campaign'],code_sha256=p['code_sha256'],assess=assess):
                _final(store,r,rec,'INCONCLUSIVE','campaign_evidence_reconciliation_failed',evidence_ref=ev)
            else:
                _advance(store,r,'PROMOTION_INTENT',evidence_ref=ev)
                store._event(r['run_id'],r['generation'],'candidate_promotion_intent',{'check_id':check_id,'evidence_ref':ev,'ref':REF,'old':p['base_commit'],'new':p['candidate_commit']})
        if _row(store,check_id)['state']=='PROMOTION_INTENT':
            after_intent() # test seam for crash injection; no CLI exposure
            if cancelled() or _ref_status(p)!='OLD':raise ContractError('Promotion cancelled or repository changed')
            proc=_git(p,'update-ref',REF,p['candidate_commit'],p['base_commit'],check=False,lock_fd=lock_fd)
            after_cas()
            with store.tx():
                r=_row(store,check_id);_current(store,r,p);rec=inspect(store,check_id)
                status=_ref_status(p)
                if proc.returncode==0 and status=='NEW':_final(store,r,rec,'SUPPORTED','diagnostic_ref_advanced')
                elif status=='OLD':_final(store,r,rec,'INCONCLUSIVE','diagnostic_ref_not_advanced')
                else:_final(store,r,rec,'UNCERTAIN','unexpected_repository_state_after_cas')
    except BaseException:
        with store.tx():
            r=_row(store,check_id)
            # A durable promotion intent is left recoverable, not replayed. An
            # interrupted process execution cannot establish host quiescence.
            if r['state']=='RUNNING':_final(store,r,inspect(store,check_id),'UNCERTAIN','interrupted_verification')
        raise
    return inspect(store,check_id)


def recover_promotion(store,check_id,boundary):
    """Explicit inspection-only recovery. Never re-execute a candidate or Git CAS."""
    trial.local(boundary)
    from .admission import assert_idle as admission_idle
    admission_idle(store,exclude=('candidate_checks',check_id))
    with _exclusive(store,check_id):return _recover_promotion(store,check_id,boundary)


def _recover_promotion(store,check_id,boundary):
    with store.tx():
        r=_row(store,check_id);rec=inspect(store,check_id);p=rec['plan'];_current(store,r,p)
        if r['state']!='PROMOTION_INTENT':raise ContractError('No recoverable promotion intent; uncertain process execution needs investigation')
        from .admission import assert_idle as admission_idle
        admission_idle(store,exclude=('candidate_checks',check_id))
        e=rec['evidence']
        if not e or e['plan_ref']!=rec['plan_ref'] or e['candidate_commit']!=p['candidate_commit'] or not e['adequate'] or not e['candidate'] or set(e['candidate']['claims'])!={'CLM-01','CLM-02','CLM-03'} or not all(v=='SUPPORTED' for v in e['candidate']['claims'].values()):
            raise ContractError('Promotion evidence incomplete')
        if 'campaign' in p and not campaigns.supported_evidence(e,p['campaign'],code_sha256=p['code_sha256'],assess=assess):
            raise ContractError('Campaign promotion evidence incomplete')
        status=_ref_status(p)
        # A matching ref is a cooperative observation; same-user modification
        # and concurrent external recovery are not authenticated.
        if status=='NEW':_final(store,r,rec,'SUPPORTED','recovered_existing_diagnostic_ref')
        elif status=='OLD':_final(store,r,rec,'INCONCLUSIVE','promotion_not_observed_no_replay')
        else:_final(store,r,rec,'UNCERTAIN','promotion_recovery_repository_drift')
    return inspect(store,check_id)
