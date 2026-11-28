"""Parallel implementation/integration qualification, built-in programs only.

Uses the same scheduling predicate as candidate execution plans. No imported
source is executed and no arbitrary project or Codex invocation is enabled.
Native same-user observations are cooperative, not a security boundary.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import subprocess
import sys
import tempfile
from .contracts import ContractError, encode, decode, digest
from .fixture_lab import FixtureRepo, doctor
from .execution_plan import compile_plan, ready_batch
from . import general_compilation as gc

DDL='''CREATE TABLE IF NOT EXISTS parallel_labs (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
 state TEXT NOT NULL CHECK(state IN ('RUNNING','FINISHED','UNCERTAIN')),
 generation INTEGER NOT NULL, result_ref BLOB, created TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS parallel_lab_one_active ON parallel_labs ((1))
 WHERE state IN ('RUNNING','UNCERTAIN');'''
BASE={'server.py':b'def records():\n    return ["alpha", "beta"]\n',
      'client.py':b'from server import records\ndef count():\n    return len(records())\n'}
SERVER=b'def records():\n    return ("alpha", "beta")\n'
CLIENT={'compatible':b'from server import records\ndef count():\n    return sum(1 for _ in records())\n',
        'incompatible':b'from server import records\ndef count():\n    items = records()\n    return len(items) if isinstance(items, list) else 0\n'}
SOURCE=b'''# Parallel lab specification (built-in, not user source)
Server refactor and client refactor may proceed independently.
The integrated command must display a record count of 2 for the fixed two-record input.
'''
ORACLE=b'2\n'
# The two workers cannot finish until each has observed the peer's ready file.
# These are fixed development fixtures; no untrusted worker program is invoked.
WRITER='''from pathlib import Path
import sys, time
file, data, marker, peer = sys.argv[1:]
Path(file).write_bytes(bytes.fromhex(data))
Path(marker).write_text("ready")
end=time.monotonic()+8
while not Path(peer).is_file():
    if time.monotonic()>end: raise SystemExit(9)
    time.sleep(0.01)
print("peer-observed")
'''


def init(store):store.db.executescript(DDL)


def assert_idle(store):
    from .admission import assert_idle as common
    common(store)


def plan():
    pkg={'obligations':[{'id':'SERVER','scope':'local'},{'id':'CLIENT','scope':'local'}],
         'relationships':[], 'claims':[{'id':'COUNT','obligation_ids':['SERVER','CLIENT']}],
         'issues':[], 'dispositions':[]}
    return compile_plan(pkg,groups={'A':['SERVER'],'B':['CLIENT']},compatible_pairs=[['A','B']],
                        resources={'A':['WORKTREE-A'],'B':['WORKTREE-B']},max_workers=2)


def _worker(repo,root,uid,path,filename,code):
    peer='B' if uid=='A' else 'A'
    # No shell and no inherited GIT_* routing. The subprocess is a known writer.
    proc=subprocess.run([sys.executable,'-I','-S','-c',WRITER,filename,code.hex(),
                         str(root/('ready-'+uid)),str(root/('ready-'+peer))],cwd=path,env=repo.env,
                        stdin=subprocess.DEVNULL,capture_output=True,timeout=12)
    if proc.returncode or proc.stdout!=b'peer-observed\n' or proc.stderr:raise ContractError('Parallel worker rendezvous failed')
    return {'unit_id':uid,'peer_observed':True,'exit_code':proc.returncode,'stdout_hex':proc.stdout.hex()}


def _tree(repo,rev,expected):
    inventory=repo.run('ls-tree','-r','--name-only','-z',rev).stdout.rstrip(b'\0').split(b'\0')
    if set(inventory)!={b'README.md',*(k.encode() for k in expected)}:raise ContractError('Unexpected fixture tree inventory')
    files={k:repo.run('show',rev+':'+k).stdout for k in expected}
    if files!=expected:raise ContractError('Fixture code differs from known expected bytes; will not execute')
    return files


def _verify(repo,rev,expected):
    files=_tree(repo,rev,expected)
    # Run only exact allowlisted built-in bytes materialized from the Git commit.
    with tempfile.TemporaryDirectory(prefix='seh-parallel-verify-') as td:
        root=Path(td)
        for k,v in files.items():(root/k).write_bytes(v)
        proc=subprocess.run([sys.executable,'-I','-S','-B','-c',
            'import sys; sys.path.insert(0, sys.argv[1]); from client import count; print(count())',td],
            cwd=root,env=repo.env,stdin=subprocess.DEVNULL,capture_output=True,timeout=8)
    return {'commit':rev,'tree':repo.head(rev+'^{tree}'),'file_sha256':{k:digest(v) for k,v in files.items()},
            'stdout_hex':proc.stdout.hex(),'stderr_hex':proc.stderr.hex(),'exit_code':proc.returncode,
            'oracle_stdout_hex':ORACLE.hex(),'outcome':'SUPPORTED' if proc.returncode==0 and proc.stdout==ORACLE and not proc.stderr else 'CONTRADICTED',
            'scope':'known fixed two-record workflow only'}


def _experiment(mode,record):
    if mode not in CLIENT:raise ContractError('Unknown built-in integration scenario')
    p=plan(); batch=ready_batch(p)['eligible_now']
    if batch!=['A','B']:raise ContractError('Fixture scheduler did not admit two compatible units')
    with tempfile.TemporaryDirectory(prefix='seh-parallel-git-') as td:
        root=Path(td);repo=FixtureRepo(root)
        for k,v in BASE.items():(repo.repo/k).write_bytes(v)
        repo.run('add','--',*BASE);repo.run('commit','-qm','Baseline workflow')
        old=repo.base;repo.base=repo.head('HEAD')
        if not repo.cas(old,repo.base):raise ContractError('Fixture base ref changed')
        initial=repo.base;baseline=_verify(repo,initial,BASE)
        if baseline['outcome']!='SUPPORTED':raise ContractError('Baseline fixture oracle failed')
        tasks={'A':('server.py',SERVER),'B':('client.py',CLIENT[mode])};worktrees={}
        for u in batch:
            path=root/('worktree-'+u);repo.run('worktree','add','--quiet','--detach',str(path),initial);worktrees[u]=path
        record('parallel_workers_intent',{'scenario':mode,'base':initial,'units':batch})
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures={u:pool.submit(_worker,repo,root,u,worktrees[u],*tasks[u]) for u in batch}
            observations={u:f.result() for u,f in futures.items()}
        candidates={}
        for u in batch:
            name,code=tasks[u];path=worktrees[u]
            repo.run('add','--',name,cwd=path);repo.run('commit','-qm','Candidate '+u,cwd=path)
            rev=repo.run('rev-parse','HEAD',cwd=path).stdout.decode().strip()
            if repo.head(rev+'^')!=initial or repo.run('status','--porcelain',cwd=path).stdout:raise ContractError('Unexpected candidate parent or dirty workspace')
            if repo.run('diff','--name-only',initial,rev).stdout.decode().splitlines()!=[name]:raise ContractError('Unexpected candidate change inventory')
            evidence=_verify(repo,rev,{**BASE,name:code})
            candidates[u]={'base':initial,'commit':rev,'changed_paths':[name],'worker':observations[u],'local_evidence':evidence}
        if any(c['local_evidence']['outcome']!='SUPPORTED' for c in candidates.values()):raise ContractError('Invalid branch-level fixture control')
        record('parallel_candidates_captured',{'scenario':mode,'candidates':candidates})
        # Single promotion authority; verify again after integration, even for the
        # first candidate, then CAS from the observed current head.
        head=initial;accepted=[];decisions=[]
        for u in batch:
            c=candidates[u];base=head;stale=c['base']!=base
            if stale:
                # Real cherry-pick, no textual conflict expected. Reuse neither
                # branch evidence nor stale head authority for the integrated tree.
                path=root/('integrate-'+u);repo.run('worktree','add','--quiet','--detach',str(path),base)
                result=repo.run('cherry-pick',c['commit'],cwd=path,check=False)
                if result.returncode:raise ContractError('Unexpected textual conflict in known fixture')
                integrated=repo.run('rev-parse','HEAD',cwd=path).stdout.decode().strip()
                if repo.head(integrated+'^')!=base or repo.run('status','--porcelain',cwd=path).stdout:raise ContractError('Integrated candidate is not stable')
            else:integrated=c['commit']
            expected={**BASE,**{tasks[k][0]:tasks[k][1] for k in [*accepted,u]}}
            ev=_verify(repo,integrated,expected)
            decision={'unit_id':u,'original_base':c['base'],'integration_base':base,'stale_branch':stale,
                      'integrated_commit':integrated,'textual_conflict':False,'integrated_evidence':ev,'promoted':False}
            if ev['outcome']=='SUPPORTED':
                record('parallel_promotion_intent',{'scenario':mode,'unit_id':u,'old_head':base,'new_head':integrated,'evidence':ev})
                if repo.head(repo.ref)!=base or not repo.cas(base,integrated) or repo.head(repo.ref)!=integrated:raise ContractError('Disposable head compare-and-set failed')
                head=integrated;accepted.append(u);decision['promoted']=True
                record('parallel_promotion_receipt',{'scenario':mode,'unit_id':u,'head':head})
            else:record('parallel_candidate_rejected',{'scenario':mode,'unit_id':u,'preserved_head':base,'evidence':ev})
            decisions.append(decision)
        if repo.head(repo.ref)!=head:raise ContractError('Unexpected final fixture head')
        # Check the final working head independently, not the rejected candidate.
        final=_verify(repo,head,{**BASE,**{tasks[k][0]:tasks[k][1] for k in accepted}})
        if final['outcome']!='SUPPORTED':raise ContractError('Previously supported checkpoint regressed')
        return {'scenario':mode,'initial_head':initial,'baseline_evidence':baseline,'candidates':candidates,
                'decisions':decisions,'final_head':head,'final_evidence':final,'promoted_units':accepted,
                'pending_units':sorted(set(batch)-set(accepted)), 'fixture_outcome':'SUPPORTED' if len(accepted)==len(batch) else 'INCOMPLETE',
                'parallel_overlap_observed':all(x['peer_observed'] for x in observations.values())}


def run(store,run_id,boundary,*,after_intent=lambda:None):
    """Run the exact built-in two-scenario campaign. Durable diagnostic only."""
    from .store import new_id,now
    from .semantic_analysis import _all_idle
    gc._local(boundary)
    if not doctor()['fixture_lab_available']:raise ContractError('Parallel lab requires Linux and Git')
    jid=new_id('PAR')
    with store.tx():
        _all_idle(store)
        for table in ('trials','candidate_checks','semantic_jobs'):
            if store.db.execute(f"SELECT 1 FROM {table} WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED')",(run_id,)).fetchone():
                raise ContractError('Resolve prepared or authorized execution before starting the diagnostic')
        snap=store.snapshot(run_id);gen=snap['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run_id))
        store.db.execute('INSERT INTO parallel_labs VALUES(?,?,?,?,?,?)',(jid,run_id,'RUNNING',gen,None,now()))
        from .recovery import record_origin
        record_origin(store,'parallel_labs',jid)
        store._event(run_id,gen,'parallel_lab_started',{'lab_id':jid,'plan':plan(),'source_sha256':digest(SOURCE),'authority':'diagnostic_only'})
    def guard():
        row=store.db.execute('SELECT state,generation FROM parallel_labs WHERE id=?',(jid,)).fetchone()
        s=store.db.execute('SELECT generation FROM runs WHERE id=?',(run_id,)).fetchone()
        if row is None or row['state']!='RUNNING' or row['generation']!=gen or s is None:raise ContractError('Stale parallel lab result')
        # The lab uses only a fixed internal source/plan, not this session's review.
        # Read/report requests may advance the session generation without changing it.
        return s['generation']
    def record(kind,details):
        with store.tx():
            current_gen=guard();store._event(run_id,current_gen,kind,{'lab_id':jid,**details})
    try:
        after_intent()
        results={mode:_experiment(mode,record) for mode in CLIENT}
        # Fixed negative control must actually fail combined verification; a
        # successful trial with missing defect detection is not a qualified result.
        good,bad=results['compatible'],results['incompatible']
        if good['promoted_units']!=['A','B'] or bad['promoted_units']!=['A'] or bad['decisions'][1]['integrated_evidence']['outcome']!='CONTRADICTED':
            raise ContractError('Parallel campaign failed its independent controls')
        with store.tx():
            current_gen=guard();report={'lab_id':jid,'run_ref':run_id,'generation':gen,'recorded_at_generation':current_gen,'fixture_source':SOURCE.decode(),
              'fixture_plan':plan(),'results':results,'production_dispatch':False,'production_acceptance':'NOT_EVALUATED',
              'limitations':['Built-in writers and programs only, not Codex.','No user repository is targeted; temporary Git repositories are removed on normal exit.',
                             'Same-user evidence is cooperative; no protected assurance.','No general conflict resolution or crash replay.']}
            ref=store._put('parallel_lab_report',encode(report))
            store.db.execute("UPDATE parallel_labs SET state='FINISHED',result_ref=? WHERE id=?",(encode(ref),jid))
            store._event(run_id,current_gen,'parallel_lab_finished',{'lab_id':jid,'result_ref':ref})
        return report
    except BaseException:
        with store.tx():
            store.db.execute("UPDATE parallel_labs SET state='UNCERTAIN' WHERE id=? AND state='RUNNING'",(jid,))
            current_gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(run_id,)).fetchone()[0]
            store._event(run_id,current_gen,'parallel_lab_uncertain',{'lab_id':jid})
        raise


def latest(store,run_id):
    row=store.db.execute('SELECT * FROM parallel_labs WHERE run_id=? ORDER BY rowid DESC LIMIT 1',(run_id,)).fetchone()
    if row is None:return None
    ref=decode(row['result_ref']) if row['result_ref'] else None
    report=decode(store.artifact(ref,'parallel_lab_report')) if ref else None
    if report and (report['lab_id']!=row['id'] or report['run_ref']!=run_id):raise ContractError('Parallel lab result identity mismatch')
    return {'id':row['id'],'state':row['state'],'result_ref':ref,'result':report}
