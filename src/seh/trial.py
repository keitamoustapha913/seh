"""Operator-authorized, disposable Codex qualification trial, NOT production dispatch.

The parent run remains review_required and all conformance claims remain unevaluated.
Same-user state is cooperative, not a tamper-resistant authority boundary.
"""
from pathlib import Path
import os
import stat
import sys
import platform
import shutil
from .agent import CodexAdapter, supervise, file_identity, config_identity
from .contracts import ContractError, LocalBoundary, data, decode, digest, encode
from .context import preview, validate_preview
from .fixture_lab import FixtureRepo, doctor
from .store import new_id, now
from . import __version__, campaigns, activity

TRIAL_DDL = '''
CREATE TABLE IF NOT EXISTS trials (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
 state TEXT NOT NULL CHECK(state IN ('PREPARED','AUTHORIZED','LAUNCH_INTENT','RUNNING','CAPTURED','FAILED','UNCERTAIN','DISCARDED')),
 generation INTEGER NOT NULL, fence TEXT NOT NULL, plan_ref BLOB NOT NULL,
 approval_ref BLOB, result_ref BLOB, pid INTEGER, created TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS trial_one_active ON trials ((1))
 WHERE state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN');
CREATE UNIQUE INDEX IF NOT EXISTS trial_one_preparation ON trials(run_id)
 WHERE state IN ('PREPARED','AUTHORIZED');
'''
ACTIVE = ('LAUNCH_INTENT','RUNNING','UNCERTAIN')
LIMIT = 3
LIMIT_BYTES = 16_000_000
LIMIT_FILES = 1000
POLICY = {'kind':'experimental_disposable_trial','authority':'cooperative_local_operator',
          'production_dispatch':False,'production_acceptance':False,
          'candidate_execution':False,'automatic_retry':False,'max_attempts_per_run':LIMIT,
          'max_active_workers':1,'timeout_seconds':180,
          'scope':'generated Git repository, bundled source and reviewed operationalizations only',
          'limitations':['No security boundary or proof of effective permissions, login connectivity or backend authenticity.',
          'No escaped descendant or external effect containment. No automatic re-dispatch after uncertainty.',
          'Controller does not independently execute generated code or promote a Git ref in this increment.']}


def init_trials(store):
    store.db.executescript(TRIAL_DDL)


def local(boundary):
    if not isinstance(boundary,LocalBoundary) or boundary.channel!='selected_action' or boundary.actor!='local-operator':
        raise ContractError('Trial requires explicitly selected local operator action')


def _workspace(store, trial_id):
    # Generated identity, never a user-provided project path.
    if not isinstance(trial_id,str) or not trial_id.startswith('TRY-') or len(trial_id)!=36 or any(c not in '0123456789abcdef' for c in trial_id[4:]):
        raise ContractError('Invalid trial identity')
    parent=store.path.resolve().parent/'trial-workspaces'
    if parent.is_symlink(): raise ContractError('Unexpected symlink in trial workspace parent')
    return parent/trial_id


def inventory(root, *, git_metadata=False, content=False):
    """Bounded regular-file snapshot; no symlink following or Git-config execution.

    Metadata/stat stability checks reduce accidental races, not malicious same-user TOCTOU.
    """
    root=Path(root)
    if not root.is_dir() or root.is_symlink(): raise ContractError('Trial workspace unavailable')
    def unreadable_directory(error):
        raise error

    out=[]; total=0; count=0
    for path, dirs, files in os.walk(root, onerror=unreadable_directory, followlinks=False):
        dirs.sort(); files.sort()
        if Path(path)==root and not git_metadata:
            dirs[:]=[d for d in dirs if d!='.git']
            if '.git' in files: raise ContractError('Unexpected Git metadata file')
        for d in dirs:
            count+=1
            p=Path(path)/d
            if p.is_symlink() or not p.is_dir(): raise ContractError('Unsupported directory in candidate')
        for name in files:
            p=Path(path)/name; count+=1
            if count>LIMIT_FILES: raise ContractError('Workspace inventory limit exceeded')
            st=p.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_size>LIMIT_BYTES-total:
                raise ContractError('Unsupported file or workspace byte budget exceeded')
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                opened=os.fstat(f.fileno())
                if not stat.S_ISREG(opened.st_mode) or (st.st_ino,st.st_dev)!=(opened.st_ino,opened.st_dev):
                    raise ContractError('Workspace file changed before read')
                raw=f.read(LIMIT_BYTES-total+1)
            after=p.lstat()
            if len(raw)!=st.st_size or (st.st_ino,st.st_dev,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_ino,after.st_dev,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                raise ContractError('Workspace changed during capture')
            total+=len(raw)
            item={'path':p.relative_to(root).as_posix(),'sha256':digest(raw),'size':len(raw),'mode':stat.S_IMODE(st.st_mode)}
            if content: item['content_hex']=raw.hex()
            out.append(item)
        if count>LIMIT_FILES: raise ContractError('Workspace inventory limit exceeded')
    return sorted(out,key=lambda x:x['path'])


def runtime_identity():
    root=Path(__file__).parent
    return {'application_version':__version__,'platform':sys.platform,'kernel':platform.release(),
            'machine':platform.machine(),'python_version':sys.version.split()[0],
            'python':file_identity(sys.executable),'git':file_identity(shutil.which('git')),
            'module_digests':{p.name:digest(p.read_bytes()) for p in sorted(root.glob('*.py'))}}


def _prompt(packet, campaign=None, repair=None):
    # Build a separate trial contract. The original candidate preview remains an
    # immutable record, but its production dispatch flag is not an instruction
    # to the worker. No normative fields are dropped or summarized.
    original=packet['payload']
    payload={key:original[key] for key in ('run_ref','generation','baseline_ref','policy_ref',
            'source_ref','exact_source_utf8','mandatory_inventory','candidate_contract')}
    payload['scope']='disposable_transport_trial_only'
    if campaign is not None: payload['reviewable_verification_campaign']=campaign
    if repair is not None: payload['independent_remediation_feedback']=repair
    delivery={'payload':payload,'source_preview_sha256':packet['sha256'],'sha256':digest(encode(payload))}
    return ('Implement the supplied bundled qualification specification in this generated repository. '+
      ('Produce a standalone Python standard-library tool.py satisfying the specification for valid inputs, not hardcoded examples. All campaign scenarios must pass. ' if campaign is not None else 'Produce a standalone Python standard-library tool.py accepting the exact reviewed scenario. ')+
      'The context is authorized for this single trial by the operator outside this packet; '
      'its candidate-contract status describes provenance, not a request to defer implementation. '
      'The requested output and scenario are operator-reviewed operationalizations. '
      'Do not deploy, push, change the authority records, or access unrelated host data. '
      'Your final message is not acceptance evidence. All obligations remain binding.\n'
      'EXACT REVIEWED CONTEXT PACKET (JSON):\n'+encode(delivery).decode('utf-8'))


def _row(store,trial_id):
    r=store.db.execute('SELECT * FROM trials WHERE id=?',(trial_id,)).fetchone()
    if r is None: raise ContractError('Unknown trial')
    return dict(r)


def trials(store,run_id):
    store.snapshot(run_id)
    return [{k:r[k] for k in ('id','state','generation','pid','created')} for r in store.db.execute(
        'SELECT * FROM trials WHERE run_id=? ORDER BY created DESC',(run_id,))]


def inspect(store,trial_id):
    r=_row(store,trial_id); plan=decode(store.artifact(decode(r['plan_ref']),'trial_plan'))
    result=decode(store.artifact(decode(r['result_ref']),'trial_result')) if r['result_ref'] else None
    return {'id':r['id'],'state':r['state'],'generation':r['generation'],'plan':plan,
            'plan_ref':decode(r['plan_ref']),'approval_ref':decode(r['approval_ref']) if r['approval_ref'] else None,
            'result':result,'qualification':'NOT_QUALIFIED','production_acceptance':'NOT_EVALUATED'}


def _advance(store,r,new_state,*,gen=None,approval=None,result=None,pid=None):
    # Internal state change; callers validate legal transitions and revision fences.
    allowed={'PREPARED':{'AUTHORIZED','DISCARDED'},'AUTHORIZED':{'LAUNCH_INTENT','DISCARDED'},
             'LAUNCH_INTENT':{'RUNNING','UNCERTAIN'},'RUNNING':{'CAPTURED','FAILED','UNCERTAIN'}}
    if new_state not in allowed.get(r['state'],set()):
        raise ContractError('Unsupported transition')
    cur=store.db.execute('UPDATE trials SET state=?,generation=?,approval_ref=COALESCE(?,approval_ref),result_ref=COALESCE(?,result_ref),pid=COALESCE(?,pid) WHERE id=? AND state=? AND fence=? AND generation=?',
        (new_state,r['generation'] if gen is None else gen,encode(approval) if approval else None,encode(result) if result else None,pid,r['id'],r['state'],r['fence'],r['generation']))
    if cur.rowcount!=1: raise ContractError('Stale trial state')


def _current(store,r,plan):
    s=store.snapshot(r['run_id'])
    if (s['generation']!=r['generation'] or s['baseline_ref']!=plan['baseline_ref']
        or s['policy_ref']!=plan['policy_ref'] or s['source_ref']!=plan['source_ref']):
        raise ContractError('Stale trial generation or authority revision')
    if plan['trial_policy']!=POLICY or plan['workspace']!=str(_workspace(store,r['id'])/'repo'):
        raise ContractError('Trial policy or workspace identity mismatch')
    return s


def prepare(store,run_id,boundary,profile='configured',*,adapter=None,campaign_id=campaigns.LEGACY,repair_check_id=None,_precondition=None):
    local(boundary); adapter=adapter or CodexAdapter()
    # Refuse unsupported source BEFORE even invoking the selected backend probe.
    packet=preview(store,run_id)
    if not doctor()['fixture_lab_available']: raise ContractError('Linux and Git required')
    suite=None if campaign_id==campaigns.LEGACY else campaigns.load(campaign_id)
    if repair_check_id is not None and suite is None:raise ContractError('Remediation requires multi-scenario campaign')
    from .admission import assert_idle as admission_idle
    admission_idle(store)
    cap=adapter.probe(profile)
    tid=new_id('TRY'); root=_workspace(store,tid)
    with store.tx():
        s=store.snapshot(run_id); validate_preview(store,run_id,packet)
        from .candidate_verification import assert_idle
        assert_idle(store)
        if _precondition is not None:_precondition()
        if store.db.execute("SELECT 1 FROM candidate_checks WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED')",(run_id,)).fetchone():
            raise ContractError('Review or discard pending candidate verification first')
        if store.db.execute("SELECT 1 FROM trials WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED')",(run_id,)).fetchone():
            raise ContractError('Review or discard existing trial first')
        if store.db.execute('SELECT count(*) FROM trials WHERE run_id=?',(run_id,)).fetchone()[0]>=LIMIT:
            raise ContractError('Trial preparation budget exhausted')
        repair=None;seed=None
        if repair_check_id is not None:
            from .remediation import packet as repair_packet
            repair,seed=repair_packet(store,repair_check_id,run_id)
            if repair['backend_profile']!=profile:raise ContractError('Remediation cannot silently change execution permissions')
            latest=store.db.execute('SELECT id FROM trials WHERE run_id=? ORDER BY created DESC LIMIT 1',(run_id,)).fetchone()
            if not latest or latest['id']!=repair['parent_trial_id']:raise ContractError('Only the latest rejected trial can be remediated')
        root.mkdir(parents=True,mode=0o700,exist_ok=False)
        repo=FixtureRepo(root)
        if repair is not None:
            path=repo.repo/'tool.py';path.write_bytes(seed);path.chmod(repair['seed_mode'])
            repo.run('add','--','tool.py');repo.run('commit','-qm','Exact rejected candidate for remediation')
            repo.base=repo.head('HEAD')
        base_inventory=inventory(repo.repo,git_metadata=True)
        base_snapshot=inventory(repo.repo,content=True)
        if [{k:v for k,v in x.items() if k!='content_hex'} for x in base_snapshot]!=[x for x in base_inventory if not x['path'].startswith('.git/')]:
            raise ContractError('Baseline snapshot does not match prepared inventory')
        plan={'base_snapshot':base_snapshot,'trial_id':tid,'run_id':run_id,'baseline_ref':s['baseline_ref'],'policy_ref':s['policy_ref'],
              'source_ref':s['source_ref'],'context':packet,'prompt':_prompt(packet,suite,repair),'workspace':str(repo.repo),
              'base_commit':repo.base,'base_inventory':base_inventory,
              'backend':cap,'runtime':runtime_identity(),'trial_policy':POLICY,'prepared_from_generation':s['generation']}
        if suite is not None:plan.update(campaign_id=campaign_id,campaign=suite,campaign_sha256=digest(encode(suite)))
        if repair is not None:plan['remediation']=repair
        ref=store._put('trial_plan',encode(plan)); gen=s['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run_id))
        store.db.execute('INSERT INTO trials VALUES(?,?,?,?,?,?,?,?,?,?)',
            (tid,run_id,'PREPARED',gen,new_id('FENCE'),encode(ref),None,None,None,now()))
        store._event(run_id,gen,'trial_prepared',{'trial_id':tid,'plan_ref':ref,'backend_kind':cap['kind']})
    return inspect(store,tid)


def challenge(record):
    return 'AUTHORIZE '+record['plan_ref']['sha256'][:16]


def authorize(store,trial_id,boundary,*,reviewed_plan_ref,confirmation,activity_review=None,activity_confirmation=None):
    local(boundary)
    with store.tx():
        from .admission import assert_idle as admission_idle
        admission_idle(store)
        r=_row(store,trial_id); record=inspect(store,trial_id); plan=record['plan']
        if r['state']!='PREPARED': raise ContractError('Trial is not awaiting authorization')
        from .write_probe import assert_trial_eligible
        assert_trial_eligible(store,trial_id)
        s=_current(store,r,plan)
        if reviewed_plan_ref!=record['plan_ref'] or confirmation!=challenge(record):
            raise ContractError('Exact reviewed plan and explicit confirmation required')
        retention=activity.validate_review(store,record,activity_review,activity_confirmation) if activity_review is not None else None
        if activity_review is None and activity_confirmation is not None:raise ContractError('Activity review missing')
        approval=store._put('trial_approval',encode({'trial_id':trial_id,'plan_ref':record['plan_ref'],
            'actor':boundary.actor,'channel':boundary.channel,'generation':r['generation'],
            'purpose':'single_disposable_agent_trial','production_dispatch':False,'production_acceptance':False,
            'candidate_execution':False,'trust':'cooperative','approved_at':now(),
            **({'activity_retention':retention} if retention is not None else {})}))
        gen=s['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,r['run_id']))
        _advance(store,r,'AUTHORIZED',gen=gen,approval=approval)
        store._event(r['run_id'],gen,'trial_authorized',{'trial_id':trial_id,'approval_ref':approval})
    return inspect(store,trial_id)


def discard(store,trial_id,boundary):
    local(boundary)
    with store.tx():
        r=_row(store,trial_id)
        if r['state'] not in ('PREPARED','AUTHORIZED'): raise ContractError('Only unlaunched trial can be discarded; uncertain attempts require recovery')
        s=store.snapshot(r['run_id']); gen=s['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,r['run_id']))
        _advance(store,r,'DISCARDED',gen=gen)
        store._event(r['run_id'],gen,'trial_discarded',{'trial_id':trial_id})
    return inspect(store,trial_id)


def launch(store,trial_id,boundary,*,cancelled=lambda:False,adapter=None,runner=supervise,live=None):
    local(boundary); adapter=adapter or CodexAdapter()
    # Check all approved inputs again before recording launch intent. No re-use of a consumed approval.
    r=_row(store,trial_id); rec=inspect(store,trial_id); plan=rec['plan']
    if r['state']!='AUTHORIZED': raise ContractError('No current single-use trial authorization')
    if runtime_identity()!=plan['runtime']:
        raise ContractError('Runtime changed; re-review required')
    from .admission import assert_idle as admission_idle
    admission_idle(store)
    if adapter.probe(plan['backend']['profile'])!=plan['backend']:
        raise ContractError('Backend capabilities or selected configuration changed; re-review required')
    with store.tx():
        r=_row(store,trial_id); s=_current(store,r,plan)
        from .candidate_verification import assert_idle
        assert_idle(store)
        if r['state']!='AUTHORIZED' or not r['approval_ref']: raise ContractError('Authorization missing or consumed')
        from .write_probe import assert_trial_eligible
        assert_trial_eligible(store,trial_id)
        a=decode(store.artifact(decode(r['approval_ref']),'trial_approval'))
        if (a['trial_id']!=trial_id or a['plan_ref']!=rec['plan_ref'] or a['generation']!=r['generation']-1 or a['purpose']!='single_disposable_agent_trial'):
            raise ContractError('Authorization does not bind to current trial')
        retention=a.get('activity_retention')
        if retention is not None:
            prior=dict(rec,state='PREPARED',generation=r['generation']-1)
            activity.validate_review(store,prior,retention,activity.challenge(retention))
        suite=None if plan.get('campaign_id',campaigns.LEGACY)==campaigns.LEGACY else campaigns.load(plan['campaign_id'])
        if suite is not None and (plan.get('campaign')!=suite or plan.get('campaign_sha256')!=digest(encode(suite))):
            raise ContractError('Trial verification campaign changed')
        repair=plan.get('remediation')
        if repair is not None:
            from .remediation import packet as repair_packet
            expected,seed=repair_packet(store,repair['parent_check_id'],r['run_id'])
            if expected!=repair or repair['backend_profile']!=plan['backend']['profile'] or digest(seed)!=repair['seed_code_sha256']:
                raise ContractError('Remediation authority or seed changed')
        if plan['prompt']!=_prompt(plan['context'],suite,repair) or plan['context']['payload']['baseline_ref']!=s['baseline_ref']:
            raise ContractError('Context transport identity mismatch')
        # Stored packet was checked when prepared; rederive the original generation's
        # exact context against current immutable inputs, excluding only generation.
        current=preview(store,r['run_id']); current['payload']['generation']=plan['prepared_from_generation']
        current['sha256']=digest(encode(current['payload'])); current['size_bytes']=len(encode(current['payload']))
        if current!=plan['context']: raise ContractError('Mandatory context changed')
        if inventory(plan['workspace'],git_metadata=True)!=plan['base_inventory']:
            raise ContractError('Prepared workspace changed; re-review required')
        if cancelled(): raise ContractError('Cancelled before launch')
        gen=s['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,r['run_id']))
        _advance(store,r,'LAUNCH_INTENT',gen=gen)
        from .recovery import record_origin
        record_origin(store,'trials',trial_id)
        store._event(r['run_id'],gen,'trial_launch_intent',{'trial_id':trial_id,'fence':r['fence'],'plan_ref':rec['plan_ref']})
    fence=r['fence']
    def active(states):
        row=_row(store,trial_id)
        if row['fence']!=fence or row['state'] not in states: raise ContractError('Late or fenced trial result')
        _current(store,row,plan)
        return row
    def check_backend_identity():
        executable=plan['backend']['executable']
        if file_identity(executable['path'])!=executable or config_identity()!=plan['backend']['config']:
            raise ContractError('Backend identity changed before process launch')
    def started(pid):
        with store.tx():
            row=active(('LAUNCH_INTENT',))
            check_backend_identity()
            _advance(store,row,'RUNNING',pid=pid)
            store._event(row['run_id'],row['generation'],'trial_process_started',{'trial_id':trial_id,'pid':pid,'fence':fence})
    def event(e):
        with store.tx():
            row=active(('RUNNING',))
            activity.append(store,row['run_id'],row['generation'],trial_id,e,trial=True,allow_text=retention is not None)
    try:
        check_backend_identity()
        # The default supervisor releases the backend only after the bound
        # Store transaction revalidates authority and commits the process receipt.
        release_gate = {'gate': lambda identity: started(identity['pid'])} if runner is supervise else {}
        obs=runner(adapter.argv(plan['backend'],plan['prompt']),plan['workspace'],
                   timeout_seconds=POLICY['timeout_seconds'],cancelled=cancelled,started=started,event=event,
                   **release_gate,
                   **({'live':live} if live is not None else {}),**({'retain_activity':True} if retention is not None else {}))
        outcome='FAILED'; candidate=None; capture_error=None; capture_detail=None
        if obs['quiescence']!='observed_group_absent': outcome='UNCERTAIN'
        elif obs['reason'] is None and obs['exit_code']==0 and obs['telemetry']['terminal_success']:
            try:
                items=inventory(plan['workspace'],content=True)
                second=inventory(plan['workspace'],content=True)
                if items!=second: raise ContractError('Candidate changed between captures')
                if not any(x['path']=='tool.py' for x in items): raise ContractError('Required candidate tool.py missing')
                # Capture exact materialization; no executing generated code and no Git
                # commands in agent-mutated repository. Extra files remain visible.
                candidate={'base_commit':plan['base_commit'],'files':items,'snapshot_sha256':digest(encode(items)),
                   'identity_kind':'workspace_bytes_not_verified_git_commit','verification':'NOT_EVALUATED'}
                outcome='CAPTURED'
            except (OSError,ValueError) as e:
                capture_error=type(e).__name__
                if isinstance(e,PermissionError):
                    capture_detail='The operating system denied access during candidate capture.'
                else:
                    capture_detail=str(e)[:500] if isinstance(e,ContractError) else 'Filesystem observation failed (see exception category)'
        with store.tx():
            row=active(('RUNNING',))
            result={'trial_id':trial_id,'plan_ref':rec['plan_ref'],'backend_kind':plan['backend']['kind'],
                   'execution':obs,'candidate':candidate,'capture_error':capture_error,
                   'capture_detail':capture_detail,
                   'outcome':outcome,'production_acceptance':'NOT_EVALUATED','qualification':'NOT_QUALIFIED'}
            out=store._put('trial_result',encode(result));_advance(store,row,outcome,result=out)
            store._event(row['run_id'],row['generation'],'trial_finished',{'trial_id':trial_id,'result_ref':out,'outcome':outcome})
    except BaseException as e:
        # Launch intent without a safely committed terminal observation is uncertain.
        # Preserve the single active slot; never infer that a prior PID is safe to kill.
        with store.tx():
            row=_row(store,trial_id)
            if row['fence']==fence and row['state'] in ('LAUNCH_INTENT','RUNNING'):
                out=store._put('trial_result',encode({'trial_id':trial_id,'outcome':'UNCERTAIN',
                    'error_type':type(e).__name__,'backend_kind':plan['backend']['kind'],
                    'candidate':None,'production_acceptance':'NOT_EVALUATED','qualification':'NOT_QUALIFIED'}))
                _advance(store,row,'UNCERTAIN',result=out)
                store._event(row['run_id'],row['generation'],'trial_uncertain',{'trial_id':trial_id,'result_ref':out})
        raise
    return inspect(store,trial_id)
