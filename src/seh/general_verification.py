"""Reviewed, finite CLI observation campaigns for general candidate VIR records.

Native cooperative diagnostics only. No agent output may authorize execution, no
candidate-supplied oracle, no production checkpoint or claim of semantic approval.
The controller is the only writer of job/worker transitions; scenario workers
have distinct disposable directories and return observations, not authority.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
from pathlib import Path
import os
import re
import stat
import sys
import tempfile
import threading
from .contracts import ContractError, decode, digest, encode
from . import general_compilation as gc, oracle_v2 as ov
from .candidate_verification import observe, CODE_LIMIT
from .fixture_lab import CHANGES, LOSS
from .agent import file_identity
from .store import new_id, now

MAX_CASES = 12
MAX_WORKERS = 4
MAX_JOBS = 12
MAX_CONTRACT_BYTES = 200_000
ID = re.compile(r'[A-Za-z][A-Za-z0-9_.:-]{0,63}\Z')
KINDS = {'stdout_utf8': 'cli', 'stderr_utf8': 'cli', 'exit_code': 'cli', 'target_unchanged': 'filesystem'}
ACTIVE = ('RUNNING','UNCERTAIN')
DDL = '''
CREATE TABLE IF NOT EXISTS general_checks (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
 state TEXT NOT NULL CHECK(state IN ('PREPARED','AUTHORIZED','RUNNING','FINISHED','INCONCLUSIVE','UNCERTAIN','DISCARDED')),
 plan_ref BLOB NOT NULL, approval_ref BLOB, result_ref BLOB, created TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS general_check_active ON general_checks((1)) WHERE state IN ('RUNNING','UNCERTAIN');
CREATE TABLE IF NOT EXISTS general_check_workers (
 job_id TEXT NOT NULL REFERENCES general_checks(id), case_id TEXT NOT NULL,
 attempt_id TEXT NOT NULL UNIQUE,
 state TEXT NOT NULL CHECK(state IN ('PENDING','LAUNCH_INTENT','COLLECTED','SKIPPED','UNCERTAIN')),
 result_ref BLOB, PRIMARY KEY(job_id,case_id));
'''


def init(store):
    store.db.executescript(DDL)


def assert_idle(store):
    from .admission import assert_idle as common
    common(store)


def _keys(value, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ContractError('Unexpected executable contract fields')


def _text(value, max_bytes, *, nonempty=False):
    if type(value) is not str or '\0' in value or (nonempty and not value):
        raise ContractError('Invalid text field')
    try:
        if len(value.encode('utf-8')) > max_bytes: raise ContractError('Text exceeds byte budget')
    except UnicodeEncodeError as exc: raise ContractError('Invalid UTF-8 text') from exc
    return value


def validate(contract, review):
    v2=type(contract) is dict and contract.get('schema_version')==ov.PROFILE
    _keys(contract, 'schema_version review_ref max_workers cases'+(' global_target_claims variant_expectations' if v2 else ''))
    kinds_allowed={**KINDS,**ov.KINDS} if v2 else KINDS
    if contract['schema_version'] not in ('cli-observations-0.1',ov.PROFILE) or contract['review_ref'] != review['package_ref']:
        raise ContractError('Contract must pin the exact current review')
    if type(contract['max_workers']) is not int or not 1 <= contract['max_workers'] <= MAX_WORKERS:
        raise ContractError('Unsupported verification worker count')
    if type(contract['cases']) is not list or not 1 <= len(contract['cases']) <= MAX_CASES:
        raise ContractError('Unsupported verification case count')
    claims = {c['id']: c for c in review['package']['claims']}
    case_ids=set(); mapped=set()
    for case in contract['cases']:
        _keys(case,'id argv target initial_content timeout_seconds checks'+(' oracle_profile' if v2 else ''))
        if v2 and not ov.enabled(case):raise ContractError('Exact case oracle profile required')
        sid=case['id']
        if type(sid) is not str or not ID.fullmatch(sid) or sid in case_ids: raise ContractError('Invalid or duplicate case identity')
        case_ids.add(sid)
        args=case['argv']
        if type(args) is not list or len(args)>24: raise ContractError('Unsupported argv')
        for a in args: _text(a,512)
        target=_text(case['target'],160,nonempty=True)
        if target in ('.','..','tool.py','home','tmp') or any(c in target for c in '/\\\r\n') or target.startswith('-'):
            raise ContractError('Target must be a distinct regular basename')
        _text(case['initial_content'],4096)
        if type(case['timeout_seconds']) is not int or not 1<=case['timeout_seconds']<=10: raise ContractError('Unsupported timeout')
        checks=case['checks']
        if type(checks) is not list or not 1<=len(checks)<=len(kinds_allowed):raise ContractError('Missing or excessive typed assertions')
        seen=set();kinds=set()
        for check in checks:
            _keys(check,'claim_id kind expected')
            cid,kind,v=check['claim_id'],check['kind'],check['expected']
            if type(cid) is not str or cid not in claims or cid in seen or type(kind) is not str or kind not in kinds_allowed or kind in kinds:
                raise ContractError('Unknown, duplicate or unsupported claim/assertion')
            if claims[cid]['method'] != kinds_allowed[kind]: raise ContractError('Assertion method does not match VIR claim')
            seen.add(cid);kinds.add(kind);mapped.add(cid)
            if kind in ov.KINDS:ov.validate_expected(kind,v)
            elif kind in ('stdout_utf8','stderr_utf8'): _text(v,16_000)
            elif kind=='exit_code' and (type(v) is not int or not 0<=v<=125):raise ContractError('Invalid expected exit status')
            elif kind=='target_unchanged' and v is not True:raise ContractError('Only positive no-mutation assertion is supported')
        if v2:ov.validate_case(case)
    if v2:
        ov.validate_globals(contract,review)
        if type(contract['variant_expectations']) is not dict or not contract['variant_expectations']:raise ContractError('Reviewed variant expectations required')
    if len(encode(contract))>MAX_CONTRACT_BYTES:raise ContractError('Verification contract exceeds byte budget')
    return {'mapped_claim_ids':sorted(mapped),'unmapped_claim_ids':sorted(set(claims)-mapped),
            'unmapped_obligation_ids':sorted({o['id'] for o in review['package']['obligations']}-
               {oid for cid in mapped for oid in claims[cid]['obligation_ids']})}


def read_selected(path, limit):
    """Read explicitly selected regular file once; no following a leaf symlink."""
    p=Path(path).expanduser()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size>limit:raise ContractError('Selected file must be bounded and regular')
        raw=f.read(limit+1);after=os.fstat(f.fileno())
        if len(raw)!=before.st_size or len(raw)>limit or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ContractError('Selected file changed while reading')
    return raw


def inspect(store, jid):
    row=store.db.execute('SELECT * FROM general_checks WHERE id=?',(jid,)).fetchone()
    if row is None:raise ContractError('Unknown general verification job')
    out={k:row[k] for k in ('id','run_id','state','created')}
    for name in ('plan','approval','result'):
        ref=decode(row[name+'_ref']) if row[name+'_ref'] else None
        out[name+'_ref']=ref
        out[name]=decode(store.artifact(ref,'general_check_'+name)) if ref else None
    out['workers']=[]
    for worker in store.db.execute('SELECT * FROM general_check_workers WHERE job_id=? ORDER BY case_id',(jid,)):
        w=dict(worker);ref=decode(w['result_ref']) if w['result_ref'] else None;w['result_ref']=ref
        out['workers'].append(w)
    current=gc.latest(store,out['run_id'])
    out['current_review']=bool(current and current['package_ref']==out['plan']['contract']['review_ref'] and current['acknowledgement_ref']==out['plan']['acknowledgement_ref'])
    out['production_acceptance']='NOT_EVALUATED'
    return out


def latest(store, run_id):
    row=store.db.execute('SELECT id FROM general_checks WHERE run_id=? ORDER BY rowid DESC LIMIT 1',(run_id,)).fetchone()
    return inspect(store,row['id']) if row else None


def challenge(rec):
    from . import module_diagnostic as md
    return ('DIAGNOSE MODULE ' if md.enabled(rec['plan']) else 'VERIFY ')+rec['plan_ref']['sha256']


def approval_authority(plan):
    from . import module_diagnostic as md
    return md.AUTHORITY if md.enabled(plan) else 'native_cooperative_diagnostic_only' 


def _project_inputs(store,run,contract,provenance):
    from . import project_review as pr, implementation_batch as ib
    ref=pr.latest_ref(store,run)
    if ref is None and not (provenance and provenance.get('project_review_ref')):return {}
    if not provenance or provenance.get('project_review_ref')!=ref:raise ContractError('Exact reviewed project and linked candidate required')
    policy=pr.current(store,run,ref)
    if provenance.get('scope')!=policy['profile']:raise ContractError('Reviewed project profile mismatch')
    batch=ib.inspect(store,provenance['batch_id']);files=batch['result']['integration']['files'];bp=batch['plan']
    if bp['project_review_ref']!=ref:raise ContractError('Candidate scope differs from reviewed project')
    stage=policy;extra={}
    if policy.get('continuation'):
        layout=policy['continuation'];wave=bp.get('wave_index')
        if wave==0:
            stage=layout['predecessor'];extra={'wave_index':0,'stage_claim_ids':layout['claim_ids']}
        elif wave==1:
            # This is projection only. Exact checkpoint and chronology are
            # independently reconciled by verification_source before release,
            # final acceptance, or attribution as linked evidence.
            if bp.get('completed_units')!=layout['first_units'] or bp['units']!=layout['second_units'] or not bp.get('checkpoint_ref'):
                raise ContractError('Successor checkpoint projection mismatch')
            extra={'wave_index':1,'stage_claim_ids':sorted(c['id'] for c in gc.latest(store,run)['package']['claims']),
                   'verified_order_pairs':[[a,b] for a in layout['first_units'] for b in layout['second_units']]}
        else:raise ContractError('Unknown continuation wave')
        if provenance.get('wave_index')!=wave or provenance.get('checkpoint_ref')!=bp.get('checkpoint_ref'):raise ContractError('Verification wave provenance mismatch')
    if stage['contract']!=contract:raise ContractError('Verification differs from separately reviewed oracle')
    if any(files.get(n)!=policy['seed'][n] for n in policy['protected']):raise ContractError('Protected candidate file differs from seed')
    if any(len(b)>CODE_LIMIT for b in ib.unpack(files).values()):raise ContractError('Project asset exceeds per-file observation budget')
    for m in stage['mutants']:
        if set(m['files'])!=set(files) or m['files']==files or any(len(b)>CODE_LIMIT for b in ib.unpack(m['files']).values()):raise ContractError('Mutant must bind the same file inventory and distinct bounded bytes')
    return {'project_review_ref':ref,'project_files':files,'project_snapshot_sha256':digest(encode(files)),
            'entrypoint':stage['entrypoint'],'mutants':stage['mutants'],'inspection_claims':stage['inspection_claims'],
            'project_seed':policy['seed'],'protected_paths':policy['protected'],'project_runtime':policy['runtime'],**extra}


def _coverage(contract,review,project):
    result=validate(contract,review)
    if contract['schema_version']==ov.PROFILE and not project:raise ContractError('Oracle 0.2 requires exact reviewed linked project')
    if project:
        if contract['schema_version']==ov.PROFILE:ov.validate_variants(contract,project['mutants'])
        mapped=set(result['mapped_claim_ids'])|set(project['inspection_claims'])
        wanted=set(project.get('stage_claim_ids',[c['id'] for c in review['package']['claims']]))
        obligations={o['id'] for o in review['package']['obligations']} if 'stage_claim_ids' not in project else {oid for c in review['package']['claims'] if c['id'] in wanted for oid in c['obligation_ids']}
        if not mapped<=wanted:raise ContractError('Stage contains unreviewed claim coverage')
        result={'mapped_claim_ids':sorted(mapped),'unmapped_claim_ids':sorted(wanted-mapped),
                'unmapped_obligation_ids':sorted(obligations-{oid for c in review['package']['claims'] if c['id'] in mapped for oid in c['obligation_ids']})}
    return result


def _current(store, rec):
    from . import module_diagnostic as md
    if md.enabled(rec['plan']):return md.current(store,rec)
    p=rec['plan']; review=gc.latest(store,rec['run_id'])
    if p['job_id']!=rec['id'] or p['run_id']!=rec['run_id'] or not rec['current_review'] or review is None:
        raise ContractError('Stale verification plan or review')
    if p['runtime']!=file_identity(sys.executable):raise ContractError('Verification runtime changed')
    project=_project_inputs(store,rec['run_id'],p['contract'],p.get('implementation_provenance'))
    if any(p.get(k)!=v for k,v in project.items()) or bool(project)!=bool(p.get('project_review_ref')):raise ContractError('Reviewed project identity changed')
    if _coverage(p['contract'],review,project)!=p['coverage']:raise ContractError('Verification coverage changed')
    if 'wave_index' in project:
        from .worker_guardian import PROFILE
        if p.get('worker_ownership')!=PROFILE or p['claims']!=[c for c in review['package']['claims'] if c['id'] in project['stage_claim_ids']]:raise ContractError('Continuation verification scope changed')
    code=store.artifact(p['candidate_ref'],'general_cli_candidate')
    if digest(code)!=p['candidate_sha256']:raise ContractError('Candidate identity changed')
    if 'implementation_provenance' in p:
        from .implementation_batch import verification_source
        exact,provenance=verification_source(store,rec['run_id'],p['implementation_provenance']['batch_id'])
        if exact!=code or provenance!=p['implementation_provenance']:raise ContractError('Stale integrated candidate identity')
    return code


def prepare(store,run_id,contract,code,boundary,*,batch_id=None,worker_ownership=None):
    from .semantic_analysis import _all_idle
    gc._local(boundary)
    if not sys.platform.startswith('linux'):raise ContractError('Linux observation profile required')
    if type(code) is not bytes or not 1<=len(code)<=CODE_LIMIT:raise ContractError('Unsupported standalone Python candidate size')
    try:code.decode('utf-8')
    except UnicodeError as exc:raise ContractError('UTF-8 standalone Python source required') from exc
    with store.tx():
        _all_idle(store)
        review=gc.latest(store,run_id)
        if not review:raise ContractError('Current candidate review required')
        coverage=validate(contract,review)
        provenance=None
        if batch_id is not None:
            from .implementation_batch import verification_source
            exact,provenance=verification_source(store,run_id,batch_id)
            if exact!=code:raise ContractError('Candidate bytes differ from integrated snapshot')
        project=_project_inputs(store,run_id,contract,provenance)
        if 'wave_index' in project:
            from . import verified_checkpoint as vc, implementation_batch as ib
            if ib.latest(store,run_id)['id']!=batch_id:raise ContractError('Only current continuation wave may be verified')
            if project['wave_index']==0 and vc.latest_ref(store,run_id,project['project_review_ref']) is not None:raise ContractError('Predecessor already checkpointed; no verification replay')
        coverage=_coverage(contract,review,project)
        if store.db.execute('SELECT count(*) FROM general_checks WHERE run_id=?',(run_id,)).fetchone()[0]>=MAX_JOBS:raise ContractError('Diagnostic preparation budget exhausted')
        if store.db.execute("SELECT 1 FROM general_checks WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED')",(run_id,)).fetchone():raise ContractError('Resolve previous prepared verification first')
        jid=new_id('GVC'); cref=store._put('general_cli_candidate',code)
        p={'job_id':jid,'run_id':run_id,'contract':contract,'coverage':coverage,'candidate_ref':cref,'candidate_sha256':digest(code),
           'acknowledgement_ref':review['acknowledgement_ref'],'runtime':file_identity(sys.executable),'claims':review['package']['claims'],
           'authority':'native_cooperative_diagnostic_only','worker_receipt_version':1,'limitations':['Exact reviewed finite scenarios; semantic oracle adequacy is not established.',
             'Native candidate code executes with ordinary host privileges; disposable directories are not containment.',
             'Concurrent scenarios require operator review for external resource independence; only private case directories are coordinated.',
             'No universal correctness, protected evidence, project promotion, or production acceptance.']}
        p.update(project)
        if 'wave_index' in project:
            from .worker_guardian import PROFILE
            if worker_ownership!=PROFILE:raise ContractError('Continuation requires guarded verification profile')
            p['claims']=[c for c in p['claims'] if c['id'] in project['stage_claim_ids']]
        if worker_ownership is not None:
            from . import worker_guardian as wg
            if worker_ownership!=wg.PROFILE or not project:raise ContractError('Worker guardian requires reviewed project profile')
            p['worker_ownership']=worker_ownership
        if provenance is not None:p['implementation_provenance']=provenance
        ref=store._put('general_check_plan',encode(p))
        store.db.execute('INSERT INTO general_checks VALUES(?,?,?,?,?,?,?)',(jid,run_id,'PREPARED',encode(ref),None,None,now()))
        for c in contract['cases']:
            store.db.execute('INSERT INTO general_check_workers VALUES(?,?,?,?,?)',(jid,c['id'],new_id('ATT'),'PENDING',None))
        _event(store,run_id,'general_verification_prepared',{'job_id':jid,'plan_ref':ref})
    return inspect(store,jid)


def _event(store,rid,kind,payload):
    gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(rid,)).fetchone()[0]
    store._event(rid,gen,kind,payload)


def authorize(store,jid,boundary,*,reviewed_plan_ref,confirmation):
    from .semantic_analysis import _all_idle
    gc._local(boundary)
    with store.tx():
        _all_idle(store);rec=inspect(store,jid);_current(store,rec)
        if rec['state']!='PREPARED' or reviewed_plan_ref!=rec['plan_ref'] or confirmation!=challenge(rec):raise ContractError('Exact diagnostic approval required')
        approval={'job_id':jid,'plan_ref':rec['plan_ref'],'actor':boundary.actor,'authority':approval_authority(rec['plan'])}
        ref=store._put('general_check_approval',encode(approval))
        store.db.execute("UPDATE general_checks SET state='AUTHORIZED',approval_ref=? WHERE id=?",(encode(ref),jid))
        _event(store,rec['run_id'],'general_verification_authorized',{'job_id':jid,'approval_ref':ref})
    return inspect(store,jid)


def discard(store,jid,boundary):
    gc._local(boundary)
    with store.tx():
        rec=inspect(store,jid)
        if rec['state'] not in ('PREPARED','AUTHORIZED'):raise ContractError('Only unlaunched diagnostics may be discarded')
        store.db.execute("UPDATE general_checks SET state='DISCARDED' WHERE id=?",(jid,))
        _event(store,rec['run_id'],'general_verification_discarded',{'job_id':jid})


def assess(observation,case):
    """Typed assertions; missing observations never support a claim."""
    out={c['claim_id']:'INCONCLUSIVE' for c in case['checks']}
    v2=ov.enabled(case)
    if v2 and not ov.capture_valid(observation):return out
    if (observation.get('reason') is not None or observation.get('quiescence')!='observed_group_absent'
        or observation.get('script_stable') is not True or observation.get('monitor_available') is not True
        or observation.get('monitor_loss') is not False):return out
    for c in case['checks']:
        kind,v=c['kind'],c['expected'];result='INCONCLUSIVE'
        if v2 and kind in ov.KINDS:result=ov.assess_output(observation,kind,v)
        elif kind in ('stdout_utf8','stderr_utf8'):
            if v2 and not ov.captured_hex(observation,kind.split('_')[0]+'_hex'):continue
            actual=observation.get(kind.split('_')[0]+'_hex')
            if isinstance(actual,str):result='SUPPORTED' if actual==v.encode().hex() else 'CONTRADICTED'
        elif kind=='exit_code':
            actual=observation.get('exit_code')
            if type(actual) is int:result='SUPPORTED' if actual==v else 'CONTRADICTED'
        elif kind=='target_unchanged':
            before=observation.get('before',{});after=observation.get('after',{});events=observation.get('events',[])
            if any(e['name']==case['target'] and e['mask']&CHANGES for e in events) or (before.get('kind')=='regular' and after.get('kind')!='unavailable' and before!=after):result='CONTRADICTED'
            elif before==after and before.get('kind')=='regular' and before.get('sha256')==digest(case['initial_content'].encode()) and not any(e['mask']&LOSS for e in events):result='SUPPORTED'
        out[c['claim_id']]=result
    return out


def control(case, fault=None):
    """Independent synthetic observation control; not an implementation oracle."""
    expected={c['kind']:c['expected'] for c in case['checks']}
    stdout=expected.get('stdout_utf8','');stderr=expected.get('stderr_utf8','');rc=expected.get('exit_code',0)
    if ov.enabled(case):
        typed=ov.stdout_control(expected,fault)
        if typed is not None:stdout=typed
    if fault=='stdout_utf8':stdout+='__seh_fault__'
    if fault=='stderr_utf8':stderr+='__seh_fault__'
    if fault=='exit_code':rc=1 if rc==0 else 0
    code='import sys\nfrom pathlib import Path\n'
    if fault=='target_unchanged':code+=f'p=Path({case["target"]!r})\nold=p.read_bytes()\np.write_bytes(old+b"fault")\np.write_bytes(old)\n'
    code+=f'sys.stdout.buffer.write({stdout.encode()!r})\nsys.stderr.buffer.write({stderr.encode()!r})\nsys.exit({rc})\n'
    return code.encode()


def _case(root,case,code,cancelled,project=None,collector=None):
    collector=collector or observe
    from . import module_diagnostic as md
    if project and md.enabled(project):return md.case_run(root,case,project,cancelled,collector)
    if cancelled():return {'case_id':case['id'],'controls':{},'candidate':None,'adequate':False,'reason':'cancelled','uncertain':False}
    records={};reason=None;uncertain=False
    for fault in [None]+[c['kind'] for c in case['checks']]:
        if cancelled():reason='cancelled';break
        key=fault or 'positive';raw=control(case,fault)
        obs=collector(root/('control-'+key),raw,case,cancelled=cancelled)
        actual=assess(obs,case);expected={c['claim_id']:('CONTRADICTED' if fault==c['kind'] else 'SUPPORTED') for c in case['checks']}
        records[key]={'observation':obs,'claims':actual}
        uncertain=obs.get('quiescence')=='uncertain'
        if uncertain or obs.get('reason') is not None or actual!=expected or obs.get('code_sha256')!=digest(raw):reason='control_not_adequate';break
    adequate=reason is None and len(records)==len(case['checks'])+1
    result=None;mutants={}
    if adequate and not cancelled():
        if project:
            from .implementation_batch import unpack
            obs=collector(root/'candidate',code,case,cancelled=cancelled,project_files=unpack(project['project_files']),entrypoint=project['entrypoint'])
        else:obs=collector(root/'candidate',code,case,cancelled=cancelled)
        uncertain=obs.get('quiescence')=='uncertain'
        result={'observation':obs,'claims':assess(obs,case)}
        if obs.get('code_sha256')!=digest(code) or obs.get('reason') is not None or uncertain:reason='candidate_observation_incomplete'
    elif reason is None:reason='cancelled'
    if project and adequate and reason is None:
        for m in project['mutants']:
            if cancelled():reason='cancelled';break
            files=unpack(m['files']);obs=collector(root/('mutant-'+m['id']),files[project['entrypoint']],case,cancelled=cancelled,project_files=files,entrypoint=project['entrypoint'])
            mutants[m['id']]={'observation':obs,'claims':assess(obs,case)}
            if obs.get('quiescence')=='uncertain':uncertain=True;reason='mutant_lifecycle_uncertain';break
            if obs.get('reason') is not None:reason='mutant_observation_incomplete';break
    return {'case_id':case['id'],'controls':records,'candidate':result,'adequate':adequate,'reason':reason,'uncertain':uncertain,**({'mutants':mutants} if project else {})}


def project_observed(obs,files,entry,target):
    expected={n:{'kind':'regular','sha256':digest(bytes.fromhex(raw)),'mode':0o600} for n,raw in files.items()}
    return (obs.get('project_snapshot_sha256')==digest(encode(files)) and obs.get('project_entrypoint')==entry and obs.get('code_sha256')==expected[entry]['sha256'] and obs.get('project_stable') is True and obs.get('project_regular_single_link') is True and obs.get('script_stable') is True and obs.get('launched') is True and obs.get('transport',{}).get('observed_pipe_eof') is True and
            obs.get('project_before')==obs.get('project_after')==expected and not any(e['mask']&CHANGES and e['name']!=target for e in obs.get('events',[])) and obs.get('reason') is None and obs.get('quiescence')=='observed_group_absent' and obs.get('monitor_available') is True and obs.get('monitor_loss') is False)


def _project_case_observed(obs,files,entry,case):
    if ov.enabled(case) and not ov.capture_valid(obs):return False
    return project_observed(obs,files,entry,case['target'])


def structural_observations(plan,results):
    """Recorded syntactic predicates are explicitly not semantic claims."""
    if plan['contract']['schema_version']!=ov.PROFILE:return {}
    from .nested_project import inspect_rule
    stable=all(_project_case_observed((results.get(c['id'],{}).get('candidate') or {}).get('observation',{}),plan['project_files'],plan['entrypoint'],c) for c in plan['contract']['cases'])
    return {cid:{'evidence_kind':'syntactic_module_call_only','syntactic_status':inspect_rule(rule,plan['project_files']) if stable else 'INCONCLUSIVE','semantic_status':'INCONCLUSIVE'}
            for cid,rule in plan.get('inspection_claims',{}).items() if type(rule) is dict and rule.get('kind')=='module_function_call'}


def oracle_assessment(plan,results):
    if not plan.get('project_review_ref'):return None
    mutants=plan['mutants'];out={}
    v2=plan['contract']['schema_version']==ov.PROFILE
    if v2:ov.validate_variants(plan['contract'],mutants)
    for m in mutants:
        contradicted=set();complete=not v2 or set(results)=={c['id'] for c in plan['contract']['cases']};matrix_match=True
        for case in plan['contract']['cases']:
            item=results.get(case['id'],{});mr=item.get('mutants',{});r=mr.get(m['id'],{});obs=r.get('observation',{})
            if (set(mr)!={v['id'] for v in mutants} or not _project_case_observed(obs,m['files'],plan['entrypoint'],case) or r.get('claims')!=assess(obs,case)):
                complete=False;continue
            if v2 and (item.get('case_id')!=case['id'] or item.get('adequate') is not True or item.get('reason','MISSING') is not None or item.get('uncertain') is not False):complete=False
            contradicted.update(c for c,v in r['claims'].items() if v=='CONTRADICTED')
            if v2 and r['claims']!=plan['contract']['variant_expectations'][m['id']][case['id']]:matrix_match=False
        out[m['id']]={'complete':complete,'target_claims':m['contradicts'],'contradicted_claims':sorted(contradicted),
                      'distinguished':complete and (matrix_match if v2 else set(m['contradicts'])<=contradicted)}
    return {'profile':'reviewed_exact_variant_matrix_v2' if v2 else 'reviewed_finite_mutants_only','mutants':out,'adequate':bool(out) and all(x['distinguished'] for x in out.values()),'semantic_oracle_completeness':'UNKNOWN'}


def aggregate(plan, results):
    """Reconcile each required case with its assertions and independent controls."""
    from . import module_diagnostic as md
    if md.enabled(plan):return {c['id']:'INCONCLUSIVE' for c in plan['claims']}
    mapped={c['id']:[] for c in plan['claims']}
    v2=plan['contract']['schema_version']==ov.PROFILE
    all_eligible=not v2 or set(results)=={c['id'] for c in plan['contract']['cases']}
    for case in plan['contract']['cases']:
        item=results.get(case['id'],{});candidate=item.get('candidate') or {}; obs=candidate.get('observation',{})
        eligible=(item.get('case_id')==case['id'] and item.get('adequate') is True and item.get('reason') is None and item.get('uncertain') is False
                  and obs.get('code_sha256')==plan['candidate_sha256'] and candidate.get('claims')==assess(obs,case))
        if plan.get('project_review_ref'):eligible=eligible and _project_case_observed(obs,plan['project_files'],plan['entrypoint'],case)
        controls=item.get('controls',{})
        expected_keys={'positive',*(c['kind'] for c in case['checks'])}
        eligible=eligible and set(controls)==expected_keys
        if eligible:
            for key, r in controls.items():
                fault=None if key=='positive' else key;control_obs=r['observation']
                expected={c['claim_id']:('CONTRADICTED' if fault==c['kind'] else 'SUPPORTED') for c in case['checks']}
                if control_obs.get('code_sha256')!=digest(control(case,fault)) or r['claims']!=expected or assess(control_obs,case)!=expected:
                    eligible=False;break
        if v2 and not eligible:all_eligible=False
        for c in case['checks']:
            mapped[c['claim_id']].append(candidate['claims'][c['claim_id']] if eligible else 'INCONCLUSIVE')
    if plan.get('project_review_ref'):
        stable=all(_project_case_observed((results.get(c['id'],{}).get('candidate') or {}).get('observation',{}),plan['project_files'],plan['entrypoint'],c) for c in plan['contract']['cases']) and all_eligible
        for cid,name in plan['inspection_claims'].items():
            if isinstance(name,dict):
                if name.get('kind')=='verified_order':
                    mapped[cid].append('SUPPORTED' if stable and [name['before'],name['after']] in plan.get('verified_order_pairs',[]) else 'INCONCLUSIVE')
                else:
                    from .nested_project import inspect_rule
                    # A syntactic call is not a semantic architecture verdict.
                    # Preserve historical 0.1 results; 0.2 intentionally blocks.
                    if plan['contract']['schema_version']==ov.PROFILE:mapped[cid].append('INCONCLUSIVE')
                    else:mapped[cid].append(inspect_rule(name,plan['project_files']) if stable else 'INCONCLUSIVE')
            else:mapped[cid].append('SUPPORTED' if stable and name in plan['protected_paths'] and plan['project_files'].get(name)==plan['project_seed'].get(name) else 'INCONCLUSIVE')
    return {cid:('CONTRADICTED' if 'CONTRADICTED' in outcomes else 'SUPPORTED' if outcomes and all(v=='SUPPORTED' for v in outcomes) else 'INCONCLUSIVE') for cid,outcomes in mapped.items()}


def scoped_outcome(plan, claims, *, uncertain, oracle):
    """Derive the recorded diagnostic verdict from reconciled evidence."""
    if uncertain:
        return 'INCONCLUSIVE'
    if 'CONTRADICTED' in claims.values():
        return 'CONTRADICTED'
    if (claims and all(value=='SUPPORTED' for value in claims.values())
            and not plan['coverage']['unmapped_obligation_ids']
            and (oracle is None or oracle['adequate'])):
        return 'SCOPED_SUPPORTED'
    return 'INCONCLUSIVE'


def _observe_reserved_case(db_path, reservation, root, code, case, **kwargs):
    from .store import Store

    def release(identity):
        with Store(db_path) as store, store.tx():
            current = inspect(store, reservation['id'])
            worker = next((w for w in current['workers'] if w['case_id'] == case['id']), None)
            if (current['state'] != 'RUNNING'
                    or current['plan_ref'] != reservation['plan_ref']
                    or current['approval_ref'] != reservation['approval_ref']
                    or worker is None
                    or worker['state'] != 'LAUNCH_INTENT'
                    or worker['attempt_id'] != reservation['attempt_id']):
                raise ContractError('Stale general verification release')
            _current(store, current)
            _event(store, current['run_id'], 'general_child_release_authorized', {
                'job_id': current['id'],
                'case_id': case['id'],
                'attempt_id': worker['attempt_id'],
                'plan_ref': current['plan_ref'],
                'role': root.name,
                'code_sha256': digest(code),
                'child_identity': identity,
            })

    return observe(root, code, case, gate=release, **kwargs)


def run(store,jid,boundary,*,cancelled=lambda:False,after_intent=lambda:None):
    """One durable coordinator; bounded concurrent scenario workers, no auto replay."""
    from .semantic_analysis import _all_idle
    gc._local(boundary)
    with store.tx():
        _all_idle(store);rec=inspect(store,jid);code=_current(store,rec);p=rec['plan']
        expected={'job_id':jid,'plan_ref':rec['plan_ref'],'actor':boundary.actor,'authority':approval_authority(rec['plan'])}
        if rec['state']!='AUTHORIZED' or rec['approval']!=expected:raise ContractError('Current authorized diagnostic required')
        store.db.execute("UPDATE general_checks SET state='RUNNING' WHERE id=?",(jid,))
        from .recovery import record_origin
        from . import worker_guardian as wg
        guarded=p.get('worker_ownership')==wg.PROFILE
        record_origin(store,'general_checks',jid,ownership=wg.profile(store) if guarded else None)
        _event(store,rec['run_id'],'general_verification_intent',{'job_id':jid,'plan_ref':rec['plan_ref'],'approval_ref':rec['approval_ref']})
    results={};stop=threading.Event();uncertain=False
    try:
        after_intent()
        with tempfile.TemporaryDirectory(prefix='seh-general-check-') as td, ThreadPoolExecutor(max_workers=p['contract']['max_workers']) as pool:
            root=Path(td);remaining=iter(p['contract']['cases']);running={}
            def dispatch():
                while len(running)<p['contract']['max_workers'] and not (stop.is_set() or cancelled()):
                    case=next(remaining,None)
                    if case is None:break
                    cid=case['id'];case_root=root/cid;case_root.mkdir(mode=0o700)
                    with store.tx():
                        row=store.db.execute('SELECT state,attempt_id FROM general_check_workers WHERE job_id=? AND case_id=?',(jid,cid)).fetchone()
                        if row is None or row['state']!='PENDING':raise ContractError('Stale case reservation')
                        store.db.execute("UPDATE general_check_workers SET state='LAUNCH_INTENT' WHERE job_id=? AND case_id=?",(jid,cid))
                        _event(store,rec['run_id'],'general_worker_intent',{'job_id':jid,'case_id':cid,'attempt_id':row['attempt_id']})
                    args=(case_root,case,code,lambda:stop.is_set() or cancelled())
                    if guarded:
                        future=pool.submit(wg.run,store.path,'general_checks',jid,cid,args[-1])
                    else:
                        reservation={k:rec[k] for k in ('id','plan_ref','approval_ref')}
                        reservation['attempt_id']=row['attempt_id']
                        collector=partial(_observe_reserved_case,store.path,reservation)
                        project=p if p.get('project_review_ref') else None
                        future=pool.submit(_case,*args,project=project,collector=collector)
                    running[future]=cid
            dispatch()
            while running:
                future=next(as_completed(running));cid=running.pop(future)
                try: item=future.result()
                except Exception as exc:
                    item={'case_id':cid,'controls':{},'candidate':None,'adequate':False,'reason':type(exc).__name__,'uncertain':True}
                if item['uncertain']:uncertain=True;stop.set()
                if p['contract']['schema_version']=='module-contribution-0.1' and item['reason'] is not None:stop.set()
                results[cid]=item
                with store.tx():
                    if guarded and not item['uncertain']:wg.require_result(store,'general_checks',jid,cid,item)
                    state='UNCERTAIN' if item['uncertain'] else 'COLLECTED'
                    attempt=store.db.execute('SELECT attempt_id FROM general_check_workers WHERE job_id=? AND case_id=?',(jid,cid)).fetchone()
                    if not attempt:raise ContractError('Case reservation missing')
                    receipt={'job_id':jid,'plan_ref':rec['plan_ref'],'case':item}
                    if p.get('worker_receipt_version')==1:receipt['attempt_id']=attempt['attempt_id']
                    ref=store._put('general_case_observation',encode(receipt))
                    cur=store.db.execute("UPDATE general_check_workers SET state=?,result_ref=? WHERE job_id=? AND case_id=? AND state='LAUNCH_INTENT'",(state,encode(ref),jid,cid))
                    if cur.rowcount!=1:raise ContractError('Case result does not match active reservation')
                    _event(store,rec['run_id'],'general_worker_result',{'job_id':jid,'case_id':cid,'result_ref':ref,'state':state})
                dispatch()
        claims=aggregate(p,results)
        report={'job_id':jid,'plan_ref':rec['plan_ref'],'candidate_sha256':p['candidate_sha256'],'claims':claims,'coverage':p['coverage'],
                'cases':results,
                'production_acceptance':'NOT_EVALUATED','limitations':p['limitations']}
        if 'implementation_provenance' in p:report['implementation_provenance']=p['implementation_provenance']
        from . import module_diagnostic as md
        if md.enabled(p):report['module_contribution']=md.categories(p,results)
        elif p.get('project_review_ref'):
            report['oracle_assessment']=oracle_assessment(p,results)
        if p['contract']['schema_version']==ov.PROFILE:report['structural_observations']=structural_observations(p,results)
        report['outcome']=scoped_outcome(p,claims,uncertain=uncertain,oracle=report.get('oracle_assessment'))
        with store.tx():
            # Reconcile the exact durable per-worker receipts, not just in-memory
            # future results. No success if the selected subject changed.
            from .general_assurance import reconcile_workers
            current=inspect(store,jid)
            if current['state']!='RUNNING' or current['plan_ref']!=rec['plan_ref'] or current['approval_ref']!=rec['approval_ref']:
                raise ContractError('Late or conflicting general verification result')
            _current(store,current)
            if reconcile_workers(store,current,results)!=claims:
                raise ContractError('General verification claim reconciliation failed')
            store.db.execute("UPDATE general_check_workers SET state='SKIPPED' WHERE job_id=? AND state='PENDING'",(jid,))
            ref=store._put('general_check_result',encode(report));state='UNCERTAIN' if uncertain else 'INCONCLUSIVE' if report['outcome']=='INCONCLUSIVE' else 'FINISHED'
            store.db.execute('UPDATE general_checks SET state=?,result_ref=? WHERE id=?',(state,encode(ref),jid))
            _event(store,rec['run_id'],'general_verification_finished',{'job_id':jid,'result_ref':ref,'state':state})
    except BaseException:
        stop.set()
        with store.tx():
            store.db.execute("UPDATE general_checks SET state='UNCERTAIN' WHERE id=? AND state='RUNNING'",(jid,))
            store.db.execute("UPDATE general_check_workers SET state='UNCERTAIN' WHERE job_id=? AND state='LAUNCH_INTENT'",(jid,))
        raise
    return inspect(store,jid)
