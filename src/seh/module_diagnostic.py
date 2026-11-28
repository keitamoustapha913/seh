"""OR-02 restricted, separately authorized contribution observations.

Uses existing general_checks/worker guardian durable lifecycle. No semantic
acceptance, production dispatch, automatic retry or arbitrary transformation.
"""
import ast
import copy
import importlib.metadata
import os
import sys
from .contracts import ContractError, digest, encode, decode
from . import oracle_v2 as ov

PROFILE = 'module-contribution-0.1'
AUTHORITY = 'native_module_contribution_diagnostic_only'
MODULE = 'pkg/pricing.py'
CLI = 'tool.py'
PROBE = 'seh_probe.py'
PROBE_BYTES = b'import sys\nfrom pkg.pricing import charge\nprint(charge(int(sys.argv[1])))\n'
SENTINELS = (701, 907)
ROLES = ('diagnostic-original-cli', 'diagnostic-module-probe', 'diagnostic-replacement-701', 'diagnostic-replacement-907')
KINDS = ('module_value', 'cli_value', 'replacement_response')
# Construction-only admission fence. Opening schema 14 is not a general runtime fence.
FIXTURE_SOURCES = {'cli.md':'16e73095e52cdab12a9f14a178c4686dc69c95ca9c86e40634cfcdb4a5808214','policy.md':'5bae41b088e20890369674d93770311b39c4691fede22041992c4f340543e380','pricing.md':'063c5f06c57e115178b775a301fe320a24db6a5914ec48561ad4d5b1c7bbda4f'}
FIXTURE_SNAPSHOTS = {'5f64e73d1b57edc02224d0f30abcd3086166d59dfe34ead4100d40b172828ff5':'direct', '35d0fa46f112b26718eb115513d2aa8dad8d9f321feb4ba0af54a8896b457c04':'discarded', '42a3df1bb577e0fac4c8d6ec9624ac9afe4ca42c8252a7dec3a5c12130d92143':'duplicate', 'ad7719708d11f502518f126475f55e4cc560a638a30c9cf8f4a4e9b9cce83d41':'delayed'}
FIXTURE_CONTRACT = 'c279b8343805c2be76ae146c40afe74b5eabc218b447432ae1fffcea26344384'
FIXTURE_MUTANTS = 'b3d5f26ee6a2ecd367f218d3de61394ef9aaebc4e06311dc4af97f4636c4a126'
LIMITATIONS = [
    'Pinned parking specification and oracle only; nonfixture candidates require explicit reviewed-candidate preparation and exact local diagnostic authorization.',
    'Restricted single-function parking module diagnostic; optional exact negative-duration guard; exact selected nonnegative cases only.',
    'Native cooperative execution with ordinary host privileges; disposable subjects are not containment.',
    'Replacement response does not prove exclusive calculation responsibility, absence of effects, or semantic acceptance.',
    'Expected values and intervention conventions require independent adjudication; no checkpoint or successor authority.',
]

def require(ok, message):
    if not ok: raise ContractError(message)

def enabled(plan):
    return plan.get('contract', {}).get('schema_version') == PROFILE

def runtime_identity():
    from .agent import file_identity
    from .store import runtime_payload_identity
    return {**runtime_payload_identity(), 'interpreter': file_identity(sys.executable),
            'python_version': sys.version.split()[0], 'dependency_versions': {n: importlib.metadata.version(n) for n in ('jsonschema','prompt-toolkit','markdown-it-py','attrs','referencing','jsonschema-specifications','rpds-py','wcwidth','mdurl')}}

def derive(files, value):
    from .project_review import checked_snapshot
    require(type(value) is int and value in SENTINELS, 'Unreviewed replacement value')
    raw = files.get(MODULE)
    require(type(raw) is bytes, 'Module missing')
    try: tree = ast.parse(raw.decode('utf-8'))
    except (ValueError, SyntaxError, RecursionError) as exc: raise ContractError('Unsupported module syntax') from exc
    require(len(tree.body)==1 and type(tree.body[0]) is ast.FunctionDef, 'Unsupported module surface')
    fn = tree.body[0]; a = fn.args
    require(fn.name=='charge' and not fn.decorator_list and fn.returns is None and not fn.type_params and not a.posonlyargs and len(a.args)==1 and a.args[0].arg=='minutes' and a.args[0].annotation is None and a.vararg is None and a.kwarg is None and not a.kwonlyargs and not a.defaults, 'Unsupported function interface')
    guard = '    if minutes < 0:\n        raise ValueError("negative duration")\n'
    guarded = len(fn.body)==2 and ast.dump(fn.body[0])==ast.dump(ast.parse('def f(minutes):\n'+guard).body[0].body[0])
    require((len(fn.body)==1 or guarded) and type(fn.body[-1]) is ast.Return, 'Unsupported intervention surface')
    replacement = dict(files); replacement[MODULE] = ('def charge(minutes):\n'+(guard if guarded else '')+f'    return {value}\n').encode('ascii')
    require({k for k in files if files[k]!=replacement[k]}=={MODULE}, 'Replacement must change only reviewed module')
    return checked_snapshot(replacement, nested=True)

def scenario(case, expected):
    out = {k: copy.deepcopy(case[k]) for k in ('id','argv','target','initial_content','timeout_seconds','oracle_profile')}
    out['checks'] = [{'claim_id': cid, 'kind': kind, 'expected': value} for cid,kind,value in [('VALUE','stdout_integer_value',expected),('FORMAT','stdout_integer_lf',True),('EXIT','exit_code',0),('KEEP','target_unchanged',True)]]
    return out

def make_subjects(parent):
    from .implementation_batch import unpack
    from .project_review import checked_snapshot
    p = parent['plan']; base = p['project_files']; files = unpack(base)
    require(p['entrypoint']==CLI and MODULE in files and CLI in files and PROBE.casefold() not in {n.casefold() for n in files}, 'Unsupported project or probe collision')
    require(MODULE not in p['protected_paths'] and PROBE not in p['protected_paths'], 'Intervention overlaps protected path')
    rules = p['inspection_claims']
    require(len(rules)==1 and next(iter(rules.values()))=={'kind':'module_function_call','module':MODULE,'caller':CLI,'function':'charge'}, 'Exact reviewed module obligation required')
    claim = next(iter(rules))
    probe = checked_snapshot({**files, PROBE:PROBE_BYTES}, nested=True)
    replacements = [derive(files,v) for v in SENTINELS]
    cases=[]; steps={}
    for c in p['contract']['cases']:
        numerical = [a for a in c['checks'] if a['kind']=='stdout_integer_value']
        if not numerical: continue
        require(len(numerical)==1 and len(c['argv'])==2 and c['argv'][1]==c['target'] and c['argv'][0].isascii() and c['argv'][0].isdigit(), 'Unsupported diagnostic case interface')
        require(any(a['kind']=='target_unchanged' and a['expected'] is True for a in c['checks']), 'Missing reviewed target protection')
        require(c['target'].casefold() != PROBE.casefold(), 'Probe overlaps target')
        expected = numerical[0]['expected']
        require(type(expected) is int and expected>=0 and expected not in SENTINELS, 'Original value collides with intervention')
        cc = scenario(c,expected);cases.append(cc)
        rows = []
        for role,snap,entry,val in zip(ROLES,(base,probe,*replacements),(CLI,PROBE,CLI,CLI),(expected,expected,*SENTINELS)):
            rows.append({'role':role,'snapshot':snap,'entrypoint':entry,'scenario':scenario(c,val),'changed_paths':sorted(k for k in set(base)|set(snap) if base.get(k)!=snap.get(k)), 'expected_category':'SUPPORTED'})
        steps[c['id']]=rows
    require(1<=len(cases)<=8, 'Unsupported number of contribution cases')
    return claim,cases,steps

def _parent(store, parent_id):
    from . import general_verification as gv, general_assurance as ga, implementation_batch as ib, worker_guardian as wg
    parent = gv.inspect(store,parent_id);p=parent['plan'];r=parent['result']
    require(parent['state']=='INCONCLUSIVE' and parent['current_review'] and r and p['contract']['schema_version']==ov.PROFILE and p.get('worker_ownership')==wg.PROFILE and p.get('project_review_ref') and 'wave_index' not in p, 'Current guarded non-continuation 0.2 parent required')
    code=gv._current(store,parent)
    require(parent['approval']=={'job_id':parent_id,'plan_ref':parent['plan_ref'],'actor':'local-operator','authority':'native_cooperative_diagnostic_only'}, 'Parent approval mismatch')
    require(r['job_id']==parent_id and r['plan_ref']==parent['plan_ref'] and r['candidate_sha256']==p['candidate_sha256'] and r['coverage']==p['coverage'] and r['implementation_provenance']==p['implementation_provenance'] and r['outcome']=='INCONCLUSIVE', 'Parent result identity mismatch')
    require(all(w['state']=='COLLECTED' for w in parent['workers']), 'Parent incomplete workers')
    require(ga.reconcile_workers(store,parent,r['cases'])==r['claims'] and gv.oracle_assessment(p,r['cases'])==r['oracle_assessment'] and r['oracle_assessment']['adequate'] and gv.structural_observations(p,r['cases'])==r['structural_observations'], 'Parent verification evidence incomplete')
    require(ib.latest(store,parent['run_id'])['id']==p['implementation_provenance']['batch_id'], 'Stale candidate batch')
    return parent,code

def build_plan(store, parent_id, jid, *, reviewed_candidate=False):
    from . import general_compilation as gc
    parent,code = _parent(store,parent_id);p=parent['plan'];r=parent['result']
    claim,cases,steps=make_subjects(parent)
    require(r['claims'].get(claim)=='INCONCLUSIVE' and all(v=='SUPPORTED' for k,v in r['claims'].items() if k!=claim), 'Parent has other unresolved obligations')
    ref,manifest=gc.manifest(store,parent['run_id'])
    source_hashes={d['path']:d['source_ref']['sha256'] for d in manifest['documents']}
    fixture=FIXTURE_SNAPSHOTS.get(digest(encode(p['project_files'])))
    require(type(reviewed_candidate) is bool and source_hashes==FIXTURE_SOURCES and digest(encode({k:v for k,v in p['contract'].items() if k!='review_ref'}))==FIXTURE_CONTRACT and digest(encode(p['mutants']))==FIXTURE_MUTANTS, 'Diagnostic restricted to exact parking source and oracle')
    require(fixture is not None or reviewed_candidate, 'Diagnostic restricted to exact construction fixtures unless explicitly prepared as a reviewed candidate')
    # Keep the construction classification for negative controls. A new candidate
    # is admitted only as a captured, reviewable subject; not as verified semantics.
    scope='REVIEWED_CAPTURED_CANDIDATE_ONLY' if reviewed_candidate else 'PINNED_AUTHORED_FIXTURES_ONLY'
    if fixture is None:fixture='unlisted-reviewed'
    generation=store.db.execute('SELECT generation FROM runs WHERE id=?',(parent['run_id'],)).fetchone()[0]
    new=copy.deepcopy(p)
    new.update(job_id=jid, contract={'schema_version':PROFILE,'review_ref':p['contract']['review_ref'],'max_workers':1,'cases':cases},
        coverage={'mapped_claim_ids':[],'unmapped_claim_ids':sorted(c['id'] for c in p['claims']), 'unmapped_obligation_ids':sorted(o['id'] for o in gc.latest(store,parent['run_id'])['package']['obligations'])},
        authority=AUTHORITY,limitations=LIMITATIONS,
        diagnostic={'parent_id':parent_id,'parent_plan_ref':parent['plan_ref'],'parent_approval_ref':parent['approval_ref'],'parent_result_ref':parent['result_ref'],'manifest_ref':ref,'source_refs':[d['source_ref'] for d in manifest['documents']], 'claim_id':claim,'fixture_scope':scope,'fixture_variant':fixture,'generation':generation,'epoch':store.epoch,'store_file_key':list(store.file_key),'runtime_identity':runtime_identity(),'steps':steps,'semantic_status':'INCONCLUSIVE','review_independence':'NOT_ESTABLISHED'})
    return new,code

def prepare(store, parent_id, boundary, *, reviewed_candidate=False):
    """Prepare exact bytes only, no native dispatch. Existing job registry."""
    from . import general_compilation as gc, general_verification as gv
    from .semantic_analysis import _all_idle
    from .store import new_id, now
    gc._local(boundary)
    require(os.geteuid()!=0 and sys.platform.startswith('linux'), 'Dedicated non-root Linux diagnostic required')
    with store.tx():
        _all_idle(store)
        parent=gv.inspect(store,parent_id);rid=parent['run_id']
        require(gv.latest(store,rid)['id']==parent_id, 'Parent must be current; no diagnostic replay')
        require(store.db.execute('SELECT count(*) FROM general_checks WHERE run_id=?',(rid,)).fetchone()[0]<gv.MAX_JOBS, 'Diagnostic preparation budget exhausted')
        jid=new_id('GVC');p,_=build_plan(store,parent_id,jid,reviewed_candidate=reviewed_candidate)
        ref=store._put('general_check_plan',encode(p))
        store.db.execute('INSERT INTO general_checks VALUES(?,?,?,?,?,?,?)',(jid,rid,'PREPARED',encode(ref),None,None,now()))
        for c in p['contract']['cases']:
            store.db.execute('INSERT INTO general_check_workers VALUES(?,?,?,?,?)',(jid,c['id'],new_id('ATT'),'PENDING',None))
        gv._event(store,rid,'general_verification_prepared',{'job_id':jid,'plan_ref':ref})
    return gv.inspect(store,jid)

def current(store, rec):
    from . import general_verification as gv
    p=rec['plan']
    require(os.geteuid()!=0 and store.mode=='ACTIVE' and not store.read_only and rec['current_review'] and gv.latest(store,rec['run_id'])['id']==rec['id'], 'Stale or ineligible diagnostic')
    expected,code=build_plan(store,p['diagnostic']['parent_id'],rec['id'],reviewed_candidate=p['diagnostic']['fixture_scope']=='REVIEWED_CAPTURED_CANDIDATE_ONLY')
    require(p==expected, 'Diagnostic packet, ancestry or runtime identity changed')
    chronology(store,rec)
    return code

def chronology(store,rec,*,finished=False):
    from .verified_checkpoint import event_sequence
    p=rec['plan'];rid=rec['run_id'];jid=rec['id'];d=p['diagnostic']
    prior=event_sequence(store,rid,'general_verification_finished',{'job_id':d['parent_id'],'result_ref':d['parent_result_ref']})
    prep=event_sequence(store,rid,'general_verification_prepared',{'job_id':jid,'plan_ref':rec['plan_ref']})
    require(prior<prep,'Diagnostic parent chronology invalid')
    if rec['approval_ref']:
        approved=event_sequence(store,rid,'general_verification_authorized',{'job_id':jid,'approval_ref':rec['approval_ref']})
        require(prep<approved,'Diagnostic approval chronology invalid')
        if rec['state'] in ('RUNNING','UNCERTAIN') or finished:
            intent=event_sequence(store,rid,'general_verification_intent',{'job_id':jid,'plan_ref':rec['plan_ref'],'approval_ref':rec['approval_ref']})
            require(approved<intent,'Diagnostic launch chronology invalid')
            if finished:
                end=event_sequence(store,rid,'general_verification_finished',{'job_id':jid,'result_ref':rec['result_ref']})
                require(intent<end,'Diagnostic finish chronology invalid')

def descriptor_steps(plan, cid):
    return [{'role':x['role'],'code_sha256':digest(bytes.fromhex(x['snapshot'][x['entrypoint']])),'case_sha256':digest(encode(x['scenario'])),'project_snapshot_sha256':digest(encode(x['snapshot'])),'entrypoint':x['entrypoint']} for x in plan['diagnostic']['steps'][cid]]

def case_run(root,case,plan,cancelled,collector):
    from . import general_verification as gv, implementation_batch as ib
    records={};reason=None;uncertain=False
    for x in plan['diagnostic']['steps'][case['id']]:
        if cancelled():reason='cancelled';break
        files=ib.unpack(x['snapshot']); entry=x['entrypoint']
        obs=collector(root/x['role'],files[entry],x['scenario'],cancelled=cancelled,project_files=files,entrypoint=entry)
        records[x['role']]={'observation':obs,'claims':gv.assess(obs,x['scenario'])}
        if obs.get('quiescence')=='uncertain':uncertain=True;reason='diagnostic_lifecycle_uncertain';break
        if obs.get('reason') is not None or not gv._project_case_observed(obs,x['snapshot'],entry,x['scenario']) or any(records[x['role']]['claims'].get(k)!='SUPPORTED' for k in ('EXIT','FORMAT','KEEP')):
            reason='diagnostic_observation_incomplete';break
    return {'case_id':case['id'],'diagnostic_roles':records,'controls':{},'candidate':None,'adequate':reason is None and set(records)==set(ROLES),'reason':reason,'uncertain':uncertain}

def categories(plan, results):
    from . import general_verification as gv
    out={}
    for c in plan['contract']['cases']:
        cid=c['id'];item=results.get(cid,{});values={role:'INCONCLUSIVE' for role in ROLES}
        records=item.get('diagnostic_roles',{})
        if set(results)<=set(plan['diagnostic']['steps']) and item.get('case_id')==cid and item.get('adequate') is True and item.get('reason','MISSING') is None and item.get('uncertain') is False and set(records)==set(ROLES):
            for x in plan['diagnostic']['steps'][cid]:
                entry=records[x['role']];obs=entry['observation'];actual=gv.assess(obs,x['scenario'])
                if gv._project_case_observed(obs,x['snapshot'],x['entrypoint'],x['scenario']) and entry['claims']==actual and all(actual.get(k)=='SUPPORTED' for k in ('EXIT','FORMAT','KEEP')):
                    values[x['role']]=actual['VALUE']
        response=[values[k] for k in ROLES[2:]]
        out[cid]={'module_value':values[ROLES[1]],'cli_value':values[ROLES[0]],'replacement_response':'INCONCLUSIVE' if 'INCONCLUSIVE' in response else 'CONTRADICTED' if 'CONTRADICTED' in response else 'SUPPORTED'}
    return {'profile':PROFILE,'cases':out,'complete':bool(out) and all(v!='INCONCLUSIVE' for row in out.values() for v in row.values()),'semantic_status':'INCONCLUSIVE','semantic_completeness':'UNKNOWN','production_acceptance':'NOT_EVALUATED','dispatch_authorized':False}

def reconcile(store, rec):
    """Read-only projection of current complete durable diagnostic evidence."""
    from . import general_verification as gv, general_assurance as ga
    p=rec['plan'];r=rec['result']
    require(enabled(p) and rec['state']=='INCONCLUSIVE' and r and rec['current_review'] and gv.latest(store,rec['run_id'])['id']==rec['id'], 'Current terminal diagnostic required')
    expected,_=build_plan(store,p['diagnostic']['parent_id'],rec['id'],reviewed_candidate=p['diagnostic']['fixture_scope']=='REVIEWED_CAPTURED_CANDIDATE_ONLY')
    require(p==expected and rec['approval']=={'job_id':rec['id'],'plan_ref':rec['plan_ref'],'actor':'local-operator','authority':AUTHORITY}, 'Diagnostic identity or approval mismatch')
    require(r.get('job_id')==rec['id'] and r.get('plan_ref')==rec['plan_ref'] and r.get('candidate_sha256')==p['candidate_sha256'] and r.get('implementation_provenance')==p['implementation_provenance'] and r.get('coverage')==p['coverage'] and r.get('outcome')=='INCONCLUSIVE' and 'module_contribution' in r and 'cases' in r and 'claims' in r, 'Diagnostic result binding mismatch')
    chronology(store,rec,finished=True)
    require(ga.reconcile_workers(store,rec,r['cases'])==r['claims']=={c['id']:'INCONCLUSIVE' for c in p['claims']}, 'Diagnostic worker reconciliation failed')
    result=categories(p,r['cases']);require(result==r['module_contribution'], 'Diagnostic categories differ from receipts')
    return result

def categorical_report(store,jid,*,reviewed_identifiers):
    from . import general_verification as gv
    owns_snapshot=not store.db.in_transaction
    if owns_snapshot:store.db.execute('BEGIN')
    try:
        rec=gv.inspect(store,jid);require(enabled(rec['plan']), 'Module diagnostic required')
        require(reviewed_identifiers=={'cases':sorted(c['id'] for c in rec['plan']['contract']['cases']),'kinds':sorted(KINDS)}, 'Exact reviewed export identifiers required')
        return reconcile(store,rec)
    finally:
        if owns_snapshot:store.db.execute('ROLLBACK')
