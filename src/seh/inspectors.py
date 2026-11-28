"""Bounded local inspection of exact recorded artifacts, never live filesystem paths.

Descriptors are cooperative freshness bindings, not credentials. Display text
is escaped and paginated, not a lossless copy or export of artifact bytes.
"""
from pathlib import PurePosixPath
import difflib
import re
from .contracts import ContractError, decode, digest, encode
from .presentation import plain, quoted, verification_observation_line
from . import general_compilation as gc, implementation_batch as ib, candidate_verification as cv, general_verification as gv, trial
from . import execution_plan as ep

KINDS=('source','requirements','candidate','diff','evidence','diagnostics','readiness','plan','workers')
PAGE_LINES=60
PAGE_BYTES=24_000
MAX_TEXT=128_000
MAX_DIFF_LINES=1200
MAX_LINE=600


def _path_rows(prefix,path):
    """Keep long recorded paths inspectable without a lossy line abbreviation."""
    value=plain(path,len(path)).replace('\n','\\n')
    if len(value)<=350:return [prefix+' | '+value]
    chunks=[value[i:i+350] for i in range(0,len(value),350)]
    return [f'{prefix} | path {i}/{len(chunks)} | {chunk}' for i,chunk in enumerate(chunks,1)]


def parse(text):
    """Only a typed kind and numeric file/page selectors; never a filename."""
    words=text.strip().split()
    if not words or words[0].casefold()!='/inspect':raise ContractError('Expected /inspect')
    if len(words)==1:return 'source',0,1
    if len(words)>4 or words[1].casefold() not in KINDS:raise ContractError('Use /inspect KIND [FILE] [PAGE]; kind: '+', '.join(KINDS))
    if any(not re.fullmatch(r'[0-9]{1,6}',w) for w in words[2:]):raise ContractError('Only numeric file and page selectors are accepted')
    nums=[int(w) for w in words[2:]]
    kind=words[1].casefold();file=nums[0] if nums else 0;page=nums[1] if len(nums)==2 else 1
    if page<1 or (kind not in ('source','candidate','diff') and file!=0):raise ContractError('Invalid inspector selector')
    return kind,file,page


def _path(s):
    if not isinstance(s,str) or not s or len(s.encode())>4096:raise ContractError('Invalid captured path')
    p=PurePosixPath(s)
    if p.is_absolute() or str(p)!=s or any(x in ('.','..','.git') for x in p.parts) or '\\' in s or s=='.':raise ContractError('Noncanonical captured path')
    return s


def _files(rows):
    if type(rows) is not list or len(rows)>trial.LIMIT_FILES:raise ContractError('Captured inventory unavailable')
    out={};total=0
    for row in rows:
        if not isinstance(row,dict) or set(row)!={'path','sha256','size','mode','content_hex'}:raise ContractError('Captured file record incomplete')
        name=_path(row['path'])
        if name in out or type(row['size']) is not int or row['size']<0 or type(row['mode']) is not int or not 0<=row['mode']<=0o7777:raise ContractError('Invalid captured file metadata')
        if len(row['content_hex'])!=2*row['size'] or total+row['size']>trial.LIMIT_BYTES:raise ContractError('Captured file size mismatch')
        try:raw=bytes.fromhex(row['content_hex'])
        except (TypeError,ValueError) as e:raise ContractError('Captured bytes unavailable') from e
        if len(raw)!=row['size'] or digest(raw)!=row['sha256']:raise ContractError('Captured file digest mismatch')
        out[name]=(raw,row['mode']);total+=len(raw)
    return out


def _artifact_owner(store,run,table,owner,kind):
    # table is exclusively an internal literal, not supplied by model or user.
    row=store.db.execute('SELECT * FROM '+table+' WHERE id=? AND run_id=?',(owner,run)).fetchone()
    if not row or not row['result_ref']:raise ContractError('Exact recorded result unavailable for this session')
    plan_ref=decode(row['plan_ref']);result_ref=decode(row['result_ref'])
    plan=decode(store.artifact(plan_ref,kind+'_plan'));result=decode(store.artifact(result_ref,kind+'_result'))
    if result.get('plan_ref')!=plan_ref or plan.get('run_id')!=run:raise ContractError('Recorded subject mismatch')
    return row,plan_ref,result_ref,plan,result


def _candidate(store,run,snap):
    if 'general' in snap:
        rec=ib.latest(store,run)
        if not rec:raise ContractError('No captured general implementation batch')
        row,pr,rr,p,r=_artifact_owner(store,run,'implementation_batches',rec['id'],'implementation_batch')
        if row['state']!='CAPTURED' or r.get('batch_id')!=rec['id'] or p.get('batch_id')!=rec['id']:raise ContractError('Latest batch has no captured candidate')
        i=r['integration']; files=ib.unpack(i['files']);base=ib.unpack(p['seed'])
        if digest(encode(i['files']))!=i['git']['snapshot_sha256']:raise ContractError('Integrated snapshot digest mismatch')
        from .execution_plan import latest
        current=latest(store,run)
        if p.get('worker_receipt_version')==1:
            from .general_assurance import reconcile_batch
            reconcile_batch(store,rec)
            freshness='CURRENT_RECORDED' if current and current['current'] and current['plan_ref']==p['execution_plan_ref'] else 'HISTORICAL'
        else:freshness='HISTORICAL_UNBOUND_WORKERS'
        return {'owner':rec['id'],'refs':[pr,rr],'freshness':freshness}, {k:(v,None) for k,v in base.items()},{k:(v,None) for k,v in files.items()}
    rows=trial.trials(store,run)
    if not rows:raise ContractError('No captured implementation trial')
    tid=rows[0]['id'];row,pr,rr,p,r=_artifact_owner(store,run,'trials',tid,'trial')
    c=r.get('candidate')
    if row['state']!='CAPTURED' or r.get('trial_id')!=tid or p.get('trial_id')!=tid or not c or c['base_commit']!=p['base_commit'] or c['snapshot_sha256']!=digest(encode(c['files'])) or r['execution']['quiescence']!='observed_group_absent':raise ContractError('Captured candidate provenance unavailable')
    files=_files(c['files']);base=None
    if 'base_snapshot' in p:
        base=_files(p['base_snapshot'])
        if [{k:v for k,v in x.items() if k!='content_hex'} for x in p['base_snapshot']]!=[x for x in p['base_inventory'] if not x['path'].startswith('.git/')]:raise ContractError('Prepared baseline snapshot mismatch')
    current=all(snap[k]==p[k] for k in ('baseline_ref','source_ref','policy_ref'))
    return {'owner':tid,'refs':[pr,rr],'freshness':'CURRENT_RECORDED' if current else 'HISTORICAL'},base,files


def _literal(raw):
    if len(raw)>MAX_TEXT:return None,'Text exceeds inspector byte budget'
    if b'\0' in raw:return None,'Binary/NUL-containing material not displayed as text'
    try:return raw.decode('utf-8'),None
    except UnicodeDecodeError:return None,'Non-UTF-8 material not displayed as text'


def _line_rows(raw,spans=None):
    text,reason=_literal(raw)
    if reason:return ['! '+reason]
    if spans is not None:
        rows=[]
        for i,s in enumerate(spans,1):
            q=s['quote'];rows.append(f"{i:6} | bytes [{s['start']},{s['end']}) | {s['id']} | "+q.removesuffix('\n').removesuffix('\r'))
        return rows or ['Empty source']
    return [f'{i:6} | '+x for i,x in enumerate(re.split(r'\r\n|\r|\n',text),1)]


def _diff(before,after):
    if before is None:before=b''
    if after is None:after=b''
    a,ar=_literal(before);b,br=_literal(after)
    if ar or br:return ['! Diff unavailable: '+(ar or br)]
    a=a.splitlines(keepends=True);b=b.splitlines(keepends=True)
    if len(a)+len(b)>MAX_DIFF_LINES:return ['! Diff exceeds bounded line budget; inspect captured file separately.']
    return [x.removesuffix('\n').removesuffix('\r') for x in difflib.unified_diff(a,b,fromfile='reviewed baseline',tofile='captured candidate',n=3)] or ['No text changes (mode-only changes may exist).']


def _fixture_evidence(store,run):
    ids=cv.checks(store,run)
    if not ids:raise ContractError('No fixture verification record')
    rec=cv.inspect(store,ids[0]['id']);p=rec['plan'];e=rec.get('evidence');r=rec.get('result')
    if not e or not r or r.get('evidence_ref')!=rec['evidence_ref'] or r.get('plan_ref')!=rec['plan_ref'] or p.get('run_id')!=run or e.get('check_id')!=rec['id'] or e.get('plan_ref')!=rec['plan_ref'] or any(e.get(k)!=p.get(k) for k in ('candidate_commit','candidate_snapshot_sha256','oracle_sha256')):raise ContractError('Exact verification evidence unavailable')
    # Explicitly bind the evidence to its owning captured trial (not a live path).
    _,tpr,trr,tp,tr=_artifact_owner(store,run,'trials',rec['trial_id'],'trial')
    if p['trial_plan_ref']!=tpr or p['trial_result_ref']!=trr or tr['candidate']['snapshot_sha256']!=p['candidate_snapshot_sha256']:raise ContractError('Evidence/candidate binding mismatch')
    latest=trial.trials(store,run);fresh='CURRENT_RECORDED' if latest and latest[0]['id']==rec['trial_id'] and rec['generation']==store.snapshot(run)['generation'] else 'HISTORICAL'
    refs=[rec['plan_ref'],rec['evidence_ref'],rec['result_ref'],trr]
    # Recorded evidence, not a newly computed conformance decision. Use bounded
    # JSON lines to expose expected/observed values and all controls, not code.
    if 'campaign' in p:expect=p['campaign']
    else:expect={'scenario':p.get('scenario'),'oracles':p.get('oracles')}
    return {'owner':rec['id'],'refs':refs,'freshness':fresh}, {'recorded_state':rec['state'],'expected':expect,'observations':e,'limitations':['Finite cooperative fixture observations; no production acceptance','No escaped-descendant exclusion guarantee']}


def _general_evidence(store,run):
    r=gv.latest(store,run)
    if not r or not r['result']:raise ContractError('No general diagnostic result')
    p=r['plan'];e=r['result']
    if p['run_id']!=run or e.get('job_id')!=r['id'] or e.get('plan_ref')!=r['plan_ref'] or e.get('candidate_sha256')!=p['candidate_sha256']:raise ContractError('General evidence subject mismatch')
    subject={'owner':r['id'],'refs':[r['plan_ref'],r['result_ref']],
             'freshness':'CURRENT_REVIEW_ONLY' if r['current_review'] else 'HISTORICAL'}
    from . import module_diagnostic as md
    if md.enabled(p):
        subject['refs'].append(p['diagnostic']['parent_result_ref'])
        return subject, {'module_rows': _module_evidence_rows(r, md.reconcile(store,r))}
    from .general_assurance import reconcile_verification_result
    reconcile_verification_result(store,r)
    return subject, {'recorded_state':r['state'],'expected':p['contract'],'observations':e,
                     'limitations':p['limitations'],'reconciled_verdict':e['outcome']}


def _module_evidence_rows(record, categories):
    from .oracle_v2 import INTEGER, captured_hex

    plan=record['plan'];packet=plan['diagnostic']
    cases=record['result']['cases']
    rows=['Reconciled module contribution',
          'Recorded state: '+record['state'],
          'Semantic status: '+categories['semantic_status'],
          'Diagnostic coverage: '+('complete' if categories['complete'] else 'incomplete'),
          'Reviewed claim: '+packet['claim_id'],
          'Parent verification: '+packet['parent_id']]
    for cid, category in categories['cases'].items():
        rows += ['', 'Scenario: '+cid,
                 f"CLI value: {category['cli_value']} · Module value: {category['module_value']}",
                 'Replacement response: '+category['replacement_response']]
        recorded=cases.get(cid,{}).get('diagnostic_roles',{})
        for step in packet['steps'][cid]:
            role=step['role']
            expected=next(check['expected'] for check in step['scenario']['checks']
                          if check['kind']=='stdout_integer_value')
            item=recorded.get(role,{})
            obs=item.get('observation',{})
            observed='unavailable'
            if captured_hex(obs,'stdout_hex'):
                raw=obs['stdout_hex']
                text=bytes.fromhex(raw).decode('ascii',errors='replace').rstrip('\n') if len(raw)<=64 else ''
                observed=text if INTEGER.fullmatch(text) else 'unavailable as a bounded integer'
            claims=item.get('claims',{})
            rows += [role, f"  Expected {expected} · Observed {observed} · Value {claims.get('VALUE','INCONCLUSIVE')}",
                     f"  Format {claims.get('FORMAT','INCONCLUSIVE')} · Target {claims.get('KEEP','INCONCLUSIVE')}"]
    return rows+['',*plan['limitations']]


def _observed_stream(obs,stream):
    raw=obs.get(stream+'_hex')
    if not isinstance(raw,str):return ['Observed '+stream+': unavailable']
    if len(raw)>2*MAX_TEXT:return ['Observed '+stream+': exceeds display budget']
    try:value=bytes.fromhex(raw).decode('utf-8')
    except (ValueError,UnicodeDecodeError):return ['Observed '+stream+': binary or invalid UTF-8']
    return ['Observed '+stream+' (literal escaped): '+value.replace('\r','\\r').replace('\n','\\n')]


def _json_rows(value):
    import json
    return json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2).split('\n')


def _worker_rows(store, batch):
    from .worker_guardian import WorkerGuardianError

    plan = batch['plan']
    workers = batch['workers']
    units = {worker['unit_id'] for worker in workers}
    if (plan['batch_id'] != batch['id'] or plan['run_id'] != batch['run_id']
        or units != set(plan['units']) or len(units) != len(workers)):
        raise ContractError('Implementation worker inventory mismatch')
    rows = ['Recorded batch state: '+batch['state'],
            'Seed snapshot SHA-256: '+digest(encode(plan['seed'])), '']
    for worker in workers:
        unit = worker['unit_id']
        rows += [f"Worker {unit} · {worker['state']}", 'Attempt: '+worker['attempt_id'],
                 'Task SHA-256: '+digest(plan['prompts'][unit].encode())]
        if not worker['result_ref']:
            if worker['state']=='CAPTURED':raise ContractError('Captured implementation worker has no result')
            rows.append('No recorded worker result.')
        elif plan.get('worker_receipt_version') != 1:
            rows.append('Historical result has no exact attempt binding.')
        else:
            result = ib.bound_worker_result(store, batch, worker)
            rows.append('Result SHA-256: '+worker['result_ref']['sha256'])
            category = result.get('error_code')
            if isinstance(category, str) and category in WorkerGuardianError.MESSAGES:
                rows.append(WorkerGuardianError.MESSAGES[category]+'.')
            if result.get('capture_error'):
                rows.append('Candidate capture was refused.')
        rows.append('')
    return rows


def _plan_ids(label, ids):
    values = ', '.join(ids)
    if len(label) + len(values) <= 100:
        return [label + ': ' + (values or 'none')]
    return [label + ':'] + ['  ' + value for value in ids]


def _plan_rows(record):
    plan = record['plan']
    preview = ep.reconcile_initial_schedule(plan)
    current = record['current']
    rows = ['Worker limit: ' + str(plan['max_workers']), 'Dispatch authority: none']
    if current:
        rows += _plan_ids('Starting wave', preview['eligible_now'])
        rows.append('Preview assumes no checkpoints, active workers or available interface contracts.')
    else:
        rows.append('Historical plan. Rebuild from the current review to see a starting wave.')
    units = sorted(plan['units'], key=lambda unit: (-unit['critical_path_rank'], unit['id']))
    for unit in units:
        uid = unit['id']
        status = (' · selected' if uid in preview['eligible_now'] else ' · waiting') if current else ''
        rows += ['', f"Unit {uid} · priority rank {unit['critical_path_rank']}{status}"]
        for label, key in (('Obligations','obligation_ids'), ('Hard prerequisites','hard_prerequisites'),
                           ('Interface contracts','interface_prerequisites'), ('Exclusive resources','exclusive_resources')):
            if unit[key]:
                rows += _plan_ids(label, unit[key])
        rows.extend('Unit blocker: ' + reason for reason in unit['blockers'])
        if current:
            rows.extend('Waiting: ' + reason for reason in preview['waiting'].get(uid, ()))
    rows += ['', 'PLAN CONSTRAINTS']
    rows.extend('Compatible pair: ' + ' + '.join(pair) for pair in plan['compatible_pairs'])
    rows.extend('Plan blocker: ' + reason for reason in plan['blockers'])
    rows.extend('Authority blocker: ' + reason for reason in plan['authority_blockers'])
    rows += _plan_ids('Integration claims awaiting checkpoints', preview['integration_claims_pending'])
    return rows


def _requirements_rows(review, manifest, plan):
    package=review['package']; assessment=review['assessment']
    spans={span['id']:(doc['path'], index, span['start'])
           for index,doc in enumerate(manifest['documents'],1) for span in doc['spans']}
    claims={obligation['id']:[] for obligation in package['obligations']}
    for claim in package['claims']:
        for oid in claim['obligation_ids']:
            claims[oid].append(claim)
    rows=[f"Candidate review revision: {review['revision']}",
          'Review acknowledgement: '+('recorded' if review['acknowledgement_ref'] else 'pending'),
          'Semantic completeness: '+assessment['semantic_completeness'],
          f"{assessment['obligation_count']} obligations · {assessment['claim_count']} claims · "
          f"{len(assessment['unreviewed_spans'])} unreviewed spans · {len(assessment['open_issues'])} open issues"]
    if plan:
        status = ('matches this review' if plan['current'] else
                  'belongs to an earlier review or has different bindings')
        rows.append(f'Execution plan {status} · /inspect plan')
    for obligation in package['obligations']:
        oid=obligation['id']
        rows += ['', f"Obligation {oid} · {obligation['modality']} · {obligation['scope']}"]
        anchors=obligation['anchors']
        if len(anchors)!=1 or anchors[0]['quote']!=obligation['statement']:
            rows += ['Proposed meaning']+quoted(obligation['statement'],300)
        for anchor in anchors:
            path,index,offset=spans[anchor['span_id']]
            byte_range=f"bytes [{offset+anchor['start']}, {offset+anchor['end']})"
            if len(path)<=260:
                rows.append(f'Source: {path} · {byte_range} · /inspect source {index}')
            else:
                rows += _path_rows('Source',path)+[f'{byte_range} · /inspect source {index}']
            rows += quoted(anchor['quote'],300)
        rows.extend(f"Claim {claim['id']} · {claim['method']}" for claim in claims[oid])
        if not claims[oid]:
            rows.append('No verification claim recorded.')
    if package['relationships']:
        rows += ['', 'REVIEWED RELATIONSHIPS']
        rows.extend(f"{rel['from']} {rel['type']} {rel['to']} · {rel['id']}"
                    for rel in package['relationships'])
    if package['issues']:
        rows += ['', 'OPEN ISSUES']
        for issue in package['issues']:
            rows.extend([issue['id'],*quoted(issue['description'],300)])
    return rows


def _build(store,run,kind,file):
    snap=store.snapshot(run);general='general' in snap
    subject={'owner':run,'refs':[snap['baseline_ref'],snap['source_ref']],'freshness':'CURRENT_RECORDED'}
    if kind=='source':
        if general:
            ref,m=gc.manifest(store,run);docs=m['documents'];subject['refs']=[ref]+[d['source_ref'] for d in docs]
            if not file:subject['source_inventory']=True
        else:docs=[{'id':'FIXTURE','path':'Original imported source','source_ref':snap['source_ref'],'spans':snap['spans']}]
        if not file:
            rows=[]
            if general:
                rows+=['Imported documents: '+str(len(docs)),'Excluded (not imported): '+str(len(m['excluded_non_markdown'])),'']
            for i,d in enumerate(docs,1):
                rows += _path_rows(f'{i} | {d["id"]}',d['path'])+[f'{d["id"]} | SHA-256 {d["source_ref"]["sha256"]}']
            if general and m['excluded_non_markdown']:
                rows+=['']
                for path in m['excluded_non_markdown']:rows+=_path_rows('Excluded',path)
            return subject,rows
        if not 1<=file<=len(docs):raise ContractError('Unknown source file index')
        d=docs[file-1];raw=store.artifact(d['source_ref'],'source');return subject,_path_rows('Source path',d['path'])+['Exact byte anchors; display escaped and bounded.']+_line_rows(raw,d['spans'])
    if kind=='requirements':
        if general:
            r=gc.latest(store,run)
            if not r:raise ContractError('No reviewed candidate requirement inventory')
            manifest_ref,manifest=gc.manifest(store,run)
            subject['refs']=[manifest_ref,r['package_ref']]
            if r['acknowledgement_ref']:subject['refs'].append(r['acknowledgement_ref'])
            plan=snap['general'].get('execution_plan')
            if plan:subject['refs'].append(plan['plan_ref'])
            v={'assessment':r['assessment'],'review':r['package'],'acknowledgement_ref':r['acknowledgement_ref']}
            return subject,_requirements_rows(r,manifest,plan)+['','RECORDED REVIEW DETAIL']+_json_rows(v)
        else:v={'scope':'pinned fixture; candidate pending owner review','contract':snap['contract'],'semantic_completeness':'UNKNOWN'}
        return subject,_json_rows(v)
    if kind in ('candidate','diff'):
        subject,base,candidate=_candidate(store,run,snap)
        if kind=='diff' and base is None:raise ContractError('Historical baseline bytes were not retained; diff unavailable')
        names=sorted(candidate if kind=='candidate' else set(base)|set(candidate))
        if not file:
            rows=[]
            for i,name in enumerate(names,1):
                old=(base or {}).get(name);new=candidate.get(name);val=new or old
                status='BASELINE_UNKNOWN' if base is None else 'ADDED' if old is None else 'DELETED' if new is None else 'UNCHANGED' if old==new else 'MODIFIED'
                _,reason=_literal(val[0]);rows.append(f'{i} | {status} | {name} | {len(val[0])} bytes | SHA-256 {digest(val[0])}'+(' | '+reason if reason else ''))
            return subject,rows or ['Empty inventory']
        if not 1<=file<=len(names):raise ContractError('Unknown captured file index')
        name=names[file-1];old=(base or {}).get(name);new=candidate.get(name)
        rows=[name,'Baseline SHA-256: '+(digest(old[0]) if old else 'not present/retained'),'Candidate SHA-256: '+(digest(new[0]) if new else 'not present'),'Recorded modes: '+str(old[1] if old else None)+' -> '+str(new[1] if new else None)]
        return subject,rows+(_line_rows(new[0]) if kind=='candidate' else _diff(old[0] if old else None,new[0] if new else None))
    if kind=='evidence':
        subject,v=(_general_evidence if general else _fixture_evidence)(store,run)
        if 'module_rows' in v:
            return subject,v['module_rows']
        rows=['Recorded state: '+v['recorded_state'],'Expected and observed outcomes below; no new verification performed.']
        if 'reconciled_verdict' in v:
            rows.insert(1,'Reconciled verdict: '+v['reconciled_verdict'])
        if general:
            e=v['observations'];rows+=['Aggregate claims: '+str(e['claims'])]
            if v['expected']['schema_version']=='cli-observations-0.2':
                rows+=['Oracle profile: cli-observations-0.2','Structural observations (not semantic support): '+str(e.get('structural_observations',{})),'Finite variant assessment: '+str(e.get('oracle_assessment',{}))]
            for case in v['expected']['cases']:
                item=e['cases'].get(case['id'],{});candidate=item.get('candidate') or {};obs=candidate.get('observation',{})
                rows+=['Scenario: '+case['id'],'Expected typed checks: '+str(case['checks']),'Recorded claims: '+str(candidate.get('claims',{})),verification_observation_line(obs).strip()]
                for stream in ('stdout','stderr'):
                    rows+=_observed_stream(obs,stream)
                rows+=['Control '+k+': '+str(c.get('claims')) for k,c in item.get('controls',{}).items()]
        else:
            e=v['observations'];candidate=e.get('candidate') or {};rows+=['Aggregate claims: '+str(candidate.get('claims',{}))]
            cases=v['expected'].get('cases')
            if cases is None:cases=[v['expected']]
            for case in cases:
                sid=case['scenario']['id'] if 'id' in case['scenario'] else 'legacy scenario'
                item=candidate.get('scenarios',{}).get(sid,{}) if 'scenarios' in candidate else candidate
                obs=item.get('observation',{});rows+=['Scenario: '+sid,'Expected oracles: '+str(case['oracles']),'Recorded claims: '+str(item.get('claims',{})),verification_observation_line(obs).strip()]
                rows+=_observed_stream(obs,'stdout')+_observed_stream(obs,'stderr')
                controls=e['controls'].get(sid,{}) if 'scenarios' in candidate or 'cases' in v['expected'] else e['controls']
                rows+=['Control '+k+': '+str(c.get('claims')) for k,c in controls.items()]
        return subject,rows+['','Complete recorded detail (paged; individual long lines may be abbreviated):']+_json_rows(v)
    if kind=='plan':
        record = ep.latest(store, run)
        if not record:
            raise ContractError('No execution plan is recorded for this session')
        current = record['current']
        subject.update(owner=record['id'], refs=[record['plan_ref']], plan_current=current,
                       freshness='CURRENT_RECORDED' if current else 'HISTORICAL')
        return subject, _plan_rows(record)
    if kind=='workers':
        batch = ib.latest(store, run)
        if not batch:raise ContractError('No implementation batch is recorded for this session')
        rows = _worker_rows(store, batch)
        subject.update(owner=batch['id'], refs=[batch['plan_ref']],
                       batch_state=batch['state'], batch_result_ref=batch['result_ref'],
                       worker_inventory_sha256=digest(encode(batch['workers'])))
        return subject, rows
    if kind=='readiness':
        if not general:raise ContractError('General-readiness inspection requires an imported general specification collection')
        from .general_assurance import inspect
        record=inspect(store,run)
        subject['readiness_sha256']=digest(encode(record))
        subject['refs'] += [record[k] for k in ('manifest_ref','review_ref','plan_ref','batch_ref','check_ref','reviewed_project_ref') if record[k]]
        rows=[
            'Diagnostic readiness: '+record['diagnostic_readiness'],
            'Reviewed project readiness: '+record['reviewed_project_readiness'],
            'Production acceptance: '+record['production_acceptance'],
            'Dispatch authorized: '+('yes' if record['dispatch_authorized'] else 'no'),
            'Evidence linked to current candidate: '+('yes' if record['current_candidate_linked'] else 'no'),
            'Evidence receipts: '+record['receipt_state'],
            '',
        ]
        if record['blockers']:
            rows.append('RECORDED BLOCKERS')
            rows.extend(f'{item["code"]} | {item["detail"]}' for item in record['blockers'])
        else:
            rows.append('No blockers recorded for the finite diagnostic scope.')
        if 'PROJECT_REVIEW_REQUIRED' in record['reviewed_project_blockers']:
            rows.append('PROJECT_REVIEW_REQUIRED | No reviewed project profile')
        return subject,rows+['','TECHNICAL RECORD']+_json_rows(record)
    if kind=='diagnostics':
        from .application import Service
        v=Service._diagnostics(store,run);subject['journal_through']=store.db.execute('SELECT coalesce(max(seq),0) FROM events WHERE run_id=?',(run,)).fetchone()[0]
        subject['diagnostics_sha256']=digest(encode(v))
        return subject,_json_rows(v)
    raise ContractError('Unsupported inspector kind')


def _page(lines,page):
    # Bound both line count and encoded display size. Preserve all page ranges;
    # overlong source lines are explicitly abbreviated, not silently dropped.
    pages=[];current=[];size=0
    for line in lines:
        line=plain(line,MAX_LINE).replace('\n','\\n')
        n=len(line.encode('utf-8'))+1
        if current and (len(current)>=PAGE_LINES or size+n>PAGE_BYTES):pages.append(current);current=[];size=0
        current.append(line);size+=n
    if current or not pages:pages.append(current)
    if not 1<=page<=len(pages):raise ContractError('Unknown inspector page; reopen inventory')
    return pages[page-1],len(pages)


def select(store,run,kind,file=0,page=1):
    if kind not in KINDS or type(file) is not int or file<0 or type(page) is not int or page<1 or (file and kind not in ('source','candidate','diff')):raise ContractError('Invalid inspector selection')
    try:subject,rows=_build(store,run,kind,file)
    except ContractError:raise
    except (KeyError,TypeError,ValueError,AttributeError,IndexError,OverflowError) as exc:raise ContractError('Recorded inspection material inconsistent or unavailable') from exc
    generation=store.db.execute('SELECT generation FROM runs WHERE id=?',(run,)).fetchone()[0]
    lines,count=_page(rows,page)
    descriptor={'version':1,'store':{'epoch':store.epoch,'file_key':list(store.file_key)},'run_id':run,'generation':generation,'kind':kind,'file':file,'page':page,'subject':subject,'view_sha256':digest(encode(lines))}
    descriptor['sha256']=digest(encode(descriptor))
    return {'descriptor':descriptor,'lines':lines,'page_count':count,'display_policy':'Bounded sanitized text; not a lossless export. No execution or automatic disclosure.'}


def resolve(store,descriptor):
    if type(descriptor) is not dict:raise ContractError('Exact inspection descriptor required')
    try:view=select(store,descriptor['run_id'],descriptor['kind'],descriptor['file'],descriptor['page'])
    except (KeyError,TypeError,ValueError) as e:raise ContractError('Inspection descriptor unavailable') from e
    if view['descriptor']!=descriptor:raise ContractError('Inspection subject or store changed; reopen selection')
    return view


def move(store,descriptor,*,page=None,file=None):
    """Follow a pinned selection without silently substituting a newer subject."""
    old=resolve(store,descriptor)
    result=select(store,descriptor['run_id'],descriptor['kind'],descriptor['file'] if file is None else file,descriptor['page'] if page is None else page)
    if result['descriptor']['subject']!=old['descriptor']['subject']:raise ContractError('Pinned artifact changed')
    return result


def render(view, *, issue=None):
    d=view['descriptor'];s=d['subject'];cmd=f"/inspect {d['kind']} {d['file']}"
    lines=['# Engineering inspector: '+d['kind'],'Pinned recorded artifact · '+s['freshness'],'Owner: '+s['owner'],'Page '+str(d['page'])+'/'+str(view['page_count']),view['display_policy']]
    if issue is not None:
        reopen=f"/inspect {d['kind']}"+(f" {d['file']}" if d['file'] else '')
        lines[1:2]=[f'! Reopen with {reopen}',plain(issue,240).replace('\n','\\n'),'Previously pinned page shown below.']
    if s.get('source_inventory') is True:
        lines += ['Manifest SHA-256: '+s['refs'][0]['sha256'],str(len(s['refs'])-1)+' document identities are listed in the inventory.']
    else:
        lines += ['Artifact SHA-256: '+r['sha256'] for r in s['refs']]
    if issue is None:
        if d['page']>1:lines+=['Previous: '+cmd+' '+str(d['page']-1)]
        if d['page']<view['page_count']:lines+=['Next: '+cmd+' '+str(d['page']+1)]
        if d['kind'] in ('source','candidate','diff') and d['file']==0:lines+=['Open a listed file: /inspect '+d['kind']+' FILE_INDEX']
    controls='Esc: return' if issue is not None else 'Esc: return · Left/Right: pinned page · /inspect KIND [FILE] [PAGE]'
    return lines+['']+['│ '+line for line in view['lines']]+['',controls]
