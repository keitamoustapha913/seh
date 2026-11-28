"""Source-linked remediation of a rejected, fully observed qualification campaign.

No automatic process dispatch, permission change, acceptance waiver or retry of
uncertain work. All evidence originates from the controller's recorded campaign.
"""
from .contracts import ContractError, digest, encode
from . import campaigns


def packet(store,check_id,run_id):
    from . import candidate_verification as cv, trial
    rec=cv.inspect(store,check_id);p=rec['plan'];e=rec['evidence'];r=rec['result']
    if rec['run_id']!=run_id or rec['state']!='REJECTED' or not e or not r or 'campaign' not in p:
        raise ContractError('Remediation requires a rejected multi-scenario campaign in this session')
    snap=store.snapshot(run_id);suite=campaigns.load(campaigns.MULTI)
    if p['campaign']!=suite or p['campaign_sha256']!=digest(encode(suite)) or any(snap[k]!=p[k] for k in ('source_ref','baseline_ref','policy_ref')):
        raise ContractError('Remediation baseline or campaign changed')
    if cv._ref_status(p)!='OLD':raise ContractError('Rejected candidate repository changed')
    t,ref,c,code,mode=cv._capture(store,rec['trial_id'])
    if ref!=p['trial_result_ref'] or t['plan_ref']!=p['trial_plan_ref'] or c['snapshot_sha256']!=p['candidate_snapshot_sha256'] or digest(code)!=p['code_sha256'] or code.hex()!=p['code_hex'] or mode!=p['mode']:
        raise ContractError('Rejected candidate identity changed')
    if (r['plan_ref']!=rec['plan_ref'] or r['evidence_ref']!=rec['evidence_ref'] or e['plan_ref']!=rec['plan_ref']
        or e['candidate_commit']!=p['candidate_commit'] or e['candidate_snapshot_sha256']!=c['snapshot_sha256']
        or e.get('profile_sha256')!=p['campaign_sha256'] or e.get('adequate') is not True or not e.get('candidate')):
        raise ContractError('Rejected evidence identity or adequacy unavailable')
    cases={x['scenario']['id']:x for x in suite['cases']}
    observations=e['candidate'].get('scenarios',{})
    if set(observations)!=set(cases) or set(e.get('controls',{}))!=set(cases):raise ContractError('Incomplete campaign cannot authorize implementation remediation')
    failures=[];inventory=[]
    for sid,case in cases.items():
        if not campaigns.controls_adequate(e['controls'][sid],case,cv.assess):raise ContractError('Verification controls inadequate')
        item=observations[sid];obs=item['observation'];actual=cv.assess(obs,case['scenario'],case['oracles'])
        if (actual!=item['claims'] or set(actual)!=set(campaigns.CLAIMS) or 'INCONCLUSIVE' in actual.values()
            or obs.get('code_sha256')!=p['code_sha256'] or obs.get('quiescence')!='observed_group_absent' or obs.get('reason') is not None):
            raise ContractError('Remediation observation incomplete or inconsistent')
        inventory.append({'scenario_id':sid,'claims':actual})
        for claim,state in actual.items():
            if state!='CONTRADICTED':continue
            # Hex-encoded, bounded observation data, not executable feedback or agent instructions.
            if claim=='CLM-01':
                expected=case['oracles'][0]['expected'].encode();seen=bytes.fromhex(obs['stdout_hex']);detail={'expected_hex':expected.hex(),'observed_prefix_hex':seen[:1024].hex(),'observed_bytes':len(seen),'observed_sha256':digest(seen)}
            elif claim=='CLM-02':detail={'expected_exit_code':0,'observed_exit_code':obs['exit_code']}
            else:detail={'expected':'no_target_mutation','before':obs['before'],'after':obs['after'],'observed_target_change_events':sum(1 for event in obs['events'] if event['name']==case['scenario']['target'] and event['mask']&cv.CHANGES)}
            failures.append({'scenario_id':sid,'claim_id':claim,'requirement_id':'FIX-'+claim[-2:], 'detail':detail})
    if not failures or campaigns.aggregate(observations,suite)!=e['candidate']['claims']:raise ContractError('No independently observed implementation defect')
    return {'parent_check_id':check_id,'parent_trial_id':rec['trial_id'],'parent_plan_ref':rec['plan_ref'],'parent_evidence_ref':rec['evidence_ref'],'parent_result_ref':rec['result_ref'],
            'source_ref':snap['source_ref'],'baseline_ref':snap['baseline_ref'],'policy_ref':snap['policy_ref'],'profile_sha256':p['campaign_sha256'],
            'candidate_snapshot_sha256':c['snapshot_sha256'],'seed_code_sha256':digest(code),'seed_mode':mode,
            'backend_profile':t['plan']['backend']['profile'],'failures':failures,'previous_claim_inventory':inventory,
            'policy':'repair implementation only; preserve all obligations and rerun every scenario with fresh evidence; explicit new authorization required'},code
