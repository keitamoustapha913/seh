"""Read-only general-profile readiness reconciliation; never an approval gate bypass.

Only linked finite CLI evidence is supported. Source accounting is not semantic
completeness and a captured initial wave is not a verified checkpoint.
"""
from .contracts import ContractError, decode, digest, encode
from . import general_compilation as gc, execution_plan as ep, implementation_batch as ib, general_verification as gv, oracle_v2 as ov


def reconcile_workers(store, rec, cases):
    """Bind every collected case to its exact durable worker receipt.

    An uncollected case may be absent; it cannot appear as supported evidence.
    Does not trust a candidate-supplied oracle or infer completion from exit 0.
    """
    plan=rec['plan']; expected={c['id'] for c in plan['contract']['cases']}
    workers={w['case_id']:w for w in rec['workers']}
    if set(workers)!=expected or not set(cases)<=expected:
        raise ContractError('Verification worker inventory mismatch')
    for cid,w in workers.items():
        if w['state'] in ('COLLECTED','UNCERTAIN'):
            if cid not in cases or not w['result_ref']:
                raise ContractError('Verification worker receipt missing')
            item=decode(store.artifact(w['result_ref'],'general_case_observation'))
            wanted={'job_id':rec['id'],'plan_ref':rec['plan_ref'],'case':cases[cid]}
            if plan.get('worker_receipt_version')==1:wanted['attempt_id']=w['attempt_id']
            if item!=wanted:
                raise ContractError('Verification worker receipt identity mismatch')
            if plan.get('worker_ownership') and w['state']=='COLLECTED':
                from . import worker_guardian as wg
                wg.require_result(store,'general_checks',rec['id'],cid,cases[cid])
            if cases[cid].get('case_id')!=cid or (cases[cid].get('uncertain') is True)!=(w['state']=='UNCERTAIN'):
                raise ContractError('Verification worker disposition mismatch')
        elif cid in cases or w['result_ref']:
            raise ContractError('Uncollected worker carries a result')
    return gv.aggregate(plan,cases)


def reconcile_verification_result(store, check):
    """Reconcile a finite CLI result independently of its current readiness linkage."""
    plan, result = check['plan'], check['result']
    if (result['job_id'] != check['id'] or result['plan_ref'] != check['plan_ref']
            or result['candidate_sha256'] != plan['candidate_sha256']
            or result['coverage'] != plan['coverage']):
        raise ContractError('Verification result subject mismatch')
    if digest(store.artifact(plan['candidate_ref'], 'general_cli_candidate')) != plan['candidate_sha256']:
        raise ContractError('Verification candidate identity mismatch')

    cases = result['cases']
    claims = reconcile_workers(store, check, cases)
    if claims != result['claims']:
        raise ContractError('Aggregate claim mismatch')
    oracle = gv.oracle_assessment(plan, cases) if plan.get('project_review_ref') else None
    if oracle != result.get('oracle_assessment'):
        raise ContractError('Oracle assessment differs from worker receipts')
    if plan['contract']['schema_version'] == ov.PROFILE:
        if result.get('structural_observations') != gv.structural_observations(plan, cases):
            raise ContractError('Structural observation reconciliation failed')
    uncertain = any(worker['state'] == 'UNCERTAIN' for worker in check['workers'])
    outcome = gv.scoped_outcome(plan, claims, uncertain=uncertain, oracle=oracle)
    state = 'UNCERTAIN' if uncertain else 'INCONCLUSIVE' if outcome == 'INCONCLUSIVE' else 'FINISHED'
    if result.get('outcome') != outcome or check['state'] != state:
        raise ContractError('Verification verdict differs from reconciled observations')
    return claims, oracle


def reconcile_batch(store,rec):
    p=rec['plan'];r=rec['result'];workers={w['unit_id']:w for w in rec['workers']}
    if rec['state']!='CAPTURED' or not r or r.get('plan_ref')!=rec['plan_ref'] or r.get('batch_id')!=rec['id'] or set(workers)!=set(p['units']) or r.get('pending_units')!=p['pending_units']:
        raise ContractError('Captured batch inventory mismatch')
    if p.get('worker_receipt_version')!=1:raise ContractError('Historical batch lacks exact worker receipt binding; new linked verification requires a fresh reviewed batch')
    if 'wave_index' in p:
        from . import project_review as pr, verified_checkpoint as vc, worker_guardian as wg
        policy=pr.current(store,rec['run_id'],p.get('project_review_ref'));layout=policy.get('continuation')
        if not layout or p.get('worker_ownership')!=wg.PROFILE:raise ContractError('Continuation receipt profile mismatch')
        if p['wave_index']==0:
            if p['seed']!=policy['seed'] or p['units']!=layout['first_units'] or set(p['pending_units'])!=set(layout['second_units']) or p.get('completed_units')!=[] or p.get('checkpoint_ref') is not None:
                raise ContractError('Predecessor wave inventory mismatch')
        elif p['wave_index']==1:
            receipt,seed=vc.require(store,rec['run_id'],p['project_review_ref'],p.get('checkpoint_ref'))
            if p['seed']!=seed or p['units']!=receipt['successor_units'] or p.get('completed_units')!=receipt['verified_units'] or p['pending_units']!=[]:
                raise ContractError('Successor wave inventory mismatch')
            cpseq=vc.event_sequence(store,rec['run_id'],vc.EVENT,{'checkpoint_ref':p['checkpoint_ref'],'project_review_ref':p['project_review_ref']})
            prepared=vc.event_sequence(store,rec['run_id'],'implementation_batch_prepared',{'batch_id':rec['id'],'plan_ref':rec['plan_ref']})
            authorized=vc.event_sequence(store,rec['run_id'],'implementation_batch_authorized',{'batch_id':rec['id'],'approval_ref':rec['approval_ref']})
            launched=vc.event_sequence(store,rec['run_id'],'implementation_batch_intent',{'batch_id':rec['id'],'plan_ref':rec['plan_ref'],'approval_ref':rec['approval_ref']})
            if not cpseq<prepared<authorized<launched:raise ContractError('Successor authorization chronology mismatch')
        else:raise ContractError('Unknown continuation wave')
    candidates={}
    for uid,w in workers.items():
        if w['state']!='CAPTURED' or not w['result_ref']:raise ContractError('Missing captured implementation worker')
        item=ib.bound_worker_result(store,rec,w)
        if type(item.get('files')) is not dict:raise ContractError('Implementation worker receipt mismatch')
        if p.get('worker_ownership'):
            from . import worker_guardian as wg
            wg.require_result(store,'implementation_batches',rec['id'],uid,{k:v for k,v in item.items() if k not in ('batch_id','plan_ref','attempt_id')})
        obs=item.get('observation',{})
        if obs.get('quiescence')!='observed_group_absent' or obs.get('reason') is not None or obs.get('exit_code')!=0 or obs.get('telemetry',{}).get('terminal_success') is not True:raise ContractError('Implementation worker transport not established')
        from .project_review import reconcile_scope
        reconcile_scope(p,uid,item)
        candidates[uid]=item['files']
    if r['worker_states']!={u:'CAPTURED' for u in workers}:raise ContractError('Implementation worker state mismatch')
    composed=ib.compose(p['seed'],candidates);integration=r['integration']
    if composed['conflicts'] or composed['files']!=integration['files'] or integration['conflicts'] or digest(encode(integration['files']))!=integration['git']['snapshot_sha256']:
        raise ContractError('Integrated candidate does not reconcile with captured workers')
    if p.get('composition_ownership'):
        from . import composition_guardian as cg
        cg.require_result(store,rec['id'],integration)
    return integration['files']


def inspect(store,run):
    ref,manifest=gc.manifest(store,run); review=gc.latest(store,run)
    plan=ep.latest(store,run); batch=ib.latest(store,run); check=gv.latest(store,run)
    from .admission import active
    blockers=[]; units=[]; claims=[]; obligations=[]
    def block(code,detail):blockers.append({'code':code,'detail':detail})
    if active(store):block('UNRESOLVED_OPERATION','Active or uncertain operation in this store')
    if not review:block('REVIEW_MISSING','No candidate semantic inventory')
    else:
        a=review['assessment'];pkg=review['package']
        for key in ('unreviewed_spans','open_issues','obligations_without_claims','excluded_non_markdown','unreviewed_reference_count'):
            if a[key]:block(key.upper(),str(a[key]))
        if not pkg['obligations']:block('EMPTY_OBLIGATIONS','No obligations selected')
        if not review['acknowledgement_ref']:block('ACKNOWLEDGEMENT_MISSING','Exact candidate review has not been acknowledged')
    plan_current=bool(plan and plan['current'] and review and plan['plan']['review_ref']==review['package_ref'])
    if not plan_current:block('PLAN_MISSING_OR_STALE','No current dependency and context plan')
    else:
        try:
            ep.reconcile_initial_schedule(plan['plan'])
        except ContractError as exc:
            block('PLAN_SCHEDULE_UNRECONCILED',str(exc))
            plan_current=False
    if plan_current:
        for msg in plan['plan']['blockers']:block('PLAN_BLOCKER',msg)
        for u in plan['plan']['units']:
            units.append({'id':u['id'],'obligations':u['obligation_ids'],'closure':u['context_closure_ids'],'blockers':u['blockers'],'state':'NOT_CAPTURED'})
            for msg in u['blockers']:block('UNIT_BLOCKER',u['id']+': '+msg)
            try:ep.unit_context(store,run,u['id'])
            except ContractError as exc:block('CONTEXT_UNAVAILABLE',u['id']+': '+str(exc))
    linked=False; receipt_state='NOT_EVALUATED'; observed={}; project_status='LEGACY_DIAGNOSTIC_ONLY'; project_blockers=[]
    from . import project_review as pr
    reviewed=pr.latest_ref(store,run)
    if reviewed:
        try:pr.current(store,run,reviewed);project_status='REVIEWED_PROFILE'
        except (ContractError,KeyError,TypeError,ValueError) as exc:project_blockers.append('PROJECT_REVIEW_STALE');block('PROJECT_REVIEW_STALE',str(exc))
    else:project_blockers.append('PROJECT_REVIEW_REQUIRED')
    batch_current=bool(batch and plan_current and batch['plan']['execution_plan_ref']==plan['plan_ref'] and batch['state']=='CAPTURED')
    if not batch_current:block('BATCH_MISSING_OR_STALE','No current captured implementation batch')
    else:
        try:
            reconcile_batch(store,batch)
            if reviewed and batch['plan'].get('project_review_ref')!=reviewed:raise ContractError('Batch lacks current project review')
        except (ContractError,KeyError,TypeError,ValueError) as exc:
            block('BATCH_RECONCILIATION_FAILED',str(exc));batch_current=False
        else:
            pending=batch['result']['pending_units']; captured=batch['result']['worker_states']
            completed=set(batch['plan'].get('completed_units',[]))
            for u in units:u['state']='CAPTURED_UNVERIFIED' if captured.get(u['id'])=='CAPTURED' else 'VERIFIED_PREDECESSOR' if u['id'] in completed else 'PENDING'
            if set(pending)!=({u['id'] for u in units}-set(batch['plan']['units'])-completed):block('UNIT_INVENTORY_MISMATCH','Pending unit inventory differs from current plan')
            if pending:block('PENDING_UNITS',str(pending))
            if set(captured)!=set(batch['plan']['units']) or any(v!='CAPTURED' for v in captured.values()):block('WORKER_COVERAGE','Incomplete captured workers')
    if not check or not check['result'] or not check['current_review']:
        block('EVIDENCE_MISSING_OR_STALE','No current recorded general verification result')
    elif check['plan']['contract']['schema_version']=='module-contribution-0.1':
        from . import module_diagnostic as md
        try:
            evidence=md.reconcile(store,check);receipt_state='RECONCILED_SCOPED' if evidence['complete'] else 'INCOMPLETE'
        except (ContractError,KeyError,TypeError,ValueError) as exc:
            receipt_state='UNAVAILABLE';block('EVIDENCE_RECONCILIATION_FAILED',str(exc))
        block('MODULE_SEMANTIC_ADJUDICATION_REQUIRED','Diagnostic evidence cannot confer verification or checkpoint readiness')
    else:
        result=check['result']; p=check['plan']
        try:
            project=gv._project_inputs(store,run,p['contract'],p.get('implementation_provenance'))
            if any(p.get(k)!=v for k,v in project.items()) or bool(project)!=bool(p.get('project_review_ref')):raise ContractError('Project verification identity mismatch')
            if gv._coverage(p['contract'],review,project)!=p['coverage']:raise ContractError('Verification plan coverage mismatch')
            observed,oracle=reconcile_verification_result(store,check)
            if oracle is not None and not oracle['adequate']:
                block('ORACLE_NOT_DISTINGUISHING','Reviewed mutant target claims not all contradicted')
            if p.get('worker_receipt_version')!=1:
                receipt_state='LEGACY_CASE_RECEIPTS'
                block('LEGACY_CASE_RECEIPTS','Historical evidence lacks exact attempt binding')
            else:
                collected=sum(w['state']=='COLLECTED' for w in check['workers'])
                required=len(p['contract']['cases'])
                if collected==required:
                    receipt_state='RECONCILED_SCOPED'
                else:
                    receipt_state='INCOMPLETE'
                    block('VERIFICATION_CASES_INCOMPLETE',f'{collected} of {required} required cases have collected receipts')
            prov=p.get('implementation_provenance')
            if batch_current and prov and prov.get('batch_id')==batch['id']:
                code, exact=ib.verification_source(store,run,batch['id'])
                linked=(receipt_state=='RECONCILED_SCOPED' and check['state'] in ('FINISHED','INCONCLUSIVE') and exact==prov==result.get('implementation_provenance') and digest(code)==p['candidate_sha256'])
        except (ContractError,KeyError,TypeError,ValueError) as exc:
            receipt_state='UNAVAILABLE'; observed={};block('EVIDENCE_RECONCILIATION_FAILED',str(exc))
        if not linked:block('UNLINKED_EVIDENCE','Diagnostic is not bound to the current captured batch')
        if result.get('outcome')!='SCOPED_SUPPORTED' or check['state']!='FINISHED':block('DIAGNOSTIC_NOT_SUPPORTED',str(result.get('outcome')))
    if review:
        for c in review['package']['claims']:
            value=observed.get(c['id'],'INCONCLUSIVE')
            claims.append({'id':c['id'],'obligations':c['obligation_ids'],'recorded_scoped_result':value,'current_linked_result':value if linked else 'INCONCLUSIVE'})
            if not linked or value!='SUPPORTED':block('CLAIM_NOT_SUPPORTED',c['id'])
        for o in review['package']['obligations']:
            related=[c for c in claims if o['id'] in c['obligations']]
            obligations.append({'id':o['id'],'claim_ids':[c['id'] for c in related],'finite_linked_support':bool(related and all(c['current_linked_result']=='SUPPORTED' for c in related))})
    from . import semantic_adjudication as sad
    semantic_decision=sad.status(store,run) if (check and check['plan']['contract']['schema_version']=='module-contribution-0.1') or store.db.execute('SELECT 1 FROM events WHERE run_id=? AND kind IN (?,?) LIMIT 1',(run,sad.EVENT,sad.REVOKE)).fetchone() else None
    if semantic_decision is not None and semantic_decision['status'] not in ('NOT_RECORDED','OPERATOR_ATTESTED_SCOPED_ACCEPTANCE'):
        block('SEMANTIC_DECISION_NOT_CURRENT',semantic_decision['status'])
    reviewed_ready=bool(project_status=='REVIEWED_PROFILE' and reviewed and not blockers and linked and not project_blockers)
    return {'version':1,'run_id':run,'manifest_ref':ref,'review_ref':review['package_ref'] if review else None,
            'plan_ref':plan['plan_ref'] if plan else None,'batch_ref':batch['result_ref'] if batch else None,
            'check_ref':check['result_ref'] if check else None,'scope':'reviewed_finite_project_diagnostics_only' if reviewed else 'legacy_finite_linked_cli_diagnostics_only',
            'reviewed_project_status':project_status,'reviewed_project_ref':reviewed,'reviewed_project_readiness':'FINITE_REVIEWED_PROFILE_RECONCILED' if reviewed_ready else 'NOT_QUALIFIED',
            'reviewed_project_blockers':project_blockers+[b['code'] for b in blockers],
            'semantic_adjudication':semantic_decision,'receipt_state':receipt_state,'current_candidate_linked':linked,'obligations':obligations,'claims':claims,'units':units,
            'diagnostic_readiness':'SCOPED_EVIDENCE_RECONCILED' if not blockers and linked else 'INCOMPLETE',
            'blockers':blockers,'production_blockers':['Independent semantic completeness not established','General recovery and protected execution assurance unqualified','General-purpose oracle adequacy and production acceptance unqualified'],
            'semantic_completeness':'UNKNOWN','dispatch_authorized':False,'production_acceptance':'NOT_EVALUATED'}


def inconclusive_cli_check(store, run):
    """Return the current inconclusive CLI check only after receipt reconciliation."""
    check = gv.latest(store, run)
    if not check or check['state'] != 'INCONCLUSIVE' or not check['current_review']:
        return None
    if check['plan']['contract']['schema_version'] == 'module-contribution-0.1':
        return None
    readiness = inspect(store, run)
    if (not check['result_ref'] or readiness['check_ref'] != check['result_ref']
            or readiness['receipt_state'] != 'RECONCILED_SCOPED'
            or not readiness['current_candidate_linked']
            or not check['approval_ref'] or check['approval'] != {
                'job_id': check['id'], 'plan_ref': check['plan_ref'],
                'actor': 'local-operator', 'authority': gv.approval_authority(check['plan']),
            }):
        raise ContractError('Current linked reconciled verification result required')
    return check


def compare_reference(store,run,reference):
    """Compare to a separately supplied exact candidate-format review.

    The caller selects the reference. Independence and semantic correctness are
    not inferred by the program; exact differences are review leads only.
    """
    from .semantic_analysis import compare
    current=gc.latest(store,run)
    if not current:raise ContractError('Current candidate review required')
    assessment=gc.validate_review(store,run,reference)
    result=compare(reference,current['package'])
    return {'version':1,'reference_sha256':digest(encode(reference)),
        'current_review_ref':current['package_ref'],'reference_assessment':assessment,
        'comparison':result,'reference_origin':'operator_selected_not_authenticated',
        'semantic_completeness':'UNKNOWN','dispatch_authorized':False,'production_acceptance':'NOT_EVALUATED'}


def categorical_report(store,run,*,reviewed_identifiers):
    """Explicit private-to-categorical projection for the current 0.2 result.

    Caller must separately review the exportable identifiers. This is read-only,
    not approval, authentication, or semantic acceptance. No partial success
    export when subject or receipt reconciliation fails.
    """
    rec=gv.latest(store,run)
    if not rec or rec['plan']['contract']['schema_version']!=ov.PROFILE or not rec['result']:
        raise ContractError('Current 0.2 result required')
    p=rec['plan'];r=rec['result'];contract=p['contract']
    expected={'cases':sorted(c['id'] for c in contract['cases']),
              'claims':sorted(c['id'] for c in p['claims']),
              'variants':sorted(m['id'] for m in p['mutants'])}
    if reviewed_identifiers!=expected:raise ContractError('Exact reviewed export identifiers required')
    report=inspect(store,run)
    if (report['check_ref']!=rec['result_ref'] or report['receipt_state']!='RECONCILED_SCOPED' or not report['current_candidate_linked'] or rec['state'] not in ('FINISHED','INCONCLUSIVE') or not rec['approval_ref'] or rec['approval']!={'job_id':rec['id'],'plan_ref':rec['plan_ref'],'actor':'local-operator','authority':'native_cooperative_diagnostic_only'}):
        raise ContractError('Current linked reconciled result required for categorical export')
    out=_categorical_values(rec)
    if gv.latest(store,run)['result_ref']!=rec['result_ref']:raise ContractError('Result changed during export')
    return out


def _categorical_values(rec):
    p=rec['plan'];r=rec['result'];contract=p['contract']
    rows=ov.case_categories(contract,r)
    variants={}
    for m in p['mutants']:
        cells={}
        for c in contract['cases']:
            item=r['cases'].get(c['id'],{});v=item.get('mutants',{}).get(m['id'],{});ids={x['claim_id'] for x in c['checks']};raw=v.get('claims')
            valid=(type(raw) is dict and set(raw)==ids and all(type(x) is str and x in ov.CATEGORIES for x in raw.values()) and gv._project_case_observed(v.get('observation',{}),m['files'],p['entrypoint'],c) and raw==gv.assess(v['observation'],c))
            cells[c['id']]=raw if valid else None
        variants[m['id']]=cells
    return {'profile':'categorical_oracle_evidence_v2','receipt_reconciliation':'RECONCILED_SCOPED','cases':rows,'variant_expected':contract['variant_expectations'],'variant_recorded':variants,'claims':r['claims'],'structural_observations':r['structural_observations'],'oracle_adequate':r['oracle_assessment']['adequate'],'outcome':r['outcome'],'semantic_completeness':'UNKNOWN','dispatch_authorized':False,'production_acceptance':'NOT_EVALUATED'}


def categorical_parent_report(store, rec, *, reviewed_identifiers):
    """Only the exact ancestor of a reconciled diagnostic or verified successor.

    This does not revive historical authority or assert current claim support.
    """
    from . import module_diagnostic as md, verified_checkpoint as vc, admission
    run=rec['run_id'];latest=gv.latest(store,run);p=rec['plan'];r=rec['result']
    if admission.active(store) or not latest or gv.inspect(store,rec['id'])!=rec or p['contract']['schema_version']!=ov.PROFILE:
        raise ContractError('Reconciled ancestor required')
    ids={'cases':sorted(c['id'] for c in p['contract']['cases']), 'claims':sorted(c['id'] for c in p['claims']), 'variants':sorted(m['id'] for m in p['mutants'])}
    if reviewed_identifiers!=ids:raise ContractError('Exact reviewed ancestor export identifiers required')
    if md.enabled(latest['plan']):
        if latest['plan']['diagnostic']['parent_id']!=rec['id'] or not md.reconcile(store,latest)['complete']:
            raise ContractError('Current complete diagnostic ancestry required')
        if md._parent(store,rec['id'])[0]!=rec:raise ContractError('Diagnostic parent changed')
    elif latest['plan'].get('wave_index')==1:
        if inspect(store,run)['reviewed_project_readiness']!='FINITE_REVIEWED_PROFILE_RECONCILED':raise ContractError('Current reconciled successor required')
        b=ib.latest(store,run);receipt,_=vc.require(store,run,b['plan']['project_review_ref'],b['plan']['checkpoint_ref'])
        if receipt['verification_id']!=rec['id'] or receipt['verification_result_ref']!=rec['result_ref'] or rec['approval']!={'job_id':rec['id'],'plan_ref':rec['plan_ref'],'actor':'local-operator','authority':'native_cooperative_diagnostic_only'}:
            raise ContractError('Checkpoint ancestor mismatch')
    else:raise ContractError('No eligible current descendant')
    return _categorical_values(rec)
