"""W4E: constrained, reviewed conversational handoff to existing operations.

Model output selects an enum, never an executable or a target. The operator
reviews a locally resolved subject. Preparation is rechecked under the same
transaction as the domain mutation. No approval, launch, or acceptance here.
"""
from .contracts import ContractError, LocalBoundary, digest, encode
from . import trial, candidate_verification as cv, campaigns, admission
from .operations import next_step

LABELS = {
    'clarify': 'Clarify the requested objective',
    'unsupported': 'Explain unsupported operation',
    'prepare_implementation': 'Prepare disposable implementation review',
    'prepare_verification': 'Prepare independent verification review',
    'review_implementation': 'Open existing implementation review',
    'review_verification': 'Open existing verification review',
    'inspect_evidence': 'Open recorded verification evidence',
    'inspect_requirements': 'Open original specification',
    'inspect_diagnostics': 'Open operational diagnostics',
    'inspect_report': 'Open conformance report',
}
VIEWS = {'inspect_evidence':'evidence','inspect_requirements':'requirements',
         'inspect_diagnostics':'diagnostics','inspect_report':'report'}
PROFILES = ('workspace-write','configured','native-full-access')


def _state(store, run):
    snap=store.snapshot(run); ts=trial.trials(store,run); cs=cv.checks(store,run)
    t=trial.inspect(store,ts[0]['id']) if ts else None
    c=cv.inspect(store,cs[0]['id']) if cs else None
    if c and (not t or c['trial_id']!=t['id']): c=None
    p={'run':run,'snapshot':snap,'trial':t,'check':c,'remaining':max(0,trial.LIMIT-len(ts)),'active':admission.active(store)}
    # Include exact local references in the binding, not in transmitted facts.
    def ref(x):
        if not x:return None
        return {k:x.get(k) for k in ('id','state','generation','plan_ref','approval_ref','result')}
    from . import write_probe
    probe=write_probe.latest(store,t['id']) if t else None
    binding=digest(encode({'epoch':store.epoch,'run':run,'generation':snap['generation'],
        'baseline':snap['baseline_ref'],'source':snap['source_ref'],'policy':snap['policy_ref'],
        'trial':ref(t),'check':ref(c),'probe':probe,'remaining':p['remaining'],'active':p['active']}))
    return p,binding


def context(store,run):
    p,binding=_state(store,run); decision=next_step(p)
    eligible=['clarify','unsupported','inspect_requirements','inspect_diagnostics','inspect_report']
    if p['check'] and p['check']['state'] in ('SUPPORTED','REJECTED','INCONCLUSIVE'):
        eligible.append('inspect_evidence')
    if not p['active']:
        a=decision['action']
        if a=='prepare_trial':eligible.append('prepare_implementation')
        elif a=='prepare_verification':eligible.append('prepare_verification')
        elif a=='review':eligible.append('review_implementation' if decision['kind']=='trial' else 'review_verification')
    return {'binding':binding,'available_actions':{a:LABELS[a] for a in eligible}}


def view_subject(store,run,action,*,state=None,binding=None):
    if action not in VIEWS:raise ContractError('Unknown local inspection')
    if state is None:state,binding=_state(store,run)
    snap=state['snapshot'];target={'run_id':run,'epoch':store.epoch,'generation':snap['generation'],
        'baseline_ref':snap['baseline_ref'],'source_ref':snap['source_ref'],'binding':binding}
    if action=='inspect_diagnostics':
        target['journal_through']=store.db.execute('SELECT coalesce(max(seq),0) FROM events WHERE run_id=?',(run,)).fetchone()[0]
    if action=='inspect_evidence':
        c=state['check'];t=state['trial']
        if not c or not t:raise ContractError('No current verification evidence')
        target.update(check_id=c['id'],trial_id=t['id'],plan_ref=c['plan_ref'],evidence_ref=c.get('evidence_ref'),candidate_commit=c['plan'].get('candidate_commit'))
    return target


def resolve_view(store,run,action):
    """Resolve the same read-only local subject for explicit and model navigation.

    Caller owns a consistent transaction. No model call, approval or write.
    """
    if action not in VIEWS:raise ContractError('Not a local inspection action')
    state=context(store,run)
    if action not in state['available_actions']:raise ContractError('Inspection unavailable for current recorded state')
    return {'action':'inspect','view':VIEWS[action],'run_id':run,'subject':view_subject(store,run,action)}


def review(store,run,oid,profile):
    from . import advisory
    if profile not in PROFILES:raise ContractError('Unsupported locally selected profile')
    rec=advisory.inspect(store,oid)
    if rec['run_id']!=run or rec['state']!='ANSWERED' or 'intent_context' not in rec['plan']['packet']:
        raise ContractError('No answered action proposal for this session')
    if not advisory.answer_journal_matches(store,rec):
        raise ContractError('Conflicting advisory journal; proposal unavailable')
    response=rec['result']['response']; action=response['proposed_action']; packet=rec['plan']['packet']
    current=context(store,run); p,_=_state(store,run)
    reasons=[]
    if rec['plan']['epoch']!=store.epoch or current!=packet['intent_context'] or advisory.facts(store,run)!=packet['recorded_facts']:
        reasons.append('Recorded state changed; request a fresh proposal.')
    from .evidence_context import matches as evidence_matches
    if not evidence_matches(store,rec['plan']):reasons.append('Reviewed evidence context changed; request a fresh proposal.')
    if action in ('clarify','unsupported'):reasons.append('No operation proposed; clarify the objective or use available actions.')
    if action not in current['available_actions'] or action not in packet['intent_context']['available_actions']:
        reasons.append('The controller does not offer that operation for the reviewed state.')
    target=p['trial'] if action in ('prepare_verification','review_implementation') else p['check'] if action=='review_verification' else None
    subject={'id':target['id'],'plan_ref':target['plan_ref'],'generation':target['generation'],'state':target['state']} if target else None
    plan={'run_id':run,'proposal_id':oid,'proposal_plan_ref':rec['plan_ref'],'proposal_result_ref':rec['result_ref'],
          'epoch':store.epoch,'binding':current['binding'],'action':action,'label':LABELS[action],
          'subject':subject,'inspection_subject':view_subject(store,run,action,state=p,binding=current['binding']) if action in VIEWS and action in current['available_actions'] else None,'profile':profile if action=='prepare_implementation' else None,
          'eligible':not reasons,'blockers':reasons,'instruction':rec['plan']['question'],
          'explanation':response['answer'],'limitations':response['limitations'],
          'authority':'preparation_or_navigation_only','production_acceptance':'NOT_EVALUATED'}
    return {'plan':plan,'sha256':digest(encode(plan))}


def challenge(reviewed):return 'HANDOFF '+reviewed['sha256']


def apply(store,reviewed,boundary,*,confirmation,profile,adapter=None,view_reader=None,navigation_review=None,navigation_confirmation=None):
    if boundary!=LocalBoundary() or confirmation!=challenge(reviewed):raise ContractError('Exact local handoff confirmation required')
    p=reviewed['plan']
    def check():
        current=review(store,p['run_id'],p['proposal_id'],profile)
        if current!=reviewed or not current['plan']['eligible']:raise ContractError('Action proposal stale or unavailable; review again')
        return current
    # Bind mutable preparations to the same write transaction as the domain
    # guard, even if another client changes state while backend probing occurs.
    def guard():
        check()
        ref=store._put('intent_handoff',encode({'review':reviewed,'actor':boundary.actor,'scope':'prepare_only'}))
        store._event(p['run_id'],store.snapshot(p['run_id'])['generation'],'intent_handoff_preparation',{'proposal_id':p['proposal_id'],'handoff_ref':ref,'action':p['action']})
    with store.tx():check()
    a=p['action']
    if navigation_review is not None and a not in VIEWS:raise ContractError('Receipt cannot authorize preparation or execution')
    if navigation_review is None and navigation_confirmation is not None:raise ContractError('Navigation review required')
    if a=='prepare_implementation':
        record=trial.prepare(store,p['run_id'],boundary,profile,adapter=adapter,campaign_id=campaigns.MULTI,_precondition=guard)
        return {'action':'review','kind':'trial','record':record,'run_id':p['run_id']}
    if a=='prepare_verification':
        record=cv.prepare(store,p['subject']['id'],boundary,require_latest=True,_precondition=guard)
        return {'action':'review','kind':'check','record':record,'run_id':p['run_id']}
    # Navigation alone has no execution or state-mutation authority.
    with store.tx():
        check()
        if a=='review_implementation':return {'action':'review','kind':'trial','record':trial.inspect(store,p['subject']['id']),'run_id':p['run_id']}
        if a=='review_verification':return {'action':'review','kind':'check','record':cv.inspect(store,p['subject']['id']),'run_id':p['run_id']}
        if a in VIEWS:
            if navigation_review is not None:
                from .contextual import commit_receipt
                return commit_receipt(store,reviewed,profile,navigation_review,navigation_confirmation,view_reader)
            result=resolve_view(store,p['run_id'],a)
            return view_reader(store,result) if view_reader else {k:v for k,v in result.items() if k!='subject'}
        raise ContractError('Unsupported handoff')
