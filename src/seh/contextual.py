"""W5C.5 local action projection and optional non-authoritative dispositions.

No model text is an action target. Only existing intent gateway operations are
selectable. A receipt attests to a local decision and service read, not display,
external effects, or engineering acceptance. Default navigation is unchanged.
"""
from dataclasses import asdict, dataclass
from .contracts import ContractError, LocalBoundary, decode, digest, encode
from . import intent, advisory

VERSION=1
EVENT='navigation_disposition_v1'
MAX_RECEIPTS=advisory.LIMIT  # one decision per answered navigation proposal
MAX_RECEIPT_BYTES=8192

@dataclass(frozen=True)
class ActionView:
    version:int
    identity:str
    run_id:str
    kind:str
    effect:str
    label:str
    subject:dict
    eligible:bool
    blocker:str|None


def _binding(store):
    return {'epoch':store.epoch,'file_key':list(store.file_key)}


def _rows(store,run):
    rows=store.db.execute('SELECT seq,generation,payload FROM events WHERE run_id=? AND kind=? ORDER BY seq LIMIT ?',
        (run,EVENT,MAX_RECEIPTS+1)).fetchall()
    if len(rows)>MAX_RECEIPTS:raise ContractError('Navigation receipt budget exceeded or journal inconsistent')
    return rows


def receipts(store,run):
    """Validate all bounded receipt references. Corruption is not a disposition."""
    result={}
    for row in _rows(store,run):
        p=decode(row['payload']);ref=p['receipt_ref']
        raw=store.artifact(ref,'navigation_disposition_v1')
        if len(raw)>MAX_RECEIPT_BYTES:raise ContractError('Oversized navigation receipt')
        rec=decode(raw);plan=rec['review']['plan'];oid=plan['proposal_id']
        if (set(rec)!={'review','decision','authority','observation','actor','channel'} or
            (rec['actor'],rec['channel'])!=(LocalBoundary().actor,LocalBoundary().channel) or
            set(p)!={'proposal_id','receipt_ref','decision'} or p['proposal_id']!=oid or
            rec['authority']!='local_interaction_only' or plan['version']!=VERSION or
            plan['store']!=_binding(store) or plan['run_id']!=run or
            rec['review']['sha256']!=digest(encode(plan)) or oid in result or
            plan['scope']!='one_local_navigation_decision_no_execution' or plan['retention']!='immutable_local_metadata' or
            plan['subject']['run_id']!=run or plan['subject']['epoch']!=store.epoch or
            plan['subject']['generation']!=plan['generation'] or plan['subject']['binding']!=plan['binding'] or
            rec['decision']!=p['decision'] or rec['decision']!=plan['decision'] or
            row['generation']!=plan['generation'] or
            rec['decision'] not in ('inspected','dismissed') or
            rec['observation']!=('local_view_resolved_and_read' if rec['decision']=='inspected' else 'operator_dismissal_recorded')):
            raise ContractError('Navigation receipt identity or decision mismatch')
        a=advisory.inspect(store,oid)
        if (a['run_id']!=run or a['state']!='ANSWERED' or 'intent_context' not in a['plan']['packet'] or a['plan']['generation']!=plan['generation'] or a['plan_ref']!=plan['proposal_plan_ref'] or
            a['result_ref']!=plan['proposal_result_ref'] or
            a['result']['response']['proposed_action']!=plan['action'] or plan['action'] not in intent.VIEWS):
            raise ContractError('Navigation receipt proposal mismatch')
        result[oid]={'decision':rec['decision'],'sequence':row['seq'],'receipt_ref':ref,
                     'subject':plan['subject'],'binding':plan['binding']}
    return result


def dispositions(store,run,history):
    try:
        recorded=receipts(store,run);valid=True
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        recorded={};valid=False
    result={}
    offered=intent.context(store,run)['available_actions'] if any(e['is_proposal'] and e['state']=='ANSWERED' for e in history['entries']) else {}
    for e in history['entries']:
        if not e['is_proposal'] or e['state']!='ANSWERED':continue
        oid=e['id'];rec=recorded.get(oid)
        if not valid:status='unknown_legacy';reason='Receipt journal unavailable or inconsistent'
        elif not e['matches_current_facts']:status='stale';reason='Reviewed facts changed'
        elif rec:
            status=rec['decision']
            reason='Original proposal remains in history' if status=='dismissed' else 'SEH recorded the local view read'
        else:
            row=store.db.execute('SELECT payload FROM events WHERE run_id=? AND seq=? AND kind=?',(run,e['review_seq'],'advisory_reviewed')).fetchone()
            marker=decode(row['payload']).get('interaction_version') if row else None
            status='pending' if marker==VERSION else 'unknown_legacy'
            reason='No durable decision; receipt-disabled navigation may have occurred'
        result[oid]={'state':status,'reason':reason,'receipt_sequence':rec['sequence'] if rec else None,
                     'receipt_decision':rec['decision'] if rec else None,'receipt_journal_valid':valid,
                     'eligible_for_review':valid and e['matches_current_facts'] and status not in ('inspected','dismissed','stale') and e['response']['proposed_action'] in offered and e['response']['proposed_action'] not in ('clarify','unsupported')}
    return result


def review_receipt(store,reviewed,profile,decision):
    p=reviewed['plan'];run=p['run_id'];oid=p['proposal_id']
    if decision not in ('inspected','dismissed') or p['action'] not in intent.VIEWS:
        raise ContractError('Receipt limited to reviewed local navigation')
    if intent.review(store,run,oid,profile)!=reviewed or not p['eligible']:
        raise ContractError('Navigation review stale or unavailable')
    if store.mode!='ACTIVE':raise ContractError('Navigation receipt requires active local store')
    try:prior=receipts(store,run)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError) as exc:raise ContractError('Navigation receipt journal unavailable or inconsistent') from exc
    if oid in prior:raise ContractError('A navigation decision is already recorded for this proposal; ordinary inspection remains available')
    if len(prior)>=MAX_RECEIPTS:raise ContractError('Navigation receipt budget exhausted')
    plan={'version':VERSION,'store':_binding(store),'run_id':run,'generation':store.snapshot(run)['generation'],
          'proposal_id':oid,'proposal_plan_ref':p['proposal_plan_ref'],'proposal_result_ref':p['proposal_result_ref'],
          'handoff_sha256':reviewed['sha256'],'binding':p['binding'],'action':p['action'],
          'subject':p['inspection_subject'],'decision':decision,
          'scope':'one_local_navigation_decision_no_execution','retention':'immutable_local_metadata'}
    if len(encode(plan))>MAX_RECEIPT_BYTES:raise ContractError('Navigation review budget exceeded')
    return {'plan':plan,'sha256':digest(encode(plan))}


def challenge(review):return 'RECORD NAVIGATION '+review['sha256']


def commit_receipt(store,reviewed,profile,packet,confirmation,view_reader):
    """Caller holds intent.apply's write transaction and exact handoff check."""
    if not store.db.in_transaction or store.read_only:raise ContractError('Receipt requires guarded transaction')
    if confirmation!=challenge(packet) or review_receipt(store,reviewed,profile,packet['plan']['decision'])!=packet:
        raise ContractError('Exact navigation receipt consent required')
    plan=packet['plan'];decision=plan['decision'];run=plan['run_id']
    if decision=='inspected':
        if view_reader is None:raise ContractError('Receipt requires actual local view read')
        result=view_reader(store,intent.resolve_view(store,run,plan['action']))
        if result['subject']!=plan['subject']:raise ContractError('Inspection subject changed')
    else:result={'action':'dismissed','run_id':run}
    raw=encode({'review':packet,'decision':decision,'authority':'local_interaction_only','actor':LocalBoundary().actor,'channel':LocalBoundary().channel,
                'observation':'local_view_resolved_and_read' if decision=='inspected' else 'operator_dismissal_recorded'})
    if len(raw)>MAX_RECEIPT_BYTES:raise ContractError('Navigation receipt budget exceeded')
    ref=store._put('navigation_disposition_v1',raw)
    store._event(run,plan['generation'],EVENT,{'proposal_id':plan['proposal_id'],'receipt_ref':ref,'decision':decision})
    return {**result,'navigation_receipt':ref}


def project(store,run,profile,*,history=None):
    if profile not in intent.PROFILES:raise ContractError('Unsupported selected profile')
    if not run:return []
    state,binding=intent._state(store,run);out=[]
    def add(kind,effect,label,subject,eligible=True,blocker=None):
        identity=digest(encode({'version':VERSION,'store':_binding(store),'run':run,'kind':kind,'subject':subject}))
        out.append(asdict(ActionView(VERSION,identity,run,kind,effect,label,subject,eligible,blocker)))
    if store.mode != 'STAGED':
        h=history or advisory.history(store,run,advisory.LIMIT)
        ds=dispositions(store,run,h)
        if state['active']:
            add('recovery','read_only','Review unresolved operations',{'binding':binding},True)
        proposals=[]
        for e in reversed(h['entries']):
            if not e['is_proposal'] or e['state']!='ANSWERED':continue
            reviewed=intent.review(store,run,e['id'],profile);p=reviewed['plan'];d=ds[e['id']]
            effect='read_only' if p['action'] in intent.VIEWS else 'preparation' if p['action'].startswith('prepare_') else 'execution_review' if p['action'].startswith('review_') else 'proposal'
            subject={'proposal_id':e['id'],'review_sha256':reviewed['sha256'],'profile':profile,'action':p['action'],'disposition':d['state']}
            eligible=p['eligible'] and not state['active'] and d['state'] not in ('inspected','dismissed','stale') and d['receipt_journal_valid']
            blocker=None if eligible else ('Unresolved operation; review recovery first' if state['active'] else '; '.join(p['blockers']) or ('Receipt journal unavailable' if not d['receipt_journal_valid'] else 'Recorded disposition: '+d['state']))
            proposals.append((eligible,p['label'],subject,blocker,effect))
        for eligible,label,subject,blocker,effect in sorted(proposals,key=lambda x:not x[0]):add('proposal',effect,label,subject,eligible,blocker)
    offered=intent.context(store,run)['available_actions']
    for action in ('inspect_evidence','inspect_requirements','inspect_diagnostics','inspect_report'):
        if action in offered:
            subject=intent.view_subject(store,run,action,state=state,binding=binding)
            add('local_view','read_only',intent.LABELS[action],{'action':action,'target':subject})
    from . import inspectors
    kinds=['source','requirements']
    if state['trial'] and state['trial']['state']=='CAPTURED':kinds+=['candidate','diff']
    if state['check'] and state['check'].get('evidence_ref'):kinds+=['evidence']
    if 'general' in state['snapshot']:
        kinds+=['readiness','plan','workers','candidate','diff','evidence']
    for kind in dict.fromkeys(kinds):
        try:
            view=inspectors.select(store,run,kind)
            add('engineering_inspector','read_only','Engineering inspector: '+kind,{'descriptor':view['descriptor']})
        except ContractError as exc:
            add('engineering_inspector','read_only','Engineering inspector: '+kind,{'kind':kind,'binding':binding},False,str(exc))
    return out


def resolve(store,selected,profile):
    """Recompute typed action within caller's consistent transaction; no writes."""
    current=project(store,selected['run_id'],profile)
    match=next((x for x in current if x==selected),None)
    if not match or not match['eligible']:raise ContractError('Contextual action stale or unavailable; reopen actions')
    subject=match['subject']
    if match['kind']=='proposal':return {'action':'proposal_review','run_id':match['run_id'],'review':intent.review(store,match['run_id'],subject['proposal_id'],profile)}
    if match['kind']=='local_view':return intent.resolve_view(store,match['run_id'],subject['action'])
    if match['kind']=='engineering_inspector':
        from . import inspectors
        return {'action':'engineering_inspection','run_id':match['run_id'],'data':inspectors.resolve(store,subject['descriptor'])}
    if match['kind']=='recovery':
        from . import recovery
        return {'action':'recovery_review','run_id':match['run_id'],'review':recovery.review(store)}
    raise ContractError('Unsupported contextual action')
