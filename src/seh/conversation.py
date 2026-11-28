"""Read-only projection of durable journal records, never an authority source.

Journal sequence (not wall clock) orders new records. Pre-W5B.3 advisory
requests lack durable conversation positions; expose them separately without
manufacturing chronology. A page is bounded by an immutable sequence watermark.
Only previously consented advisory content is projected as prose; all other
records are categorical, with exact local references for inspection.
"""
from . import activity, advisory
from .contracts import ContractError, decode
from .presentation import plain, quoted

PAGE_SIZE = 24
MAX_PAGE_SIZE = 40
REVIEW = 'advisory_reviewed'
FINISH = 'advisory_finished'

# Labels are controlled locally. Unknown event kinds are not rendered as prose.
LABELS = {
    'source_imported': 'Specification imported',
    'general_collection_imported': 'Specification collection imported',
    'historical_source_reimported': 'Historical source reimported',
    'trial_prepared': 'Implementation review prepared',
    'trial_authorized': 'Implementation authorized',
    'trial_discarded': 'Implementation review discarded',
    'trial_launch_intent': 'Implementation launch reserved',
    'trial_process_started': 'Implementation process observed',
    'trial_finished': 'Implementation outcome',
    'trial_uncertain': 'Implementation uncertain',
    'write_probe_prepared': 'Separate write check prepared',
    'write_probe_launch_intent': 'Write check authorized and reserved',
    'write_probe_started': 'Write check process observed',
    'write_probe_finished': 'Write check outcome',
    'write_probe_discarded': 'Write check discarded',
    'candidate_check_prepared': 'Independent verification prepared',
    'candidate_check_authorized': 'Independent verification authorized',
    'candidate_check_launch_intent': 'Independent verification launch reserved',
    'candidate_check_finished': 'Independent verification outcome',
    'candidate_check_discarded': 'Verification review discarded',
    'candidate_promotion_intent': 'Scoped candidate promotion intent recorded',
    'advisory_started': 'Advisory process observed',
    'navigation_disposition_v1': 'Local navigation journal record; disposition assessed separately',
    'intent_handoff_preparation': 'Reviewed preparation handoff recorded',
    'operation_reconciled': 'Reviewed operation abandoned; no replay',
    'general_review_recorded': 'General review recorded',
    'general_review_acknowledged': 'General review acknowledged',
    'execution_plan_recorded': 'Execution plan recorded; no dispatch authority',
    'proposal_recorded': 'Controller proposal recorded',
    'action_blocked': 'Controller action blocked',
    'semantic_prepared': 'Semantic analysis prepared',
    'semantic_authorized': 'Semantic analysis authorized',
    'semantic_discarded': 'Semantic review discarded',
    'semantic_launch_intent': 'Semantic analysis launch reserved',
    'semantic_pass_launch_intent': 'Semantic pass launch reserved',
    'semantic_pass_started': 'Semantic pass process observed',
    'semantic_pass_finished': 'Semantic pass outcome',
    'semantic_finished': 'Semantic analysis outcome',
    'semantic_uncertain': 'Semantic analysis uncertain',
    'general_verification_prepared': 'General diagnostic prepared',
    'general_verification_authorized': 'General diagnostic authorized',
    'general_verification_discarded': 'General diagnostic discarded',
    'general_verification_intent': 'General diagnostic launch reserved',
    'general_worker_intent': 'Diagnostic worker reserved',
    'general_worker_result': 'Diagnostic worker outcome',
    'general_verification_finished': 'General diagnostic outcome',
    'implementation_batch_prepared': 'Implementation batch prepared',
    'implementation_batch_authorized': 'Implementation batch authorized',
    'implementation_batch_discarded': 'Implementation batch discarded',
    'implementation_batch_intent': 'Implementation batch launch reserved',
    'implementation_worker_intent': 'Implementation worker reserved',
    'implementation_worker_started': 'Implementation worker observed',
    'implementation_worker_result': 'Implementation worker outcome',
    'implementation_batch_result': 'Implementation batch outcome',
    'fixture_lab_started': 'Fixture laboratory started',
    'fixture_lab_finished': 'Fixture laboratory outcome',
    'fixture_lab_aborted': 'Fixture laboratory aborted',
    'fixture_lab_recovered': 'Fixture laboratory abandoned',
    'parallel_lab_started': 'Parallel fixture laboratory started',
    'parallel_lab_finished': 'Parallel fixture laboratory outcome',
    'parallel_lab_uncertain': 'Parallel fixture laboratory uncertain',
}
STATES = frozenset(('ANSWERED','FAILED','UNCERTAIN','PREPARED','AUTHORIZED',
    'LAUNCH_INTENT','RUNNING','OBSERVED','CAPTURED','SUPPORTED','REJECTED',
    'INCONCLUSIVE','DISCARDED','COLLECTED','ABANDONED','NOT_EVALUATED','NOT_QUALIFIED'))
ID_KEYS = ('advisory_id','trial_id','check_id','probe_id','job_id','batch_id',
           'operation_id','lab_id','proposal_id','command_id')
REF_KEYS = ('plan_ref','approval_ref','result_ref','evidence_ref','record_ref',
            'recovery_ref','handoff_ref','baseline_ref','receipt_ref')


def _int(value):
    return value if type(value) is int else None


def observation(result):
    """Keep transport, protocol, lifecycle and validation distinct."""
    obs = result.get('observation')
    if not isinstance(obs, dict):
        obs = {}
    telemetry = obs.get('telemetry') or {}
    state = result.get('state')
    return {'exit_code':_int(obs.get('exit_code')),
            'elapsed_ms':_int(obs.get('elapsed_ms')),
            'pipe_eof':obs.get('observed_pipe_eof') if type(obs.get('observed_pipe_eof')) is bool else None,
            'transport_reason':obs.get('reason'),
            'protocol_success':telemetry.get('terminal_success') if type(telemetry.get('terminal_success')) is bool else None,
            'protocol_errors':_int(telemetry.get('protocol_errors')),
            'lifecycle':obs.get('quiescence'),
            'response_validation':('ACCEPTED_AS_ADVICE' if state=='ANSWERED' else
               'REJECTED' if result.get('reason')=='response_validation_failed' else 'NO_ANSWER_ACCEPTED'),
            'reason':result.get('reason'),
            'output_observation':obs.get('output'),
            'response_capture':result.get('response_capture'),
            'containment_established':False}


def _advisory_event(store, row, payload, cache):
    oid = payload.get('advisory_id')
    if not isinstance(oid,str) or oid not in cache:
        raise ContractError('Advisory event subject unavailable')
    entry, rec, approval = cache[oid]
    if payload.get('plan_ref') != rec['plan_ref']:
        raise ContractError('Advisory event plan mismatch')
    kind=row['kind']
    matching=store.db.execute("""SELECT seq FROM events WHERE run_id=? AND kind=? AND
        json_extract(CAST(payload AS TEXT),'$.advisory_id')=? ORDER BY seq LIMIT 2""",
        (row['run_id'],kind,oid)).fetchall()
    if len(matching)!=1 or matching[0]['seq']!=row['seq']:
        raise ContractError('Duplicate advisory transcript event')
    if kind==REVIEW:
        if payload.get('approval_ref')!=approval or row['generation']!=rec['plan']['generation']:
            raise ContractError('Advisory review binding mismatch')
        return {'role':'operator','authority':'reviewed_disclosure','label':'Reviewed objective' if entry['is_proposal'] else 'Reviewed question',
                'operation_id':oid,'text':entry['question'],'references':{'plan_ref':rec['plan_ref'],'approval_ref':approval},
                'based_on_generation':entry['based_on_generation']}
    # The immutable original result may survive a later reviewed abandonment.
    if entry['review_seq'] is None or entry['review_seq']>=row['seq']:
        raise ContractError('Advisory terminal event lacks an earlier reservation')
    ref=payload.get('result_ref');state=payload.get('state')
    if state not in ('ANSWERED','FAILED','UNCERTAIN'):
        raise ContractError('Unexpected advisory terminal state')
    if entry['state']=='UNRECONCILED':
        raise ContractError('Advisory terminal state could not be reconciled')
    if ref==rec['result_ref'] and state==rec['state']:
        result=rec['result']
    elif state=='UNCERTAIN' and rec['state']=='FAILED' and (rec['result'] or {}).get('recovery_ref'):
        result=advisory.read_result(store,ref,rec['plan_ref'],rec['plan'],state)
    else:
        raise ContractError('Advisory terminal record does not match current or abandoned result')
    response=result.get('response') if state=='ANSWERED' else None
    return {'role':'model' if response else 'controller','authority':'advisory_only' if response else 'recorded_outcome',
            'label':'Advisory answer' if response else 'Advisory outcome','operation_id':oid,
            'state':state,'response':response,'observation':observation(result),
            'based_on_generation':entry['based_on_generation'],'matches_current_facts':entry['matches_current_facts'],
            'is_proposal':entry['is_proposal'],'current_operation_state':rec['state'],
            'references':{'plan_ref':rec['plan_ref'],'result_ref':ref}}


def _categorical(row,payload):
    kind=row['kind'];op=next((payload[k] for k in ID_KEYS if isinstance(payload.get(k),str)),None)
    base={'role':'controller','authority':'recorded_event','operation_id':op,
          'references':{k:payload[k] for k in REF_KEYS if isinstance(payload.get(k),dict)}}
    if kind in ('trial_agent_event','structured_agent_event'):
        event=payload.get('event') or {};typ=event.get('type');item=event.get('item_type')
        label={'thread.started':'Backend thread reported started','turn.started':'Backend turn reported started',
               'turn.completed':'Backend turn reported completed; not verification','turn.failed':'Backend turn reported failure',
               'error':'Backend reported error','activity.overflow':'Backend activity limit reached; additional records omitted'}.get(typ,'Backend activity reported')
        if typ=='item.completed':
            label={'command_execution':'Command completion reported','agent_message':('Agent message reported; retained excerpt available' if (event.get('activity') or {}).get('text_ref') else 'Agent message reported; original text not retained'),
                   'file_change':'File change reported','mcp_tool_call':'Tool call reported'}.get(item,label)
            if item=='command_execution' and type(event.get('command_exit_code')) is int:
                label+=' (exit '+str(event['command_exit_code'])+')'
        base.update(role='backend',authority='telemetry_only',label=label)
        a=event.get('activity') or {}
        if isinstance(a.get('parent_id'),str):base['parent_id']=a['parent_id']
        # Failures stay visible even in a collapsed technical projection.
        activity_issue=bool(a.get('issues')) and not activity.message_start_unobserved(typ,item,a['issues'])
        if activity_issue:base['label']+=' (activity observation issue; inspect record (not a transport outcome))'
        base['critical_observation']=(typ in ('turn.failed','error') or
            (type(event.get('command_exit_code')) is int and event['command_exit_code']!=0) or bool(event.get('diagnostic')) or activity_issue or typ=='activity.overflow')

    elif kind=='advisory_ownership_v1':
        phase=payload.get('phase');base['label']={'BOUND':'Advisory gated child bound',
            'RELEASE_AUTHORIZED':'Advisory release authorized','TRANSPORT_OBSERVED':'Advisory transport observation recorded'}.get(phase,'Advisory ownership event recorded')
    elif kind=='advisory_guardian_v1':
        base['critical_observation']=payload.get('phase') in ('TERMINAL_UNCERTAIN','UNRELEASED')
        base['label']={'GUARDIAN_BOUND':'Persistent advisory guardian bound',
            'CHILD_BOUND':'Guardian gated backend child bound','RELEASE_AUTHORIZED':'Guardian release authorized',
            'TERMINAL_SCOPED':'Guardian scoped terminal receipt recorded',
            'TERMINAL_UNCERTAIN':'Guardian uncertain terminal receipt recorded',
            'UNRELEASED':'Guardian recorded no authorized backend release'}.get(payload.get('phase'),'Guardian receipt recorded')
    else:
        base['label']=LABELS.get(kind,'Other controller journal event recorded')
        status=payload.get('state',payload.get('outcome'))
        if kind=='trial_uncertain':status='UNCERTAIN'
        if isinstance(status,str) and status in STATES:base['state']=status
    return base


def page(store,run,*,before=None,through=None,limit=PAGE_SIZE,history=None):
    """Caller owns a consistent read transaction. Cursor is exclusive; watermark inclusive.

    Missing sequence numbers are normal (other runs share the journal). Cursor
    navigation never depends on mutable list offsets or an event's wall clock.
    """
    if type(limit) is not int or not 1<=limit<=MAX_PAGE_SIZE:
        raise ContractError('Invalid conversation page size')
    if before is not None and (type(before) is not int or before<=0):
        raise ContractError('Invalid conversation cursor')
    gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(run,)).fetchone()
    if gen is None:raise ContractError('Unknown conversation session')
    high=store.db.execute('SELECT coalesce(max(seq),0) FROM events WHERE run_id=?',(run,)).fetchone()[0]
    if through is None:through=high
    if type(through) is not int or not 0<=through<=high or (before is not None and before>through+1):
        raise ContractError('Invalid conversation watermark')
    cutoff=before if before is not None else through+1
    rows=store.db.execute('SELECT * FROM events WHERE run_id=? AND seq<=? AND seq<? ORDER BY seq DESC LIMIT ?',
                          (run,through,cutoff,limit+1)).fetchall()
    h=history if history is not None else advisory.history(store,run,advisory.LIMIT)
    cache={};legacy=[]
    for e in h['entries']:
        rec=advisory.inspect(store,e['id'],allow_unreconciled=True)
        cache[e['id']]=(e,rec,rec['approval_ref'])
        if e['review_seq'] is None and e['state']!='UNRECONCILED':
            legacy.append({**e,'message_id':'legacy:'+e['id'],'chronology':'reservation_order_only_terminal_position_unknown',
                           'observation':observation(rec['result'] or {}),'references':{'plan_ref':rec['plan_ref'],'result_ref':rec['result_ref']}})
    out=[]
    for row in reversed(rows[:limit]):
        try:
            payload=decode(row['payload'])
            if not isinstance(payload,dict):raise ContractError('Invalid journal payload')
            item=_advisory_event(store,row,payload,cache) if row['kind'] in (REVIEW,FINISH) else _categorical(row,payload)
        except (ValueError,TypeError,KeyError,AttributeError):
            item={'role':'controller','authority':'unavailable','label':'Journal record could not be validated; inspect diagnostics','references':{}}
        out.append({'message_id':f"event:{row['seq']}",'seq':row['seq'],'generation':row['generation'],
                    'recorded_at':row['ts'],'event_kind':row['kind'],**item})
    return {'run_id':run,'generation':gen[0],'through':through,'latest_sequence':high,
            'before':before,'older_before':rows[limit-1]['seq'] if len(rows)>limit else None,
            'entries':out,'legacy':legacy,'authority':'read_only_projection',
            'production_acceptance':'NOT_EVALUATED'}


def observation_lines(obs):
    yes=lambda value: 'yes' if value is True else 'no' if value is False else 'not recorded'
    field=lambda value:plain(value,180) if value is not None else 'not recorded'
    capture = obs.get('response_capture') or {}
    issue = capture.get('validation_issue')
    lines = ['· Transport: exit '+field(obs.get('exit_code'))+' · EOF '+yes(obs.get('pipe_eof'))+
            (' · '+str(obs['elapsed_ms'])+' ms' if obs.get('elapsed_ms') is not None else '')+
            (' · '+field(obs['transport_reason']) if obs.get('transport_reason') else ''),
            '· Protocol completion: '+yes(obs.get('protocol_success'))+' · errors '+field(obs.get('protocol_errors')),
            '· Lifecycle: '+field(obs.get('lifecycle'))+' · containment not established',
            '· Response: '+field(obs.get('response_validation'))+
            (' · '+field(capture.get('state')) if capture else '')]
    if obs.get('reason') == 'response_validation_failed' and isinstance(issue, str) and issue in advisory.RESPONSE_ISSUES:
        lines.append('! ' + advisory.RESPONSE_ISSUES[issue])
    elif obs.get('reason'):
        lines.append('! ' + field(obs['reason']).replace('_',' '))
    return lines


def answer_lines(response, is_proposal, current, *, limit=6000):
    from .intent import LABELS as actions
    lines=quoted(response['answer'],limit)
    lines+=['· Limitations:']+[line for x in response['limitations'] for line in quoted(x,400)]
    if is_proposal:
        lines+=['· Proposed (not authorized): '+actions[response['proposed_action']],
                '· Review action proposals before any handoff.' if current else '! Earlier facts; proposal stale. Request a fresh proposal when allowed.']
    if response['suggested_view']!='none':lines+=['· Suggested inspector (not executed): '+response['suggested_view']]
    return lines


def lines(page, *, legacy=True, compact=False):
    if not page:return ['· Reading recorded conversation.']
    out=[]
    if legacy and page['legacy']:
        out+=['# Earlier recorded advice','! Historical requests: reservation order only; terminal event positions were not recorded.','']
        entries=page['legacy'][-2:] if compact else page['legacy']
        if len(entries)<len(page['legacy']):out+=['· Older historical advice available in Recorded advice.']
        for e in entries:
            out+=['You  ·  historical reviewed objective' if e['is_proposal'] else 'You  ·  historical reviewed question']+quoted(e['question'],4000)
            out+=['Codex · historical advisory — '+('earlier facts' if not e['matches_current_facts'] else 'reviewed facts')]
            if e['response']:out+=answer_lines(e['response'],e['is_proposal'],e['matches_current_facts'],limit=1200 if compact else 6000)
            else:out+=['! '+e['state']+' — no answer accepted.']+observation_lines(e['observation'])
            out+=['· '+e['id'],'']
    out+=['# Recorded conversation','· Journal sequence order · controller events and advice have distinct authority.']
    if page['older_before'] is not None:out+=['· Earlier records available in Conversation archive.']
    for e in page['entries']:
        role={'operator':'You  ·  ','model':'Codex · ','backend':'Codex · ','controller':'SEH  ·  '}[e['role']]
        label=e['label']
        if 'state' in e:label+=' — '+e['state']
        if e.get('authority')=='advisory_only':label+=' (advisory only; '+('reviewed facts' if e['matches_current_facts'] else 'earlier facts')+')'
        out+=['',role+label]
        if 'text' in e:out+=quoted(e['text'],4000)
        if e.get('response'):out+=answer_lines(e['response'],e['is_proposal'],e['matches_current_facts'],limit=6000)
        if 'observation' in e:
            out+=observation_lines(e['observation'])
            if e['state']=='UNCERTAIN':out+=['! No answer accepted. Inspect recovery; no automatic replay.' if e['current_operation_state']=='UNCERTAIN' else '· Historical uncertainty; see subsequent recovery record.']
        out+=['· #'+str(e['seq'])+' · generation '+str(e['generation'])+(' · '+plain(e['operation_id'],120) if e.get('operation_id') else '')]
    if not page['entries']:out+=['· No journal records in this page.']
    return out
