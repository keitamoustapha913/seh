"""W5C.4 display projection. No writes, artifact reads, or dispatch authority.

Groups are contiguous fragments of an already validated journal page, not a
claim about complete operations. The exact event list remains in the archive.
"""
from dataclasses import dataclass
from . import conversation
from .presentation import plain, quoted

VERSION=1
# Keep terminal outcomes, unknown events and every operator/model message visible.
TECHNICAL=frozenset({
    'trial_authorized','trial_launch_intent','trial_process_started',
    'write_probe_launch_intent','write_probe_started',
    'candidate_check_authorized','candidate_check_launch_intent',
    'advisory_started','advisory_ownership_v1','advisory_guardian_v1',
    'trial_agent_event','structured_agent_event',
    'semantic_authorized','semantic_launch_intent','semantic_pass_launch_intent','semantic_pass_started',
    'implementation_batch_authorized','implementation_batch_intent','implementation_worker_intent','implementation_worker_started',
    'general_verification_authorized','general_verification_intent','general_worker_intent',
})

@dataclass(frozen=True)
class ConversationItem:
    version:int
    identity:str
    sequences:tuple[int,...]
    role:str
    kind:str
    operation_id:str|None
    parent_id:str|None
    label:str
    entries:tuple[dict,...]
    # An operation may extend outside this bounded page. Never infer completion.
    completeness:str='page_fragment_only'


def project(page):
    if not page:return ()
    items=[];pending=[]
    def flush():
        if not pending:return
        first=pending[0]
        items.append(ConversationItem(VERSION,first['message_id'],tuple(x['seq'] for x in pending),
             'controller','technical_group',first.get('operation_id'),first.get('parent_id'),
             'Activity details',tuple(pending)))
        pending.clear()
    for e in page['entries']:
        tech=(e.get('event_kind') in TECHNICAL and e.get('operation_id') is not None and
              e.get('authority') in ('recorded_event','telemetry_only') and
              e.get('state') not in ('FAILED','UNCERTAIN','REJECTED','INCONCLUSIVE','ABANDONED') and
              not e.get('critical_observation'))
        if tech:
            if pending and (pending[0].get('operation_id'),pending[0].get('parent_id'))!=(e.get('operation_id'),e.get('parent_id')):flush()
            pending.append(e);continue
        flush()
        items.append(ConversationItem(VERSION,e['message_id'],(e['seq'],),e['role'],
            'message' if e['role'] in ('operator','model') else 'record',e.get('operation_id'),e.get('parent_id'),e['label'],(e,)))
    flush();return tuple(items)


def _ref(item):
    seq=item.sequences
    return '#'+str(seq[0])+(' to #'+str(seq[-1]) if len(seq)>1 else '')


def lines(page,dispositions=None):
    if not page:return ['Reading recorded conversation.']
    out=[]
    if page['legacy']:
        out+=['# Earlier recorded advice','! Historical chronology incomplete; terminal sequence unknown.']
        # Keep access to exact prior wording without fabricating new positions.
        for e in page['legacy'][-2:]:
            out+=['You  ·  historical reviewed question' if not e['is_proposal'] else 'You  ·  historical reviewed objective']+quoted(e['question'],4000)
            out+=['Codex · historical advice']
            if e['response']:out+=conversation.answer_lines(e['response'],e['is_proposal'],e['matches_current_facts'])
            else:out+=['! '+e['state']+' — no answer accepted.']+conversation.observation_lines(e['observation'])
        out+=['· Full earlier advice: /conversation-history','']
    out+=['# Recorded conversation']
    if page['older_before'] is not None:out+=['· Recent journal page only. Earlier records: /transcript']
    for item in project(page):
        e=item.entries[0];ref=_ref(item)
        if item.kind=='technical_group':
            reported=sum(x['authority']=='telemetry_only' for x in item.entries)
            controller=len(item.entries)-reported
            out+=['','SEH  ·  '+item.label,
                f'· {len(item.entries)} recorded observations ({controller} controller, {reported} backend-reported).',
                '· '+ref+' · /transcript '+str(item.sequences[-1])+' (exact archive; page fragment only)']
            continue
        role={'operator':'You  ·  ','model':'Codex · ','controller':'SEH  ·  ','backend':'Codex · '}[e['role']]
        out+=['',role+e['label']+(' — '+e['state'] if 'state' in e else '')]
        if 'text' in e:out+=quoted(e['text'],4000)
        if e.get('response'):
            out+=['· Advisory only; '+('reviewed facts' if e['matches_current_facts'] else 'earlier facts')]
            out+=conversation.answer_lines(e['response'],e['is_proposal'],e['matches_current_facts'])
            if e['is_proposal']:
                d=(dispositions or {}).get(e['operation_id'])
                if d:out+=['· Current recorded disposition: '+d['state']+' — '+d['reason']]
                else:out+=['· Current handoff disposition not established here. Review /proposals.']
        if 'observation' in e:
            obs=e['observation']
            if e['state']=='ANSWERED':
                elapsed=obs.get('elapsed_ms')
                out+=['· Validated advisory response'+(' · '+str(elapsed)+' ms' if elapsed is not None else '')]
                out+=['· Technical observations: /advice-details']
            else:
                out+=conversation.observation_lines(obs)
                if e['state']=='UNCERTAIN':out+=['! No answer accepted. Inspect recovery; no automatic replay.']
        if e.get('authority')=='telemetry_only':out+=['· Backend report, not a controller outcome. /agent-activity '+str(e['seq'])]
        out+=['· '+ref+' · /transcript '+str(e['seq'])]
    if not page['entries']:out+=['· No journal records in this page.']
    return out


def recommendation(p, *, stale=False, busy=False):
    """Navigation hint only. Every command still uses the existing gateway."""
    if stale:return '! State stale; refresh before any review.'
    if busy:return None
    if p.get('state_mode')=='STAGED':return None
    if p.get('active'):return '! Dispatch blocked · /recovery or /diagnostics'
    if not p.get('run'):return None
    dispositions=p.get('dispositions',{})
    if any(e.get('is_proposal') and e.get('state')=='ANSWERED' and e.get('matches_current_facts') and dispositions.get(e.get('id'),{}).get('eligible_for_review',True) for e in p.get('advisory',{}).get('entries',[])):
        return '· Next: /proposals or F10 /context-actions (review recorded actions; disposition unknown until recorded)'
    if any(d['state']=='stale' or not d['receipt_journal_valid'] for d in dispositions.values()):
        return '! Recorded proposal stale or disposition unavailable. Inspect /context-actions or /diagnostics; fresh review required.'
    t=p.get('trial') or {};c=p.get('check') or {}
    if c.get('state')=='SUPPORTED':return '· Next: /evidence (local inspection) or /ask (reviewed advice)'
    if t.get('state') in ('PREPARED','AUTHORIZED','CAPTURED'):return '· Next: /continue opens a separate review'
    return None
