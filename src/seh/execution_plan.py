"""Candidate execution plans and deterministic scheduling primitives.

No plan in this module grants Gate 1/2 authority. Scheduling predicates are
also used by the built-in parallel lab, whose inputs and evidence are fixed.
"""
from itertools import combinations
import re
from .contracts import ContractError, encode, decode, digest
from . import general_compilation as gc

MAX_UNITS = 512
MAX_WORKERS = 8
MAX_RESOURCES = 32
MAX_PLAN_BYTES = 4_000_000
NAME = re.compile(r'[A-Za-z][A-Za-z0-9_.:-]{0,127}\Z')
DDL = '''CREATE TABLE IF NOT EXISTS execution_plans (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
 plan_ref BLOB NOT NULL, created TEXT NOT NULL);'''


def init(store):
    store.db.executescript(DDL)
    for action in ('UPDATE','DELETE'):
        store.db.execute(f"CREATE TRIGGER IF NOT EXISTS immutable_execution_plans_{action.lower()} BEFORE {action} ON execution_plans BEGIN SELECT RAISE(ABORT,'immutable plan'); END")


def _name(s):
    if not isinstance(s,str) or not NAME.fullmatch(s):
        raise ContractError('Invalid execution identity')
    return s


def _names(items):
    if not isinstance(items,list): raise ContractError('Expected explicit identity list')
    result=[_name(x) for x in items]
    if len(result)!=len(set(result)):raise ContractError('Duplicate execution identity')
    return sorted(result)


def _dag(units,edges):
    outgoing={u:set() for u in units};incoming={u:set() for u in units}
    for a,b in edges:
        if a not in outgoing or b not in incoming or a==b:raise ContractError('Invalid hard ordering edge')
        outgoing[a].add(b);incoming[b].add(a)
    remaining={u:len(v) for u,v in incoming.items()};order=[]
    ready=sorted(u for u,n in remaining.items() if n==0)
    while ready:
        u=ready.pop(0);order.append(u)
        for v in sorted(outgoing[u]):
            remaining[v]-=1
            if remaining[v]==0:ready.append(v)
        ready.sort()
    if len(order)!=len(units):raise ContractError('Unit grouping introduces a hard dependency cycle')
    rank={}
    for u in reversed(order):rank[u]=1+max((rank[v] for v in outgoing[u]),default=0)
    return incoming,order,rank


def compile_plan(pkg, *, groups=None, compatible_pairs=None, resources=None,
                 interface_dependencies=None, max_workers=3, global_blockers=None):
    """Derive exact work ownership and evidence obligations from a validated SIR/VIR.

    Pair compatibility and interface dependencies are *proposals* from the caller,
    never inferred merely from the lack of an edge. Grouping may contract hard
    edges; intra-unit order is retained and must be obeyed by a future adapter.
    """
    if type(max_workers) is not int or not 1<=max_workers<=MAX_WORKERS:raise ContractError('Worker limit must be 1–8')
    obs={o['id']:o for o in pkg['obligations']}
    if not obs:raise ContractError('Cannot plan an empty obligation inventory')
    if groups is None:groups={f'UNIT-{i:04d}':[oid] for i,oid in enumerate(sorted(obs),1)}
    if not isinstance(groups,dict) or not 1<=len(groups)<=MAX_UNITS:raise ContractError('Execution unit count exceeds supported bound')
    partition={};members={}
    for uid,ids in sorted(groups.items()):
        _name(uid);ids=_names(ids)
        if not ids:raise ContractError('Empty execution unit')
        for oid in ids:
            if oid not in obs or oid in partition:raise ContractError('Obligations must have exactly one owning unit')
            partition[oid]=uid
        members[uid]=ids
    if set(partition)!=set(obs):raise ContractError('Execution plan must cover every obligation')
    resources={} if resources is None else resources
    if not isinstance(resources,dict) or not set(resources)<=set(members):raise ContractError('Resource ownership references unknown units')
    exclusive={u:_names(resources.get(u,[])) for u in members}
    if any(len(v)>MAX_RESOURCES for v in exclusive.values()):raise ContractError('Resource inventory too large')
    if compatible_pairs is not None and not isinstance(compatible_pairs,list):raise ContractError('Compatibility must be a list of explicit pairs')
    compat=[];seen=set()
    for pair in [] if compatible_pairs is None else compatible_pairs:
        ids=_names(pair)
        if len(ids)!=2 or not set(ids)<=set(members) or tuple(ids) in seen:raise ContractError('Invalid or duplicate compatibility pair')
        seen.add(tuple(ids));compat.append(ids)
    # Hard ordering direction: predecessor -> successor. Semantic depends_on is
    # intentionally NOT promoted to hard ordering by assumption.
    order_edges=set();internal=[];semantic=[];local_blockers={u:[] for u in members}
    for r in pkg['relationships']:
        a,b=partition[r['from']],partition[r['to']]
        if r['type']=='requires_before':
            if a!=b:order_edges.add((a,b))
            else:internal.append({'unit_id':a,'relationship_id':r['id'],'before':r['from'],'after':r['to']})
        else:
            semantic.append({'relationship_id':r['id'],'type':r['type'],'from_unit':a,'to_unit':b})
            if r['type']=='conflicts_with':
                for u in {a,b}:local_blockers[u].append('Unresolved conflict '+r['id'])
            if r['type']=='depends_on' and a!=b:
                local_blockers[a].append('Unclassified execution prerequisite '+r['id'])
    incoming,order,rank=_dag(members,order_edges)
    if interface_dependencies is not None and not isinstance(interface_dependencies,list):raise ContractError('Interface prerequisites must be explicit records')
    interfaces={u:[] for u in members};iface_records=[];iface_seen=set()
    for r in [] if interface_dependencies is None else interface_dependencies:
        if not isinstance(r,dict) or set(r)!={'unit_id','contract_id'}:raise ContractError('Invalid interface prerequisite')
        u,c=_name(r['unit_id']),_name(r['contract_id'])
        if u not in members or (u,c) in iface_seen:raise ContractError('Invalid or duplicate interface prerequisite')
        iface_seen.add((u,c));interfaces[u].append(c);iface_records.append({'unit_id':u,'contract_id':c})
    claim_inventory=[];claims_by_unit={u:[] for u in members};integration=[];mapped=set()
    for c in sorted(pkg['claims'],key=lambda c:c['id']):
        owners=sorted({partition[o] for o in c['obligation_ids']});mapped.update(c['obligation_ids'])
        record={'claim_id':c['id'],'owner_units':owners,'phase':'integration' if len(owners)>1 else 'unit'}
        claim_inventory.append(record)
        if len(owners)>1:integration.append(record)
        else:claims_by_unit[owners[0]].append(c['id'])
    for oid in sorted(set(obs)-mapped):local_blockers[partition[oid]].append('Missing verification claim '+oid)
    # Reuse the conservative all-connected relationship rule for context closure.
    edges={oid:set() for oid in obs};globals_={o['id'] for o in obs.values() if o['scope']=='global'}
    for r in pkg['relationships']:
        edges[r['from']].add(r['to']);edges[r['to']].add(r['from'])
    units=[]
    for uid in sorted(members):
        closure=set(members[uid])|globals_;pending=list(closure)
        while pending:
            for nxt in edges[pending.pop()]-closure:closure.add(nxt);pending.append(nxt)
        units.append({'id':uid,'obligation_ids':members[uid],'context_closure_ids':sorted(closure),
            'hard_prerequisites':sorted(incoming[uid]),'interface_prerequisites':sorted(interfaces[uid]),
            'exclusive_resources':exclusive[uid],'local_claim_ids':sorted(claims_by_unit[uid]),
            'blockers':sorted(local_blockers[uid]),'critical_path_rank':rank[uid]})
    blockers=sorted(set(global_blockers or []))
    if pkg.get('issues'):blockers.append('Open semantic issues require scoped resolution')
    if any(d['kind']=='unreviewed' for d in pkg.get('dispositions',[])):blockers.append('Unreviewed source spans')
    out={'schema_version':'execution-plan-0.1','units':units,'obligation_inventory':sorted(obs),
        'claim_inventory':claim_inventory,'integration_claims':integration,'semantic_relationships':sorted(semantic,key=lambda x:x['relationship_id']),
        'intra_unit_order':sorted(internal,key=lambda x:x['relationship_id']), 'hard_order':order,
        'compatible_pairs':sorted(compat),'interface_dependencies':sorted(iface_records,key=lambda x:(x['unit_id'],x['contract_id'])),
        'max_workers':max_workers,'blockers':sorted(set(blockers)),'dispatch_authorized':False,'acceptance':'NOT_EVALUATED'}
    if len(encode(out))>MAX_PLAN_BYTES:raise ContractError('Plan exceeds byte budget')
    return out


def ready_batch(plan, *, checkpointed=(), active=(), blocked=(), available_contracts=(), leased_resources=()):
    """Pure scheduling decision, not a state transition or dispatch capability.

    Only explicitly compatible pairs may overlap. Shared exclusive resources and
    hard prerequisites always win. Results are deterministic; rank is unweighted.
    """
    units={u['id']:u for u in plan['units']}
    done,running,blocked=set(checkpointed),set(active),set(blocked)
    if not (done|running|blocked)<=set(units) or done&running or done&blocked or running&blocked:
        raise ContractError('Inconsistent scheduler state')
    if len(running)>plan['max_workers']:raise ContractError('Worker capacity exceeded')
    for uid in done|running:
        if not set(units[uid]['hard_prerequisites'])<=done:raise ContractError('Checkpoint or active unit lacks hard prerequisites')
    pairs={tuple(p) for p in plan['compatible_pairs']};contracts=set(available_contracts)
    occupied=set(leased_resources)
    for uid in sorted(running):
        r=set(units[uid]['exclusive_resources'])
        if occupied&r:raise ContractError('Active exclusive resource overlap')
        occupied|=r
    for a,b in combinations(sorted(running),2):
        if (a,b) not in pairs:raise ContractError('Active compatibility not established')
    # A blocked predecessor propagates; unrelated units remain candidates.
    downstream=set(blocked)|{u for u,v in units.items() if v['blockers']}
    for u in plan['hard_order']:
        if set(units[u]['hard_prerequisites'])&downstream:downstream.add(u)
    selected=[];wait={}
    for u in sorted(units.values(),key=lambda v:(-v['critical_path_rank'],v['id'])):
        uid=u['id'];reasons=[]
        if uid in done|running:continue
        if plan['blockers']:reasons.extend(plan['blockers'])
        if uid in downstream:reasons.append('Blocked dependency or local obligation')
        if not set(u['hard_prerequisites'])<=done:reasons.append('Hard prerequisites not checkpointed')
        if not set(u['interface_prerequisites'])<=contracts:reasons.append('Interface contract unavailable')
        if occupied.intersection(u['exclusive_resources']):reasons.append('Exclusive resource unavailable')
        if any(tuple(sorted((uid,other))) not in pairs for other in running|set(selected)):reasons.append('Concurrent compatibility not established')
        if len(running)+len(selected)>=plan['max_workers']:reasons.append('Worker capacity reached')
        if reasons:wait[uid]=reasons
        else:selected.append(uid);occupied.update(u['exclusive_resources'])
    integration_ready=[c['claim_id'] for c in plan['integration_claims'] if set(c['owner_units'])<=done]
    return {'eligible_now':selected,'waiting':wait,'blocked_scope':sorted(downstream),
            'integration_claims_ready_for_verification':integration_ready,
            'integration_claims_pending':[c['claim_id'] for c in plan['integration_claims'] if c['claim_id'] not in integration_ready],
            'dispatch_authorized':False}


def reconcile_initial_schedule(plan):
    """Return the derived starting wave after checking the saved preview."""
    message = 'Recorded schedule preview does not reconcile'
    try:
        schedule = ready_batch(plan)
        matches = encode(plan.get('schedule_preview')) == encode(schedule)
    except (KeyError, TypeError, ValueError) as exc:
        raise ContractError(message) from exc
    if not matches or plan.get('dispatch_authorized') is not False:
        raise ContractError(message)
    return schedule


def build(store,run_id,**options):
    r=gc.latest(store,run_id)
    if r is None:raise ContractError('No candidate review; analyze and select a review first')
    a=r['assessment'];blockers=[]
    if a['excluded_non_markdown']:blockers.append('Excluded non-Markdown assets require review')
    if a['unreviewed_reference_count']:blockers.append('Unreviewed source references')
    plan=compile_plan(r['package'],global_blockers=blockers,**options)
    return {**plan,'run_ref':run_id,'review_ref':r['package_ref'],'review_revision':r['revision'],
            'manifest_ref':r['package']['manifest_ref'],'acknowledgement_ref':r['acknowledgement_ref'],
            'authority_blockers':['Candidate semantic approval absent','General executable verification unqualified','Production dispatch disabled'],
            'schedule_preview':ready_batch(plan)}


def record(store,run_id,boundary,*,expected_generation,command_id,**options):
    from .store import new_id,now
    gc._local(boundary);gc._command_id(command_id)
    h=digest(encode({'operation':'execution_plan','run_id':run_id,'generation':expected_generation,'options':options}))
    with store.tx():
        replay=store._replay(command_id,boundary,h)
        if replay is not None:return replay
        gc._guard(store,run_id,expected_generation)
        plan=build(store,run_id,**options);pid=new_id('PLN');ref=store._put('execution_plan',encode(plan));gen=expected_generation+1
        store.db.execute('INSERT INTO execution_plans VALUES(?,?,?,?)',(pid,run_id,encode(ref),now()))
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run_id))
        store._event(run_id,gen,'execution_plan_recorded',{'plan_id':pid,'plan_ref':ref,'dispatch_authorized':False})
        return store._receipt(command_id,boundary,h,{'id':pid,'plan_ref':ref,'generation':gen,'dispatch_authorized':False})


def _latest_with_review(store, run_id):
    row=store.db.execute('SELECT * FROM execution_plans WHERE run_id=? ORDER BY rowid DESC LIMIT 1',(run_id,)).fetchone()
    if row is None:return None, None
    ref=decode(row['plan_ref']);plan=decode(store.artifact(ref,'execution_plan'));r=gc.latest(store,run_id)
    if plan['run_ref']!=run_id:raise ContractError('Execution plan session mismatch')
    revision=plan.get('review_revision')
    current=bool(r and type(revision) is int and revision==r['revision'] and
                 plan.get('manifest_ref')==r['package']['manifest_ref'] and
                 plan['review_ref']==r['package_ref'] and plan['acknowledgement_ref']==r['acknowledgement_ref'])
    return {'id':row['id'],'plan_ref':ref,'plan':plan,'current':current,'dispatch_authorized':False}, r


def latest(store,run_id):
    return _latest_with_review(store, run_id)[0]


def unit_context(store,run_id,unit_id,budget_bytes=100_000):
    return _unit_context(store, run_id, latest(store, run_id), unit_id, budget_bytes)


def _unit_context(store, run_id, rec, unit_id, budget_bytes=100_000, *, review=None):
    if not rec or not rec['current']:
        raise ContractError('Current execution plan required')
    u = next((unit for unit in rec['plan']['units'] if unit['id'] == unit_id), None)
    if u is None:
        raise ContractError('Unknown execution unit')
    if review is None:
        context = gc.context_preview(store, run_id, u['obligation_ids'], budget_bytes)
    else:
        context = gc._context_with_review(store, run_id, u['obligation_ids'], budget_bytes, review)
    if context['payload']['closure_ids']!=u['context_closure_ids']:raise ContractError('Plan and context closure disagree')
    payload={'plan_ref':rec['plan_ref'],'unit':u,'context':context,'dispatch_authorized':False}
    raw=encode(payload)
    if len(raw)>budget_bytes:raise ContractError('Mandatory unit context exceeds byte budget; no truncation')
    return {'payload':payload,'sha256':digest(raw),'size_bytes':len(raw)}
