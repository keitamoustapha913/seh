"""Fixed-fixture candidate context preview, never an authorized dispatch packet."""
from .contracts import ContractError, decode, encode, digest


def preview(store, run_id, budget_bytes=100_000):
    s=store.snapshot(run_id)
    if s['contract'] is None:
        raise ContractError('No reviewed semantic inventory. Raw source alone is insufficient.')
    if type(budget_bytes) is not int or budget_bytes<=0:
        raise ContractError('Positive byte budget required')
    raw=store.artifact(s['source_ref'],'source')
    payload={'schema_version':'foundation-0.1','dispatch_authorized':False,
             'run_ref':run_id,'generation':s['generation'],
             'baseline_ref':s['baseline_ref'],'policy_ref':s['policy_ref'],
             'source_ref':s['source_ref'],'exact_source_utf8':raw.decode('utf-8'),
             'mandatory_inventory':sorted(o['id'] for o in s['contract']['obligations']),
             'candidate_contract':s['contract'],'blockers':s['blockers']}
    packet=encode(payload)
    if len(packet)>budget_bytes: raise ContractError('Mandatory context exceeds byte budget; no truncation')
    return {'sha256':digest(packet),'size_bytes':len(packet),'payload':payload}


def validate_preview(store, run_id, packet, budget_bytes=100_000):
    expected=preview(store,run_id,budget_bytes)
    if encode(packet)!=encode(expected):
        raise ContractError('Packet does not match current mandatory context and exact revisions')
    return True
