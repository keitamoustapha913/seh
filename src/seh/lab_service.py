"""Durable diagnostic workflow; does not change baseline approval or acceptance."""
from .contracts import ContractError, LocalBoundary, encode, decode
from .context import preview
from .store import new_id
from .fixture_lab import campaign,doctor


def run_lab(store,run_id,boundary):
    if not isinstance(boundary,LocalBoundary) or boundary.channel!='selected_action' or boundary.actor!='local-operator':
        raise ContractError('Lab requires explicit local action')
    if not doctor()['fixture_lab_available']: raise ContractError('Fixture lab requires Linux and Git')
    lab=new_id('LAB')
    with store.tx():
        snap=store.snapshot(run_id)
        from .candidate_verification import assert_idle
        assert_idle(store)
        if store.db.execute("SELECT 1 FROM candidate_checks WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED')",(run_id,)).fetchone():
            raise ContractError('Review or discard pending candidate verification first')
        if store.db.execute("SELECT 1 FROM trials WHERE run_id=? AND state IN ('PREPARED','AUTHORIZED','LAUNCH_INTENT','RUNNING','UNCERTAIN')",(run_id,)).fetchone():
            raise ContractError('Review, discard, or resolve current trial before fixture lab')
        packet=preview(store,run_id)  # rejects anything but pinned source; no source executable
        ref=store._put('fixture_lab_context',encode(packet)); gen=snap['generation']+1
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run_id))
        store._event(run_id,gen,'fixture_lab_started',{'lab_id':lab,'context_ref':ref,'authority':'diagnostic_only'})
        from .recovery import record_origin
        record_origin(store,'fixture_events',lab)
    def intent(p):
        with store.tx():
            s=store.snapshot(run_id)
            if s['generation']!=gen or s['baseline_ref']!=snap['baseline_ref']:
                raise ContractError('Lab became stale before disposable promotion')
            store._event(run_id,gen,'fixture_promotion_intent',{'lab_id':lab,'promotion':p})
    try:
        result=campaign(record_intent=intent)
        with store.tx():
            s=store.snapshot(run_id)
            if s['generation']!=gen or s['baseline_ref']!=snap['baseline_ref']:
                raise ContractError('Lab result stale; not recorded as current')
            record={'lab_id':lab,'run_ref':run_id,'generation':gen,'baseline_ref':snap['baseline_ref'],
                    'context_ref':ref,'source_ref':snap['source_ref'],'result':result}
            out=store._put('fixture_lab_report',encode(record))
            store._event(run_id,gen,'fixture_lab_finished',{'lab_id':lab,'record_ref':out})
        return record
    except BaseException:
        # No process launch or outcome is inferred after a hard crash. A start without
        # terminal event remains uncertain on reopening. No automatic re-dispatch.
        with store.tx():
            current=store.snapshot(run_id)
            store._event(run_id,current['generation'],'fixture_lab_aborted',{'lab_id':lab,'outcome':'INCONCLUSIVE'})
        raise


def lab_events(store,run_id):
    store.snapshot(run_id)
    return [(r['kind'],decode(r['payload'])) for r in store.db.execute(
        "SELECT kind,payload FROM events WHERE run_id=? AND kind LIKE 'fixture_%' ORDER BY seq",(run_id,))]


def pending_labs(store,run_id):
    from .admission import fixture_intents
    return sorted(x['id'] for x in fixture_intents(store) if x['run_id']==run_id)


def latest_lab(store,run_id):
    for kind,p in reversed(lab_events(store,run_id)):
        if kind=='fixture_lab_finished': return decode(store.artifact(p['record_ref'],'fixture_lab_report'))
    return None
