"""Service-level coordinator over existing durable domain records.

No extra agent launches. No approval or re-execution during reconciliation.
"""
from . import trial, candidate_verification as cv
from .contracts import ContractError, LocalBoundary
from .store import Store
from .operations import next_step

class Coordinator:
    def __init__(self,service):self.service=service

    def prepare_captured(self,run,trial_id):
        """Idempotently obtain a review for the current captured candidate only.

        cv.prepare's guarded transaction materializes the plan. A second caller
        can observe the same existing review rather than replaying execution.
        """
        with Store.open_readonly(self.service.path) as s:
            rows=trial.trials(s,run)
            if not rows or rows[0]['id']!=trial_id or rows[0]['state']!='CAPTURED':raise ContractError('Captured candidate is not the latest trial')
            checks=[x for x in cv.checks(s,run) if x['trial_id']==trial_id]
            if checks:return cv.inspect(s,checks[0]['id'])
        try:return self.service.prepare_verification(trial_id,require_latest=True)
        except ContractError:
            # Race with another coordinator: return only the exact matching
            # durable review, never pretend other failures succeeded.
            with Store.open_readonly(self.service.path) as s:
                rows=trial.trials(s,run)
                if rows and rows[0]['id']==trial_id:
                    checks=[x for x in cv.checks(s,run) if x['trial_id']==trial_id]
                    if checks:return cv.inspect(s,checks[0]['id'])
            raise

    def continuation(self,run):
        p=self.service.projection(run);decision=next_step(p)
        if decision['action']=='prepare_verification':
            check=self.prepare_captured(run,decision['id'])
            return {'action':'review','kind':'check','record':check}
        if decision['action']=='review':
            decision['record']=p['trial'] if decision['kind']=='trial' else p['check']
        return decision

    def execute(self,kind,review,*,cancelled,live=None):
        record=self.service.approve_and_execute(kind,review,cancelled=cancelled,live=live)
        outcome={'record':record,'next_review':None,'preparation_error':None}
        if kind=='trial' and record['state']=='CAPTURED' and not cancelled():
            try:outcome['next_review']=self.prepare_captured(record['plan']['run_id'],record['id'])
            except (OSError,ValueError) as exc:
                # Capture is durable and remains valid evidence of capture.
                outcome['preparation_error']=str(exc)[:500]
        return outcome
