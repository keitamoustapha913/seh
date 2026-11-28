"""Application services for the interactive UI. No alternative acceptance path.

All mutations use the existing guarded domain operations. State projections are
read-only and intentionally distinguish scoped diagnostics from production status.
"""
from pathlib import Path
import os
import shutil
import sys
from . import trial, campaigns, candidate_verification as cv, general_compilation as gc
from . import runtime_journal, write_probe, operations, advisory, intent, conversation, contextual
from .workflow import Coordinator
from .contracts import ContractError, LocalBoundary, data, digest, decode
from .store import Store, new_id, now

PROFILES = {
    'workspace-write': 'Workspace write',
    'configured': 'Inherit Codex configuration',
    'native-full-access': 'Native local access',
}

class Service:
    def __init__(self,path):
        self.path=Path(path).resolve()
        Store.ensure_initialized(self.path)
    def import_fixture(self):
        raw=data('specification.md')
        with Store(self.path) as s:
            return s.import_source(raw,expected_sha256=digest(raw),command_id=new_id('CMD'),boundary=LocalBoundary())['run_ref']
    def import_path(self,path):
        p=Path(path).expanduser();docs,excluded=gc.read_selection(p)
        with Store(self.path) as s:
            return gc.import_documents(s,docs,excluded=excluded,command_id=new_id('CMD'),boundary=LocalBoundary())['run_ref']
    def sessions(self):
        with Store.open_readonly(self.path) as s:return s.runs()
    def projection(self,run=None):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN')  # consistent read snapshot; close rolls it back
            return self._projection(s,run)
    @staticmethod
    def _projection(s,run):
        runs=s.runs();run=run or (runs[0]['id'] if runs else None)
        from .admission import active as execution_inventory
        active=execution_inventory(s)
        if run is None:return {'run':None,'sessions':runs,'active':active,'state_mode':s.mode,'observed_at':now()}
        snap=s.snapshot(run);ts=trial.trials(s,run);cs=cv.checks(s,run)
        t=trial.inspect(s,ts[0]['id']) if ts else None
        c=cv.inspect(s,cs[0]['id']) if cs else None
        # Do not misattribute previous check to a new trial.
        current=c if c and t and c['trial_id']==t['id'] else None
        events=[{'seq':r['seq'],'kind':r['kind'],'payload':decode(r['payload']),'ts':r['ts']}
                for r in reversed(s.db.execute('SELECT seq,kind,payload,ts FROM events WHERE run_id=? ORDER BY seq DESC LIMIT 80',(run,)).fetchall())]
        count=s.db.execute('SELECT count(*) FROM events WHERE run_id=?',(run,)).fetchone()[0]
        reported={}
        if t:
            for row in s.db.execute("""SELECT json_extract(CAST(payload AS TEXT),'$.event.diagnostic') AS code,count(*) AS n
                FROM events WHERE run_id=? AND kind='trial_agent_event' AND json_extract(CAST(payload AS TEXT),'$.trial_id')=?
                AND json_extract(CAST(payload AS TEXT),'$.event.diagnostic') IN ('REPORTED_READ_ONLY_DENIAL','REPORTED_PERMISSION_DENIED','REPORTED_COMMAND_FAILURE') GROUP BY code""",(run,t['id'])):
                reported[row['code']]=row['n']
        probe=write_probe.latest(s,t['id']) if t else None
        history=advisory.history(s,run,advisory.LIMIT)
        transcript=conversation.page(s,run,history=history)
        dispositions=contextual.dispositions(s,run,history)
        return {'run':run,'sessions':runs,'snapshot':snap,'trial':t,'check':current,'last_check':c,
                'write_probe':probe,'event_count':count,'reported_diagnostic_counts':reported,
                'advisory':history,'dispositions':dispositions,'transcript':transcript,'trials':ts,'remaining':max(0,trial.LIMIT-len(ts)),'events':events,'active':active,'state_mode':s.mode,'observed_at':now()}
    def prepare_advisory(self,run,question,*,propose=False,history_limit=advisory.CONTEXT_TURNS,guardian_pilot=False,include_evidence=True):
        with Store(self.path) as s:return advisory.prepare(s,run,question,LocalBoundary(),propose=propose,history_limit=history_limit,guardian_pilot=guardian_pilot,include_evidence=include_evidence)
    def review_intent(self,run,oid,profile):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return intent.review(s,run,oid,profile)
    def apply_intent(self,review,profile,*,navigation_review=None,navigation_confirmation=None):
        with Store(self.path) as s:return intent.apply(s,review,LocalBoundary(),confirmation=intent.challenge(review),profile=profile,view_reader=self._view_data,navigation_review=navigation_review,navigation_confirmation=navigation_confirmation)
    def contextual_actions(self,run,profile):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return contextual.project(s,run,profile)
    def open_contextual_action(self,selected,profile):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');result=contextual.resolve(s,selected,profile)
            return self._view_data(s,result) if result['action']=='inspect' else result
    def review_navigation(self,review,profile,decision):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return contextual.review_receipt(s,review,profile,decision)
    def local_view(self,run,action):
        if not run:raise ContractError("Choose a saved specification first")
        with Store.open_readonly(self.path) as s:
            s.db.execute("BEGIN")
            return self._view_data(s,intent.resolve_view(s,run,action))
    def _view_data(self,s,result):
        run=result["run_id"];view=result["view"]
        if view=="requirements":data=self._source(s,run)
        elif view=="report":data=self._preview_report(s,run)
        elif view=="diagnostics":data=self._diagnostics(s,run)
        elif view=="evidence":
            data=self._projection(s,run)["check"]
            if data is None:raise ContractError("No current verification evidence")
        else:raise ContractError("Unknown local inspection")
        return {**result,"data":data}
    def execute_advisory(self,review,*,cancelled,progress=None):
        with Store(self.path) as s:return advisory.launch(s,review,LocalBoundary(),confirmation=advisory.challenge(review),cancelled=cancelled,progress=progress)
    def advisory_history(self,run):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return advisory.history(s,run,advisory.LIMIT)
    def conversation_page(self,run,*,before=None,through=None):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return conversation.page(s,run,before=before,through=through)
    def conversation_at(self,run,sequence):
        """Exact session-bound archive window ending at the requested record."""
        if type(sequence) is not int or sequence<=0:raise ContractError('Invalid journal sequence')
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN')
            if not s.db.execute('SELECT 1 FROM events WHERE run_id=? AND seq=?',(run,sequence)).fetchone():
                raise ContractError('Journal record unavailable in this session')
            return conversation.page(s,run,before=sequence+1,through=sequence)
    def engineering_inspection(self,run,kind,file=0,page=1):
        from . import inspectors
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return inspectors.select(s,run,kind,file,page)
    def resolve_engineering_inspection(self,descriptor):
        from . import inspectors
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return inspectors.resolve(s,descriptor)
    def move_engineering_inspection(self,descriptor,*,page=None,file=None):
        from . import inspectors
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return inspectors.move(s,descriptor,page=page,file=file)
    def activity_records(self,run,*,before=None,sequence=None):
        from . import activity
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return activity.page(s,run,before=before,sequence=sequence)
    def advisory_record(self,run,oid):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN')
            rec=advisory.inspect(s,oid)
            if rec['run_id']!=run:raise ContractError('Advisory belongs to another session')
            approval=rec['approval_ref'];rec['approval']=decode(s.artifact(approval,'advisory_approval'))
            # Expose only the exact immutable result referenced by the terminal
            # event, and only after the same binding checks as the transcript.
            h=advisory.history(s,run,advisory.LIMIT)
            e=next(x for x in h['entries'] if x['id']==oid)
            if e['state']=='UNRECONCILED':
                raise ContractError('Conflicting advisory journal; exact record unavailable')
            rows=s.db.execute("""SELECT * FROM events WHERE run_id=? AND kind='advisory_finished' AND
                json_extract(CAST(payload AS TEXT),'$.advisory_id')=? ORDER BY seq LIMIT 2""",(run,oid)).fetchall()
            rec['original_terminal_record']=None
            if len(rows)==1:
                item=conversation._advisory_event(s,rows[0],decode(rows[0]['payload']),{oid:(e,rec,approval)})
                ref=item['references']['result_ref']
                rec['original_terminal_record']={'sequence':rows[0]['seq'],'result_ref':ref,'result':decode(s.artifact(ref,'advisory_result'))}
            elif rows:raise ContractError('Conflicting advisory terminal records')
            return rec
    def prepare(self,run,profile,*,repair_id=None):
        with Store(self.path) as s:
            return trial.prepare(s,run,LocalBoundary(),profile,campaign_id=campaigns.MULTI,repair_check_id=repair_id)
    def prepare_verification(self,tid,*,require_latest=False):
        with Store(self.path) as s:return cv.prepare(s,tid,LocalBoundary(),require_latest=require_latest)
    def execute_workflow(self,kind,review,*,cancelled,live=None):
        return Coordinator(self).execute(kind,review,cancelled=cancelled,live=live)
    def continue_workflow(self,run):return Coordinator(self).continuation(run)
    def prepare_write_check(self,tid):
        with Store(self.path) as s:return write_probe.prepare(s,tid,LocalBoundary())
    def execute_write_check(self,review,*,cancelled,live=None,progress=None):
        with Store(self.path) as s:return write_probe.run(s,review,LocalBoundary(),confirmation=write_probe.challenge(review),cancelled=cancelled,live=live,progress=progress)
    def discard_write_check(self,review):
        with Store(self.path) as s:return write_probe.discard(s,review,LocalBoundary())
    def recovery_review(self):
        from .recovery import review
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN');return review(s)
    def reconcile_operation(self,reviewed):
        # Called only from deliberate residual-effects confirmation, not prose.
        from .recovery import reconcile, challenge
        with Store(self.path) as s:
            return reconcile(s,reviewed,LocalBoundary(),confirmation=challenge(reviewed),residual_effects_reviewed=True,residual_effects_disposition='REVIEWED_NO_KNOWN_UNRESOLVED_EFFECTS')
    @classmethod
    def _diagnostics(cls, store, run):
        projection = cls._projection(store, run)
        if 'general' not in projection.get('snapshot', {}) or projection.get('check'):
            return operations.diagnostic_summary(projection)
        from .general_assurance import inconclusive_cli_check
        try:
            check = inconclusive_cli_check(store, projection['run'])
        except (ContractError, KeyError, TypeError, ValueError):
            return operations.diagnostic_summary(projection, general_unreconciled=True)
        return operations.diagnostic_summary(projection, general_check=check)
    def diagnostics(self,run):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN')
            return self._diagnostics(s,run)
    def provenance(self,run):
        p=self.projection(run);t=p.get('trial')
        return operations.provenance(t['plan']['workspace'] if t else None)
    def export_diagnostics(self,run):
        report=self.diagnostics(run);root=self.path.parent/'diagnostic-exports'
        root.mkdir(mode=0o700,exist_ok=True)
        if root.is_symlink():raise ContractError('Unexpected diagnostics export directory symlink')
        path=root/(new_id('DIAG')+'.json')
        from .contracts import encode
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as out:
            out.write(encode(report));out.flush();os.fsync(out.fileno())
        return str(path)
    def approve_and_execute(self,kind,review,*,cancelled,live=None):
        """Called ONLY from a deliberate approval control, never from typed prose."""
        with Store(self.path) as s:
            service=trial if kind=='trial' else cv if kind=='check' else None
            if service is None:raise ContractError('Unsupported review type')
            current=service.inspect(s,review['id'])
            if current['plan_ref']!=review['plan_ref'] or current['generation']!=review['generation'] or current['state']!=review['state']:
                raise ContractError('Reviewed plan changed; reopen the current review')
            if kind=='trial':write_probe.assert_trial_eligible(s,current['id'])
            if cancelled():raise ContractError('Cancelled before authorization')
            if current['state']=='PREPARED':
                extra={}
                if kind=='trial' and review.get('activity_review') is not None:
                    extra={'activity_review':review['activity_review'],'activity_confirmation':review.get('activity_confirmation')}
                current=service.authorize(s,review['id'],LocalBoundary(),reviewed_plan_ref=review['plan_ref'],confirmation=service.challenge(review),**extra)
            elif current['state']!='AUTHORIZED':raise ContractError('Plan is not awaiting execution')
            if cancelled():raise ContractError('Cancelled after authorization; explicit launch or discard required')
            if kind=='trial':return trial.launch(s,current['id'],LocalBoundary(),cancelled=cancelled,live=live)
            return cv.run(s,current['id'],LocalBoundary(),cancelled=cancelled,progress=live)
    def discard(self,kind,review):
        with Store(self.path) as s:
            service=trial if kind=='trial' else cv if kind=='check' else None
            if service is None:raise ContractError('Unsupported review type')
            current=service.inspect(s,review['id'])
            if current['plan_ref']!=review['plan_ref'] or current['generation']!=review['generation'] or current['state']!=review['state']:
                raise ContractError('Reviewed plan changed; reopen it before discarding')
            return service.discard(s,review['id'],LocalBoundary())
    def recover(self,check):
        with Store(self.path) as s:return cv.recover_promotion(s,check['id'],LocalBoundary())
    def source(self,run):
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN')
            return self._source(s,run)
    def _source(self,s,run):
        snap=s.snapshot(run)
        if 'general' in snap:
            _,m=gc.manifest(s,run)
            return '\n\n'.join(d['path']+'\n'+s.artifact(d['source_ref'],'source').decode() for d in m['documents'])
        return s.artifact(snap['source_ref'],'source').decode()
    def report(self,run):
        with Store(self.path) as s:
            snap=s.snapshot(run); b=LocalBoundary()
            return s.submit(s.proposal(run,'request_report',{'subject_ref':snap['baseline_ref']},b),b)
    def preview_report(self,run):
        # Read-only presentation; explicit legacy report recording still retains
        # its historical generation semantics. Scoped evidence is separate.
        with Store.open_readonly(self.path) as s:
            s.db.execute('BEGIN')
            return self._preview_report(s,run)
    def _preview_report(self,s,run):
        snap=s.snapshot(run);report=s._report(snap);checks=cv.checks(s,run)
        if checks:
            check=cv.inspect(s,checks[0]['id']);result=check.get('result') or {}
            report['scoped_diagnostic']={'check_id':check['id'],'state':check['state'],
                'candidate_commit':result.get('candidate_commit'),
                'qualification_scope':result.get('qualification_scope','pinned candidate scenarios only'),
                'production_acceptance':'NOT_EVALUATED'}
        return report
    def doctor(self):
        return {k:shutil.which(k) for k in ('uv','git','codex')} | {'python':sys.version.split()[0],'platform':sys.platform}
    def app_server_probe(self):
        raise ContractError('App Server disabled pending independent live runtime qualification; Exec remains the implementation backend')
    def runtime_diagnostics(self):
        with Store.open_readonly(self.path) as s:
            return runtime_journal.list_probes(s)
