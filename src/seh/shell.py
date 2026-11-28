"""Temporary development composer; the specified Textual TUI remains pending."""
import os
from pathlib import Path
import sys
import subprocess
import unicodedata
import threading
from prompt_toolkit import PromptSession
from prompt_toolkit.completion import Completer, Completion, PathCompleter
from prompt_toolkit.document import Document
from prompt_toolkit.formatted_text import FormattedText
from .contracts import ContractError, LocalBoundary, data, decode, digest, encode
from .context import preview
from .store import SCHEMA_VERSION, StateBindingInvalid, StateSchemaMismatch, Store, new_id, MAX_SOURCE
from .presentation import invalid_state_binding_lines, schema_mismatch_lines
from .fixture_lab import doctor
from .lab_service import run_lab, latest_lab, pending_labs
from . import trial, candidate_verification as cv, campaigns, general_compilation as gc, semantic_analysis as sa
from . import execution_plan as ep, parallel_lab as pl, general_verification as gv, implementation_batch as ib

COMMANDS={
 '/parallel-plan':'Propose compatible pairs for a candidate execution plan',
 '/implement-batch':'Prepare a disposable implementation wave from a selected seed directory',
 '/batch-plan':'Inspect the exact prepared implementation wave',
 '/batch-approve':'Approve the exact disposable wave',
 '/batch-start':'Launch authorized concurrent Codex workers',
 '/batch-status':'Inspect implementation workers and integrated candidate',
 '/batch-stop':'Cancel owned implementation wave',
 '/batch-discard':'Discard unlaunched implementation wave',
 '/batch-export':'Export the unverified Git candidate bundle to a new file',
 '/batch-verify':'Prepare separate CLI verification of the exact integrated candidate',

 '/example':'Open the bundled dry-run specification candidate',
 '/import':'Select a local Markdown document or directory',
 '/spec-set':'Import a Markdown file or directory as a general specification collection',
 '/structure':'Inspect source manifest, original spans and Markdown structural hints',
 '/review-template':'Display a review envelope with every source span accounted for',
 '/export-review':'Save the candidate review envelope to a new local JSON file',
 '/load-review':'Import a manually reviewed SIR/VIR candidate JSON file',
 '/ack-review':'Acknowledge the exact candidate review; not baseline approval',
 '/compare-review':'Compare the two most recent candidate review versions',
 '/analyze':'Prepare two independent semantic extraction sessions',
 '/audit':'Prepare an independent counterexample audit of the selected candidate',
 '/semantic-plan':'Inspect the exact prepared semantic analysis contract',
 '/semantic-approve':'Authorize this exact candidate analysis plan',
 '/semantic-start':'Launch the authorized analysis sessions',
 '/semantic-status':'Inspect durable analysis and individual pass status',
 '/semantic-results':'Inspect analysis results and reconciliation differences',
 '/semantic-stop':'Cancel the owned semantic analysis job',
 '/semantic-discard':'Discard unlaunched semantic analysis',
 '/select-review-a':'Select pass A as a new candidate review, not approval',
 '/select-review-b':'Select pass B as a new candidate review, not approval',
 '/general-readiness':'Reconcile exact captured workers, claims and scoped evidence; no dispatch',
 '/compare-reference':'Compare an explicitly selected reference review with the current candidate; no approval',
 '/inspect':'Inspect bounded recorded artifacts: /inspect KIND [FILE] [PAGE]',
 '/context-full':'Inspect the full non-dispatchable general context packet',
 '/plan':'Compile and record a candidate execution plan from the current review',
 '/execution-plan':'Inspect the latest plan, prerequisites and integration claims',
 '/unit-context':'Inspect exact context for a selected unit',
 '/parallel-lab':'Run the built-in two-worker Git integration diagnostic',
 '/parallel-results':'Inspect the latest diagnostic and integrated verification results',
 '/check-cli':'Select reviewed CLI observation contract and standalone candidate',
 '/semantic-module-evidence':'Inspect private exact semantic evidence (no execution)',
 '/semantic-module-review PATH':'Review selected semantic note and explicitly record a scoped decision',
 '/semantic-module-status':'Inspect categorical semantic decision status',
 '/semantic-module-revoke':'Review and explicitly revoke a semantic decision',
 '/diagnose-module':'Prepare pinned construction-fixture module observations; no execution',
 '/check-cli-plan':'Inspect exact selected candidate and reviewed assertion plan',
 '/check-cli-approve':'Authorize exact native diagnostic plan',
 '/check-cli-start':'Run bounded parallel scenario verification',
 '/check-cli-status':'Inspect diagnostic and individual worker states',
 '/check-cli-stop':'Cancel owned scenario verification',
 '/check-cli-discard':'Discard unlaunched diagnostic',
 '/sessions':'Browse persisted specification sessions',
 '/open':'Open a persisted session',
 '/status':'Inspect current state and blockers',
 '/source':'Read the original specification',
 '/requirements':'Inspect the candidate obligation inventory',
 '/context':'Build a non-dispatchable candidate context preview',
 '/review':'Inspect semantic and oracle review status',
 '/request-review':'Record a request for review, not an approval',
 '/report':'Create a revision-bound incomplete report',
 '/events':'Inspect the durable event journal',
 '/start':'Explain production execution blockers',
 '/next':'Show the next available qualification action without dispatch',
 '/repair':'Prepare a new trial from the latest rejected campaign and recorded failures',
 '/doctor':'Check local tool presence (not authorization)',
 '/prepare-trial':'Prepare disposable Codex trial using configured permissions',
 '/prepare-native-trial':'Prepare disposable Codex trial requesting native full access',
 '/prepare-workspace-trial':'Prepare disposable Codex trial requesting workspace-write',
 '/trial-plan':'Inspect exact trial context, capability, scope and review challenge',
 '/trial-approve':'Explicitly authorize the exact reviewed disposable trial',
 '/trial-start':'Start one authorized qualification trial (not production)',
 '/trial-status':'Inspect durable trial lifecycle and telemetry counts',
 '/trial-stop':'Request cancellation of trial owned by this composer',
 '/trial-discard':'Discard unlaunched trial authorization',
 '/trial-result':'Inspect captured candidate identity and execution observations',
 '/verify':'Prepare verification of the latest captured candidate',
 '/verify-plan':'Inspect exact candidate code, scenario and verification policy',
 '/verify-approve':'Authorize execution of reviewed candidate code',
 '/verify-start':'Run one authorized disposable verification campaign',
 '/verify-status':'Inspect candidate verification state',
 '/verify-stop':'Cancel the owned verification campaign',
 '/verify-evidence':'Inspect collected observations and diagnostic decision',
 '/verify-discard':'Discard unlaunched verification',
 '/verify-recover':'Reconcile an interrupted promotion without replay',
 '/lab':'Run the bundled disposable Git and verification experiment',
 '/lab-results':'Inspect the most recent stored fixture results',
 '/lab-evidence':'Display recorded observations and revision identities',
 '/help':'Explore available actions',
 '/exit':'Close this composer; retain local state',
}

def safe(value):
    # Never render source-provided terminal escape/control or bidi formatting characters.
    return ''.join(c if c in '\n\t' or not unicodedata.category(c).startswith('C')
                   else f'\\u{ord(c):04x}' for c in str(value))

class Palette(Completer):
    def __init__(self, store): self.store=store
    def get_completions(self, document, complete_event):
        text=document.text_before_cursor
        if text.startswith('/') and ' ' not in text:
            for k,v in COMMANDS.items():
                if k.startswith(text): yield Completion(k,start_position=-len(text),display_meta=v)
        elif text.startswith('/open '):
            part=text[6:]
            for r in self.store.runs():
                if r['id'].startswith(part): yield Completion(r['id'],start_position=-len(part),display_meta='Saved session')
        elif any(text.startswith(c+' ') for c in ('/import','/spec-set','/export-review','/load-review')) or '@' in text:
            part=text.split(' ',1)[1] if any(text.startswith(c+' ') for c in ('/import','/spec-set','/export-review','/load-review')) else text.rsplit('@',1)[1]
            for c in PathCompleter(expanduser=True).get_completions(Document(part),complete_event):
                yield c

class Shell:
    def __init__(self,store,confirm=None):
        self.store=store
        self.confirm=confirm
        self.worker=None; self.cancel=None; self.worker_id=None; self.worker_error=None; self.worker_kind=None
        rs=store.runs(); self.run=rs[0]['id'] if rs else None
    def show(self, value): print(safe(value),flush=True)
    def show_batch_plan(self, rec):
        mask=rec['plan'].get('worker_umask')
        if mask=='0077':
            self.show('Worker file-creation mask: 0077 (new files are private by default).')
            self.show('The worker may change permissions; candidate capture checks them separately.')
        else:self.show('Worker file-creation mask: unavailable or unsupported; inspect the exact plan.')
        self.show(encode(rec['plan']).decode())
    def status(self):
        if self.run is None:
            self.show('No session. Use /example or /import, or type: implement @path/to/spec.md'); return
        s=self.store.snapshot(self.run)
        self.show(f"Session: {s['run_ref']} | generation {s['generation']}\nState: {s['state']}\nSemantic status: {s['semantic_status']}\nSource: {s['source_bytes']} bytes, {s.get('general',{}).get('span_count',len(s['spans']))} exact spans\nAcceptance: NOT_EVALUATED")
        if 'general' in s:
            g=s['general']; self.show(f"General collection: {g['document_count']} documents; manifest {g['manifest_ref']['sha256']}")
            for path in g['excluded_non_markdown']: self.show('Excluded asset (review required): '+path)
            if g.get('semantic_analysis'): self.show('Latest semantic analysis: '+encode(g['semantic_analysis']).decode())
            if g.get('execution_plan'): self.show('Latest execution plan: '+encode(g['execution_plan']).decode())
        check=gv.latest(self.store,self.run)
        if check:self.show('General CLI diagnostic: '+check['state']+' | '+check['id'])
        lab=pl.latest(self.store,self.run)
        if lab:self.show('Parallel diagnostic: '+lab['state']+' | '+lab['id'])
        for b in s['blockers']: self.show('Blocker: '+b)
        for lab in pending_labs(self.store,self.run): self.show('Uncertain prior lab: '+lab)
        for tr in trial.trials(self.store,self.run)[:1]: self.show(f"Latest qualification trial: {tr['id']} | {tr['state']}")
        for check in cv.checks(self.store,self.run)[:1]: self.show(f"Latest candidate verification: {check['id']} | {check['state']} | scoped diagnostic only")
    def latest_trial(self):
        rows=trial.trials(self.store,self.run)
        if not rows: raise ContractError('No trial. Select /prepare-trial first.')
        return trial.inspect(self.store,rows[0]['id'])
    def show_trial_plan(self,record):
        p=record['plan']
        self.show('EXPERIMENTAL DISPOSABLE TRIAL — not production implementation or acceptance.')
        self.show('Exact plan SHA-256: '+record['plan_ref']['sha256'])
        self.show('Workspace: '+p['workspace']+'\nBaseline commit: '+p['base_commit'])
        self.show('Backend: '+encode(p['backend']).decode())
        self.show('Runtime: '+encode(p['runtime']).decode())
        self.show('Policy: '+encode(p['trial_policy']).decode())
        self.show('IMPORTANT: Native access is not contained. Review your installed backend, credentials, MCP configuration and permissions. No arbitrary user repository is selected. Agent actions may still affect accessible host resources. This can consume Codex usage.')
        self.show(p['prompt'])
        self.show('Select /trial-approve to confirm this exact plan, or /trial-discard.')
    def show_trial_result(self,record):
        self.show(f"Trial: {record['id']} | {record['state']} | qualification: NOT_QUALIFIED\nProduction acceptance: NOT_EVALUATED")
        if record['result']:
            result=record['result']; candidate=result.get('candidate')
            summary={k:v for k,v in result.items() if k!='candidate'}
            self.show(encode(summary).decode())
            if candidate:
                self.show('Captured candidate: '+candidate['snapshot_sha256']+' (workspace bytes, not verified commit)')
                for item in candidate['files']:
                    self.show(f"{item['path']} | {item['size']} bytes | {item['sha256']}")
                self.show('Capture alone does not execute or promote code. Select /verify for a separate scoped verification. Production acceptance remains NOT_EVALUATED.')
    def next_action(self):
        if self.run is None:return 'Open a specification with /example or /import.'
        from .admission import active as execution_inventory
        blocking=execution_inventory(self.store)
        if blocking:
            x=blocking[0]
            return x['kind']+' '+x['state']+'; inspect persisted execution history. No new dispatch or automatic replay.'
        snap=self.store.snapshot(self.run)
        if 'general' in snap:
            batch=ib.latest(self.store,self.run)
            if batch and batch['state'] in ('PREPARED','AUTHORIZED','RUNNING','UNCERTAIN'):
                return {'PREPARED':'Inspect /batch-plan, then /batch-approve.', 'AUTHORIZED':'Select /batch-start to launch the approved wave.', 'RUNNING':'Inspect /batch-status or /batch-stop.', 'UNCERTAIN':'Implementation wave uncertain; inspect /batch-status. No replay.'}[batch['state']]
            check=gv.latest(self.store,self.run)
            if check and check['state'] in ('PREPARED','AUTHORIZED','RUNNING','UNCERTAIN'):
                return {'PREPARED':'Inspect /check-cli-plan, then /check-cli-approve.', 'AUTHORIZED':'Select /check-cli-start to run the approved scenarios.', 'RUNNING':'Inspect /check-cli-status or cancel with /check-cli-stop.', 'UNCERTAIN':'CLI diagnostic uncertain; inspect /check-cli-status. No automatic replay.'}[check['state']]
            r=snap['general']['review']
            a_job=snap['general'].get('semantic_analysis')
            if a_job and a_job['state'] in ('RUNNING','UNCERTAIN'):return 'Semantic analysis '+a_job['state']+'; inspect /semantic-status. No automatic replay.'
            if a_job and a_job['state']=='PREPARED':return 'Inspect /semantic-plan and select /semantic-approve.'
            if a_job and a_job['state']=='AUTHORIZED':return 'Select /semantic-start to launch the reviewed analysis.'
            if r is None:
                if a_job and a_job['state']=='COLLECTED' and a_job['kind']=='extraction':return 'Inspect /semantic-results; select /select-review-a or /select-review-b for a candidate, or submit an edited reconciliation. Then /audit.'
                return 'Select /analyze to prepare independent extraction, or /export-review and /load-review for manual review.'
            a=r['assessment']
            if a['unreviewed_spans'] or a['obligations_without_claims'] or not a['obligation_count']:return 'Candidate inventory incomplete; inspect /review, revise the exported review and reload it.'
            if not (a_job and a_job['audit_applies_to_current_candidate']):return 'Inspect /review and /semantic-results; run /analyze if extraction is missing, then /audit to challenge the exact candidate.'
            if a_job['audit_finding_count']:return 'Inspect /semantic-results; revise and reload the candidate as needed, then repeat the audit. Findings remain unadjudicated.'
            if not r['acknowledgement_ref']:return 'Inspect /review; /ack-review records exact operator acknowledgement only.'
            p=snap['general'].get('execution_plan')
            if not p or not p['current']:return 'Candidate review acknowledged, not semantically approved. Select /plan to preview execution units. General execution remains blocked.'
            if batch and batch['state']=='CAPTURED':
                return 'Inspect /batch-status to check the saved capture and /general-readiness to review the evidence.'
            return 'Inspect /execution-plan or /unit-context. /parallel-plan proposes compatibility; /implement-batch prepares a disposable wave; /batch-verify can check a captured standalone CLI. Production implementation remains blocked.'
        if snap['contract'] is None:return 'Source is unreviewed. Reimport with /spec-set to prepare a general review envelope.'
        active_checks=self.store.db.execute("SELECT id,state FROM candidate_checks WHERE state IN ('RUNNING','PROMOTION_INTENT','UNCERTAIN')").fetchall()
        if active_checks:
            row=active_checks[0]
            return 'Verification '+row['state']+'; inspect /verify-status. No automatic replay; /verify-recover for a durable promotion intent.'
        active_trials=self.store.db.execute("SELECT id,state FROM trials WHERE state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN')").fetchall()
        if active_trials:return 'Agent trial '+active_trials[0]['state']+'; inspect /trial-status. No new dispatch.'
        if any(pending_labs(self.store,r['id']) for r in self.store.runs()):return 'Uncertain prior fixture lab; resolve before further execution.'
        ts=trial.trials(self.store,self.run)
        if not ts:return 'Select /prepare-trial to review a disposable multi-scenario trial.'
        t=ts[0]
        if t['state']=='PREPARED':return 'Review /trial-plan and select /trial-approve.'
        if t['state']=='AUTHORIZED':return 'Select /trial-start to dispatch the authorized trial.'
        if t['state']=='CAPTURED':
            rows=[c for c in cv.checks(self.store,self.run) if c['trial_id']==t['id']]
            if not rows:return 'Select /verify to prepare independent verification of captured code.'
            c=cv.inspect(self.store,rows[0]['id']);state=c['state']
            if state=='PREPARED':return 'Review /verify-plan and select /verify-approve.'
            if state=='AUTHORIZED':return 'Select /verify-start to execute the authorized verification campaign.'
            if state=='REJECTED' and 'campaign' in c['plan'] and len(ts)<trial.LIMIT:return 'Inspect /verify-evidence; /repair prepares a fresh reviewed trial from the observed failures.'
            if state=='SUPPORTED':return 'Scoped diagnostic supported. Inspect /verify-evidence or /report; production conformance is not established.'
            return 'Verification '+state+'; inspect /verify-evidence. No automatic retry or completion.'
        return 'Trial '+t['state']+'; inspect /trial-result. '+('Preparation budget exhausted.' if len(ts)>=trial.LIMIT else 'A new trial requires explicit review.')

    def start_trial(self,record):
        if self.confirm is None: raise ContractError('Interactive local terminal required for live trial')
        if record['state']!='AUTHORIZED': raise ContractError('Review and authorize exact plan first')
        if self.worker and self.worker.is_alive(): raise ContractError('This composer already owns an active trial')
        self.worker_id=record['id']; self.cancel=threading.Event(); self.worker_error=None; self.worker_kind='trial'
        tid=self.worker_id; cancel=self.cancel; path=self.store.path
        def work():
            try:
                with Store(path) as connection:
                    trial.launch(connection,tid,LocalBoundary(),cancelled=cancel.is_set)
            except Exception as e:
                self.worker_error=type(e).__name__+': '+str(e)
        self.worker=threading.Thread(target=work,name='seh-qualification-trial',daemon=False)
        self.worker.start()
        self.show('Trial dispatch requested. Use /trial-status to inspect, /trial-stop to cancel. No production acceptance.')
    def latest_check(self):
        rows=cv.checks(self.store,self.run)
        if not rows: raise ContractError('No candidate verification. Select /verify first.')
        return cv.inspect(self.store,rows[0]['id'])
    def show_check_plan(self,record):
        p=record['plan']
        self.show('EXPERIMENTAL NATIVE CANDIDATE VERIFICATION — '+('multi-scenario campaign' if 'campaign' in p else 'single fixed scenario')+', not production acceptance.')
        self.show('Exact verification plan SHA-256: '+record['plan_ref']['sha256'])
        self.show('Captured snapshot: '+p['candidate_snapshot_sha256']+'\nMaterialized commit: '+p['candidate_commit'])
        self.show('Repository: '+p['root']+'\nScenario: '+encode(p['scenario']).decode())
        if 'campaign' in p:self.show('All mandatory scenarios and oracles: '+encode(p['campaign']).decode())
        self.show('Oracles: '+encode(p['oracles']).decode()+'\nPolicy: '+encode(p['verification_policy']).decode())
        self.show('Runtime: '+encode(p['runtime']).decode())
        self.show('WARNING: Authorizing this executes the exact captured Python code with your ordinary OS-user access. No sandbox or containment; code can affect accessible files, processes, credentials and network. Review every byte. A disposable workspace is not a security boundary.')
        self.show('--- Exact candidate tool.py (SHA-256 '+p['code_sha256']+') ---')
        self.show(bytes.fromhex(p['code_hex']).decode('utf-8','backslashreplace'))
        self.show('--- End candidate ---')
        self.show('Select /verify-approve to authorize this candidate and its reviewed scenarios, or /verify-discard.')
    def start_check(self,record):
        if self.confirm is None: raise ContractError('Interactive local terminal required for candidate verification')
        if record['state']!='AUTHORIZED': raise ContractError('Review and authorize candidate verification first')
        if self.worker and self.worker.is_alive(): raise ContractError('This composer already owns an active operation')
        self.worker_id=record['id']; self.cancel=threading.Event(); self.worker_error=None; self.worker_kind='check'
        cid=self.worker_id; cancel=self.cancel; path=self.store.path
        def work():
            try:
                with Store(path) as connection:cv.run(connection,cid,LocalBoundary(),cancelled=cancel.is_set)
            except Exception as e:self.worker_error=type(e).__name__+': '+str(e)
        self.worker=threading.Thread(target=work,name='seh-candidate-check',daemon=False); self.worker.start()
        self.show('Verification dispatched. Use /verify-status or /verify-stop. Production acceptance remains NOT_EVALUATED.')
    def latest_semantic(self):
        rows=sa.jobs(self.store,self.run)
        if not rows:raise ContractError('No semantic job; select /analyze first')
        return sa.inspect(self.store,rows[0]['id'])
    def show_semantic_plan(self,rec):
        self.show('CANDIDATE ANALYSIS ONLY — source will be sent to configured Codex. Native permissions are inherited; disposable directories are not containment. Usage may be consumed. Do not import secrets.')
        self.show(encode(rec['plan']).decode())
        self.show('Exact plan SHA-256: '+rec['plan_ref']['sha256'])
    def start_semantic(self,rec):
        if self.confirm is None:raise ContractError('Interactive local terminal required for analysis')
        if rec['state']!='AUTHORIZED':raise ContractError('Review and authorize exact semantic plan first')
        if self.worker and self.worker.is_alive():raise ContractError('This composer owns an active operation')
        self.worker_id=rec['id'];self.worker_kind='semantic';self.cancel=threading.Event();self.worker_error=None
        path=self.store.path;jid=rec['id'];cancel=self.cancel
        def work():
            try:
                with Store(path) as connection:sa.launch(connection,jid,LocalBoundary(),cancelled=cancel.is_set)
            except Exception as e:self.worker_error=type(e).__name__+': '+str(e)
        self.worker=threading.Thread(target=work,name='seh-semantic',daemon=False);self.worker.start()
        self.show('Semantic analysis dispatched. /semantic-status or /semantic-stop. No implementation authorized.')
    def show_general_check(self,rec):
        self.show('NATIVE CLI DIAGNOSTIC — not production acceptance. Exact standalone Python source will execute with your OS-user access. Review every byte, oracle and argument. No containment; concurrent scenarios must not share external resources.')
        self.show(encode(rec['plan']).decode())
        from . import module_diagnostic as md
        if md.enabled(rec['plan']):
            self.show('PINNED CONSTRUCTION FIXTURES ONLY. Review all executable bytes and residual effects; no semantic acceptance.')
            seen=set()
            for rows in rec['plan']['diagnostic']['steps'].values():
                for x in rows:
                    key=(x['role'],digest(encode(x['snapshot'])))
                    if key in seen:continue
                    seen.add(key);self.show('--- '+x['role']+' | snapshot '+key[1]+' ---')
                    for name,raw in sorted(x['snapshot'].items()):self.show(name+'\n'+bytes.fromhex(raw).decode('utf-8'))
            for ref in rec['plan']['diagnostic']['source_refs']:
                self.show('--- Exact specification '+ref['sha256']+' ---')
                self.show(self.store.artifact(ref,'source').decode('utf-8'))
        self.show('--- Exact selected candidate ---')
        self.show(self.store.artifact(rec['plan']['candidate_ref'],'general_cli_candidate').decode('utf-8'))
        self.show('--- End candidate ---')
        self.show('Exact plan challenge: '+gv.challenge(rec))
    def start_general_check(self,rec):
        if self.confirm is None:raise ContractError('Interactive local terminal required for native verification')
        if rec['state']!='AUTHORIZED':raise ContractError('Review and authorize exact diagnostic first')
        if self.worker and self.worker.is_alive():raise ContractError('This composer owns an active operation')
        self.worker_id=rec['id'];self.worker_kind='general-check';self.cancel=threading.Event();self.worker_error=None
        path=self.store.path;jid=rec['id'];cancel=self.cancel
        def work():
            try:
                with Store(path) as connection:gv.run(connection,jid,LocalBoundary(),cancelled=cancel.is_set)
            except Exception as e:self.worker_error=type(e).__name__+': '+str(e)
        self.worker=threading.Thread(target=work,name='seh-general-check',daemon=False);self.worker.start()
        self.show('General CLI diagnostic started; inspect /check-cli-status. Production acceptance remains NOT_EVALUATED.')
    def close(self):
        if self.worker and self.worker.is_alive():
            if self.worker_kind=='parallel-lab':self.show('Waiting for bounded built-in diagnostic operations before exit.')
            else:
                self.show('Requesting cancellation of owned operation before exit. Waiting for bounded process supervision.')
                self.cancel.set()
            self.worker.join()
        if self.worker_error: self.show('Worker: '+self.worker_error)
    def import_raw(self,raw,channel='selected_action'):
        receipt=self.store.import_source(raw,expected_sha256=digest(raw),command_id=new_id('CMD'),boundary=LocalBoundary(channel=channel))
        self.run=receipt['run_ref']; self.status()
    def dispatch(self,text):
        text=text.strip()
        if not text: return True
        lower=text.lower()
        if lower in ('/exit','exit','quit'): return False
        if lower in ('/help','help','/'):
            for k,v in COMMANDS.items(): self.show(f'{k:18} {v}')
            return True
        if lower=='/example': self.import_raw(data('specification.md')); return True
        if lower.startswith(('/import ','/spec-set ','implement @')):
            explicit_set=lower.startswith('/spec-set ')
            plain=not lower.startswith('implement @'); name=text.split(' ',1)[1]
            path=Path(name.strip().removeprefix('@')).expanduser()
            channel='selected_action' if plain else 'natural_language_proposal'
            docs,excluded=gc.read_selection(path)
            if not explicit_set and path.is_file() and next(iter(docs.values()))==data('specification.md'):
                self.import_raw(next(iter(docs.values())),channel); return True
            receipt=gc.import_documents(self.store,docs,excluded=excluded,command_id=new_id('CMD'),boundary=LocalBoundary(channel=channel))
            self.run=receipt['run_ref'];self.status();return True
        if lower=='/sessions':
            for r in self.store.runs(): self.show(f"{r['id']}  {r['state']}  {r['created']}")
            return True
        if lower.startswith('/open '):
            selected=text[6:].strip(); self.store.snapshot(selected); self.run=selected; self.status(); return True
        if lower in ('/status','status','show status','what remains?','what remains'):
            self.status(); return True
        if lower in ('/next','next','what next?','what next'):
            self.show(self.next_action());return True
        if lower=='/doctor':
            self.show(doctor()); return True
        if self.run is None: self.show('Open a session first with /example or /import.'); return True
        s=self.store.snapshot(self.run)
        if lower=='/parallel-plan':
            if self.confirm is None:raise ContractError('Interactive local terminal required')
            plan=ep.build(self.store,self.run);units=plan['units']
            self.show('Candidate units (no readiness authorization). Declare only pairs with established independence or coordination. Unknown pairs run sequentially.')
            for i,u in enumerate(units,1):self.show(f"{i}. {u['id']} | {', '.join(u['obligation_ids'])}")
            pair_text=self.confirm('Compatible pairs by number (e.g. 1-2,2-3; blank for none): ').strip()
            pairs=[]
            try:
                for pair in pair_text.split(',') if pair_text else []:
                    a,b=map(int,pair.split('-'))
                    if not 1<=a<=len(units) or not 1<=b<=len(units):raise ValueError()
                    pairs.append([units[a-1]['id'],units[b-1]['id']])
            except ValueError as e:raise ContractError('Enter numbered pairs from the displayed list') from e
            ep.record(self.store,self.run,LocalBoundary(),expected_generation=s['generation'],command_id=new_id('CMD'),compatible_pairs=pairs)
            self.show(encode(ep.latest(self.store,self.run)).decode());return True
        if lower=='/implement-batch':
            if self.confirm is None:raise ContractError('Interactive local terminal required')
            self.show('Disposable native diagnostic only. Select a directory containing only flat UTF-8 .py/.md/.txt/.json files, not a real repository. Source and candidate bytes are stored locally. Configured Codex permissions inherited.')
            path=self.confirm('Seed directory (blank to cancel): ').strip()
            if not path:return True
            rec=ib.prepare(self.store,self.run,ib.read_seed(path),LocalBoundary());self.show_batch_plan(rec);self.show('Exact plan challenge: '+ib.challenge(rec));return True
        if lower in ('/batch-plan','/batch-status','/batch-approve','/batch-start','/batch-stop','/batch-discard','/batch-verify','/batch-export'):
            rec=ib.latest(self.store,self.run)
            if not rec:raise ContractError('Select /implement-batch first')
            if lower=='/batch-plan':self.show_batch_plan(rec);self.show('Exact plan challenge: '+ib.challenge(rec))
            elif lower=='/batch-status':
                self.show('Recorded implementation wave: '+rec['state'])
                if rec['state']=='CAPTURED':
                    from .general_assurance import reconcile_batch
                    try:
                        reconcile_batch(self.store, rec)
                    except (ContractError, KeyError, TypeError, ValueError):
                        self.show('Saved capture evidence could not be confirmed.')
                    else:
                        self.show('Saved capture evidence reconciled.')
                        self.show('For an eligible standalone CLI, /batch-verify opens a separate review.')
                    self.show('Open /general-readiness to review current project and verification evidence.')
                for worker in rec['workers']:
                    if worker['result_ref']:
                        result=decode(self.store.artifact(worker['result_ref'],'implementation_worker_result'))
                        if isinstance(result.get('capture_error'),str):
                            self.show('Worker '+worker['unit_id']+' capture: '+encode(result['capture_error']).decode())
                self.show(encode({k:v for k,v in rec.items() if k!='plan'}).decode())
                if self.worker_error:self.show('Worker: '+self.worker_error)
            elif lower=='/batch-approve':
                if self.confirm is None:raise ContractError('Interactive local terminal required')
                self.show('Native host access possible; source sent to Codex. No containment, production dispatch or promotion.')
                self.show_batch_plan(rec);expected=ib.challenge(rec)
                if self.confirm(f'Type {expected} to approve this disposable wave, or cancel: ')!=expected:self.show('Authorization cancelled.');return True
                ib.authorize(self.store,rec['id'],LocalBoundary(),reviewed_plan_ref=rec['plan_ref'],confirmation=expected);self.show('Batch authorized. Select /batch-start.')
            elif lower=='/batch-start':
                if self.confirm is None or rec['state']!='AUTHORIZED':raise ContractError('Interactive authorized batch required')
                if self.worker and self.worker.is_alive():raise ContractError('This composer owns an active operation')
                self.worker_id=rec['id'];self.worker_kind='implementation-batch';self.cancel=threading.Event();self.worker_error=None
                path=self.store.path;bid=rec['id'];cancel=self.cancel
                def work():
                    try:
                        with Store(path) as connection:ib.run(connection,bid,LocalBoundary(),cancelled=cancel.is_set)
                    except Exception as e:self.worker_error=type(e).__name__+': '+str(e)
                self.worker=threading.Thread(target=work,name='seh-implementation-batch',daemon=False);self.worker.start()
                self.show('Implementation wave started; inspect /batch-status. No candidate promotion authorized.')
            elif lower=='/batch-stop':
                if self.worker_kind!='implementation-batch' or self.worker_id!=rec['id'] or not self.worker or not self.worker.is_alive():raise ContractError('No owned active batch; cannot signal persisted processes')
                self.cancel.set();self.show('Cancellation requested.')
            elif lower=='/batch-export':
                if self.confirm is None:raise ContractError('Interactive local terminal required')
                path=self.confirm('New Git bundle path (blank to cancel): ').strip()
                if path:self.show('Unverified candidate bundle exported; SHA-256 '+ib.export_bundle(self.store,rec['id'],path,LocalBoundary()))
            elif lower=='/batch-discard':ib.discard(self.store,rec['id'],LocalBoundary());self.show('Unlaunched batch discarded.')
            else:
                if self.confirm is None:raise ContractError('Interactive local terminal required')
                code,_=ib.verification_source(self.store,self.run,rec['id'])
                cp=self.confirm('Independently reviewed CLI contract path (blank to cancel): ').strip()
                if not cp:return True
                contract=decode(gv.read_selected(cp,gv.MAX_CONTRACT_BYTES))
                self.show_general_check(gv.prepare(self.store,self.run,contract,code,LocalBoundary(),batch_id=rec['id']))
            return True
        if lower in ('/semantic-module-evidence','/semantic-module-status','/semantic-module-revoke') or lower.startswith('/semantic-module-review '):
            from . import semantic_adjudication as sad
            if lower=='/semantic-module-status':
                with Store.open_readonly(self.store.path) as read:self.show(encode(sad.status(read,self.run)).decode())
                return True
            if lower=='/semantic-module-evidence':
                with Store.open_readonly(self.store.path) as read:
                    check=gv.latest(read,self.run)
                    if not check:raise ContractError('Current completed module diagnostic required')
                    evidence=sad.evidence(read,self.run,check['id'])
                self.show(encode({'evidence':evidence,'sha256':digest(encode(evidence))}).decode())
                for name,item in evidence['sources'].items():self.show('--- specification '+name+' ---');self.show(bytes.fromhex(item['bytes_hex']).decode('utf-8'))
                for name,raw in evidence['candidate_files'].items():self.show('--- candidate '+name+' ---');self.show(bytes.fromhex(raw).decode('utf-8'))
                return True
            if self.confirm is None:raise ContractError('Interactive local terminal required')
            if lower=='/semantic-module-revoke':
                reason=self.confirm('Revocation reason (blank to cancel): ')
                if not reason.strip():return True
                review=sad.prepare_revocation(self.store,self.run,reason);challenge=sad.revocation_challenge(review)
                self.show(encode(review).decode())
                if self.confirm('Type '+challenge+' or cancel: ')!=challenge:return True
                self.show(encode(sad.revoke(self.store,review,LocalBoundary(),confirmation=challenge)).decode());return True
            note=decode(gv.read_selected(text.split(' ',1)[1].strip(),sad.MAX_NOTE))
            check=gv.latest(self.store,self.run)
            if not check:raise ContractError('Current completed module diagnostic required')
            review=sad.prepare(self.store,self.run,check['id'],note);challenge=sad.challenge(review)
            self.show(encode(review).decode())
            if self.confirm('Type '+challenge+' or cancel: ')!=challenge:return True
            self.show(encode(sad.authorize(self.store,review,LocalBoundary(),confirmation=challenge)).decode());return True
        if lower=='/diagnose-module':
            if self.confirm is None:raise ContractError('Interactive local terminal required')
            from . import module_diagnostic as md
            parent=gv.latest(self.store,self.run)
            if not parent:raise ContractError('A completed guarded 0.2 fixture verification is required')
            self.show_general_check(md.prepare(self.store,parent['id'],LocalBoundary()))
            return True
        if lower=='/check-cli':
            if self.confirm is None:raise ContractError('Interactive local terminal required')
            if not gc.latest(self.store,self.run):raise ContractError('Select a candidate semantic review first')
            self.show('Select a separately reviewed cli-observations-0.1 JSON contract and a standalone Python file. Source and observations will be stored locally in plaintext. No code executes during preparation.')
            cp=self.confirm('Reviewed contract path (blank to cancel): ').strip()
            if not cp:return True
            fp=self.confirm('Standalone Python candidate path (blank to cancel): ').strip()
            if not fp:return True
            if Path(fp).suffix.lower()!='.py':raise ContractError('Select a standalone .py file')
            contract=decode(gv.read_selected(cp,gv.MAX_CONTRACT_BYTES));code=gv.read_selected(fp,gv.CODE_LIMIT)
            self.show_general_check(gv.prepare(self.store,self.run,contract,code,LocalBoundary()));return True
        if lower in ('/check-cli-plan','/check-cli-approve','/check-cli-start','/check-cli-status','/check-cli-stop','/check-cli-discard'):
            rec=gv.latest(self.store,self.run)
            if rec is None:raise ContractError('Select /check-cli first')
            if lower=='/check-cli-plan':self.show_general_check(rec)
            elif lower=='/check-cli-status':
                self.show('General CLI diagnostic: '+rec['state']);self.show(encode(rec).decode())
                if self.worker_error:self.show('Worker: '+self.worker_error)
            elif lower=='/check-cli-approve':
                if self.confirm is None:raise ContractError('Interactive local terminal required')
                self.show_general_check(rec)
                entered=self.confirm('Type the exact plan challenge (or cancel): ')
                from . import module_diagnostic as md
                if (entered if md.enabled(rec['plan']) else entered.strip())!=gv.challenge(rec):self.show('Authorization cancelled.');return True
                gv.authorize(self.store,rec['id'],LocalBoundary(),reviewed_plan_ref=rec['plan_ref'],confirmation=gv.challenge(rec));self.show('Exact CLI diagnostic authorized; /check-cli-start to execute.')
            elif lower=='/check-cli-start':self.start_general_check(rec)
            elif lower=='/check-cli-discard':gv.discard(self.store,rec['id'],LocalBoundary());self.show('Unlaunched diagnostic discarded.')
            elif lower=='/check-cli-stop':
                if self.worker_kind!='general-check' or self.worker_id!=rec['id'] or not self.worker or not self.worker.is_alive():raise ContractError('No owned active CLI diagnostic; cannot signal persisted processes')
                self.cancel.set();self.show('Cancellation requested.')
            return True
        if lower=='/plan':
            result=ep.record(self.store,self.run,LocalBoundary(),expected_generation=s['generation'],command_id=new_id('CMD'))
            plan=ep.latest(self.store,self.run);self.show('Candidate execution plan recorded; no dispatch authority.');self.show(encode(plan).decode());return True
        if lower=='/execution-plan':
            rec=ep.latest(self.store,self.run)
            if not rec:raise ContractError('No plan; select /plan first')
            self.show('Current plan' if rec['current'] else 'Historical plan — stale review; select /plan again')
            self.show(encode(rec).decode());return True
        if lower=='/unit-context' or lower.startswith('/unit-context '):
            rec=ep.latest(self.store,self.run)
            if not rec or not rec['current']:raise ContractError('Current plan required')
            ids=[u['id'] for u in rec['plan']['units']]
            if lower=='/unit-context':
                for u in rec['plan']['units']:self.show(u['id']+' | '+', '.join(u['obligation_ids']))
                if self.confirm is None:raise ContractError('Select a listed unit with /unit-context UNIT-ID')
                uid=self.confirm('Select execution unit ID (or cancel): ')
                if uid not in ids:self.show('Unit selection cancelled.');return True
            else:uid=text.split(' ',1)[1]
            self.show(encode(ep.unit_context(self.store,self.run,uid)).decode());return True
        if lower=='/parallel-lab':
            if self.confirm is None:raise ContractError('Interactive local terminal required for diagnostic')
            if self.worker and self.worker.is_alive():raise ContractError('This composer owns an active operation')
            self.show('Built-in native diagnostic: two known worker subprocesses, disposable Git worktrees, fixed independent workflow oracle. No Codex, user repository, or imported source execution.')
            if self.confirm('Run the built-in parallel diagnostic? [y/N] ').strip().lower() not in ('y','yes'):
                self.show('Parallel diagnostic cancelled.');return True
            self.worker_id=self.run;self.worker_kind='parallel-lab';self.cancel=threading.Event();self.worker_error=None
            path=self.store.path;run=self.run
            def work():
                try:
                    with Store(path) as connection:pl.run(connection,run,LocalBoundary())
                except Exception as e:self.worker_error=type(e).__name__+': '+str(e)
            self.worker=threading.Thread(target=work,name='seh-parallel-lab',daemon=False);self.worker.start()
            self.show('Parallel diagnostic started; inspect /parallel-results. Built-in operations are bounded; no live-agent dispatch.');return True
        if lower=='/parallel-results':
            rec=pl.latest(self.store,self.run)
            if rec is None:self.show('No parallel diagnostic result yet.')
            else:
                self.show('Parallel diagnostic: '+rec['state'])
                if rec['result']:
                    for mode,result in rec['result']['results'].items():
                        self.show(mode+': promoted '+', '.join(result['promoted_units'])+' | pending '+', '.join(result['pending_units'])+' | '+result['fixture_outcome'])
                self.show(encode(rec).decode())
            if self.worker_error:self.show('Worker: '+self.worker_error)
            return True
        if lower in ('/analyze','/audit'):
            if self.confirm is None:raise ContractError('Interactive local terminal required to prepare analysis')
            self.show_semantic_plan(sa.prepare(self.store,self.run,LocalBoundary(),kind='audit' if lower=='/audit' else 'extraction'));return True
        if lower=='/semantic-status':
            for j in sa.jobs(self.store,self.run):
                rec=sa.inspect(self.store,j['id']);self.show(f"{j['id']} | {rec['plan']['kind']} | {j['state']}")
                for p in rec['passes']:self.show(f"  {p['lens']}: {p['state']} | PID {p['pid']}")
                if j['state'] in sa.ACTIVE and not (self.worker_kind=='semantic' and self.worker_id==j['id'] and self.worker and self.worker.is_alive()):self.show('Unresolved job; no automatic replay or PID signalling.')
            if self.worker_error:self.show('Worker: '+self.worker_error)
            return True
        if lower=='/semantic-stop':
            if not (self.worker_kind=='semantic' and self.worker and self.worker.is_alive() and self.cancel):raise ContractError('No owned running semantic analysis')
            self.cancel.set();self.show('Cancellation requested; result awaits process observation.');return True
        if lower in ('/semantic-plan','/semantic-approve','/semantic-start','/semantic-results','/semantic-discard'):
            rec=self.latest_semantic()
            if lower=='/semantic-plan':self.show_semantic_plan(rec)
            elif lower=='/semantic-results':
                result=rec['result'] or {};self.show('Analysis: '+rec['state']+' | semantic completeness UNKNOWN')
                if 'comparison' in result:
                    self.show(f"Unresolved comparison differences: {len(result['comparison']['differences'])}")
                    for d in result['comparison']['differences']:
                        self.show('Review '+d['kind']+': '+encode(d).decode())
                elif 'audit' in result:
                    self.show(f"Unadjudicated counterexamples/findings: {len(result['audit']['findings'])}")
                    for f in result['audit']['findings']:self.show(f['kind']+': '+f['witness']+' | '+f['explanation']+' | source '+', '.join(f['span_ids']))
                self.show(encode({'state':rec['state'],'passes':rec['passes'],'result':rec['result'],'summary':sa.summary(self.store,self.run)}).decode())
            elif lower=='/semantic-start':self.start_semantic(rec)
            elif lower=='/semantic-discard':sa.discard(self.store,rec['id'],LocalBoundary());self.show('Unlaunched semantic plan discarded.')
            else:
                if self.confirm is None:raise ContractError('Interactive local terminal required for authorization')
                self.show_semantic_plan(rec);expected=sa.challenge(rec)
                if self.confirm(f'Type {expected} to authorize this analysis only, or cancel: ')!=expected:self.show('Analysis authorization cancelled.');return True
                sa.authorize(self.store,rec['id'],LocalBoundary(),reviewed_plan_ref=rec['plan_ref'],confirmation=expected);self.show('Analysis authorized. Select /semantic-start to dispatch.')
            return True
        if lower in ('/select-review-a','/select-review-b'):
            if self.confirm is None:raise ContractError('Interactive local terminal required for candidate selection')
            rec=sa._latest_extraction(self.store,self.run);lens=lower[-1].upper();p=next(p for p in rec['passes'] if p['lens']==lens)
            self.show(encode({'candidate':p['result']['answer'],'comparison':rec['result']['comparison']}).decode())
            expected='SELECT '+p['result_ref']['sha256']
            if self.confirm(f'Type {expected} to record this candidate, or cancel: ')!=expected:self.show('Candidate selection cancelled.');return True
            result=sa.select_candidate(self.store,self.run,rec['id'],lens,LocalBoundary(),confirmation=expected,expected_generation=s['generation']);self.show(encode(result).decode());return True
        if lower=='/general-readiness':
            from .general_assurance import inspect
            with Store.open_readonly(self.store.path) as read:
                read.db.execute('BEGIN');result=inspect(read,self.run)
            self.show(encode(result).decode());return True
        if lower.startswith('/compare-reference '):
            from .general_assurance import compare_reference
            reference=decode(gv.read_selected(text.split(' ',1)[1].strip(),gc.MAX_REVIEW))
            with Store.open_readonly(self.store.path) as read:
                read.db.execute('BEGIN');result=compare_reference(read,self.run,reference)
            self.show(encode(result).decode());return True
        if lower=='/inspect' or lower.startswith('/inspect '):
            from . import inspectors
            kind,file,page=inspectors.parse(text)
            with Store.open_readonly(self.store.path) as read:
                read.db.execute('BEGIN');result=inspectors.select(read,self.run,kind,file,page)
            self.show('\n'.join(inspectors.render(result)));return True
        if lower=='/structure':
            ref,m=gc.manifest(self.store,self.run);self.show(encode({'manifest_ref':ref,'manifest':m}).decode());return True
        if lower=='/review-template':
            self.show(encode(gc.draft(self.store,self.run)).decode());return True
        if lower.startswith('/export-review '):
            path=Path(text.split(' ',1)[1].strip()).expanduser();r=gc.latest(self.store,self.run)
            pkg=r['package'] if r else gc.draft(self.store,self.run)
            # Exclusive create; never replace a user's existing review.
            import json
            raw=(json.dumps(pkg,ensure_ascii=False,indent=2)+'\n').encode('utf-8')
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'wb') as f:f.write(raw)
            self.show('Review envelope saved: '+str(path));return True
        if lower.startswith('/load-review '):
            path=Path(text.split(' ',1)[1].strip()).expanduser()
            pkg=decode(gc._read_regular(path,gc.MAX_REVIEW))
            r=gc.submit_review(self.store,self.run,pkg,expected_generation=s['generation'],command_id=new_id('CMD'),boundary=LocalBoundary())
            self.show(encode(r).decode());return True
        if lower=='/ack-review':
            if self.confirm is None:raise ContractError('Interactive local terminal required for review acknowledgement')
            r=gc.latest(self.store,self.run)
            if r is None:raise ContractError('No general candidate review')
            self.show(encode(r).decode());self.show('Acknowledgement only; not semantic approval, execution readiness or conformance. Review original source and all decisions.')
            expected=gc.challenge(r);response=self.confirm(f'Type {expected} to acknowledge this exact package, or cancel: ')
            if response!=expected:self.show('Acknowledgement cancelled.');return True
            result=gc.acknowledge(self.store,self.run,package_ref=r['package_ref'],expected_generation=s['generation'],confirmation=response,command_id=new_id('CMD'),boundary=LocalBoundary())
            self.show(encode(result).decode());return True
        if lower=='/compare-review':
            self.show(encode(gc.compare_reviews(self.store,self.run)).decode());return True
        if lower=='/context-full':
            self.show(encode(gc.context_preview(self.store,self.run)).decode());return True
        if lower in ('/prepare-trial','/prepare-native-trial','/prepare-workspace-trial'):
            if self.confirm is None: raise ContractError('Interactive local terminal required to prepare a real backend trial')
            profile={'/prepare-trial':'configured','/prepare-native-trial':'native-full-access','/prepare-workspace-trial':'workspace-write'}[lower]
            self.show_trial_plan(trial.prepare(self.store,self.run,LocalBoundary(),profile,campaign_id=campaigns.MULTI)); return True
        if lower=='/repair':
            if self.confirm is None:raise ContractError('Interactive local terminal required to prepare remediation')
            c=self.latest_check();t=self.latest_trial()
            if c['trial_id']!=t['id']:raise ContractError('Latest trial has no matching rejected campaign')
            self.show_trial_plan(trial.prepare(self.store,self.run,LocalBoundary(),t['plan']['backend']['profile'],campaign_id=campaigns.MULTI,repair_check_id=c['id']));return True
        if lower=='/trial-status':
            for t in trial.trials(self.store,self.run):
                self.show(f"{t['id']} | {t['state']} | generation {t['generation']} | PID {t['pid']}")
                count=self.store.db.execute("SELECT count(*) FROM events WHERE run_id=? AND kind='trial_agent_event' AND json_extract(CAST(payload AS TEXT),'$.trial_id')=?",(self.run,t['id'])).fetchone()[0]
                self.show(f'{count} normalized agent events (telemetry only)')
                if t['state'] in trial.ACTIVE and not (self.worker_id==t['id'] and self.worker and self.worker.is_alive()):
                    self.show('Active or uncertain trial not owned by this composer; no automatic retry or PID signalling.')
            if self.worker_error: self.show('Worker: '+self.worker_error)
            return True
        if lower=='/trial-stop':
            if not (self.worker_kind=='trial' and self.worker and self.worker.is_alive() and self.cancel): raise ContractError('No running trial owned by this composer')
            self.cancel.set(); self.show('Cancellation requested for '+self.worker_id+'; outcome remains pending observation.'); return True
        if lower in ('/trial-plan','/trial-approve','/trial-start','/trial-discard','/trial-result'):
            record=self.latest_trial()
            if lower=='/trial-plan': self.show_trial_plan(record)
            elif lower=='/trial-result': self.show_trial_result(record)
            elif lower=='/trial-approve':
                if self.confirm is None: raise ContractError('Interactive local terminal required for authorization')
                if record['state']!='PREPARED': raise ContractError('Trial not awaiting authorization')
                self.show_trial_plan(record); expected=trial.challenge(record)
                response=self.confirm(f'Type {expected} to authorize this single trial, or cancel: ')
                if response!=expected: self.show('Authorization cancelled; no launch.'); return True
                trial.authorize(self.store,record['id'],LocalBoundary(),reviewed_plan_ref=record['plan_ref'],confirmation=response)
                self.show('Authorized for one disposable trial only. Select /trial-start to dispatch.')
            elif lower=='/trial-start': self.start_trial(record)
            else:
                trial.discard(self.store,record['id'],LocalBoundary()); self.show('Unlaunched trial discarded.')
            return True
        if lower=='/verify':
            if self.confirm is None: raise ContractError('Interactive local terminal required to prepare candidate verification')
            self.show_check_plan(cv.prepare(self.store,self.latest_trial()['id'],LocalBoundary())); return True
        if lower=='/verify-status':
            for c in cv.checks(self.store,self.run):
                self.show(f"{c['id']} | {c['state']} | diagnostic only")
                if c['state'] in cv.ACTIVE and not (self.worker_kind=='check' and self.worker_id==c['id'] and self.worker and self.worker.is_alive()):
                    self.show('Unresolved operation not owned by this composer; no automatic replay. /verify-recover only reconciles durable promotion intents.')
            if self.worker_error:self.show('Worker: '+self.worker_error)
            return True
        if lower=='/verify-stop':
            if not (self.worker_kind=='check' and self.worker and self.worker.is_alive() and self.cancel): raise ContractError('No running verification owned by this composer')
            self.cancel.set();self.show('Cancellation requested; outcome pending observation.');return True
        if lower in ('/verify-plan','/verify-approve','/verify-start','/verify-evidence','/verify-discard','/verify-recover'):
            record=self.latest_check()
            if lower=='/verify-plan':self.show_check_plan(record)
            elif lower=='/verify-evidence':
                self.show(encode({'state':record['state'],'evidence':record['evidence'],'result':record['result'],'production_acceptance':'NOT_EVALUATED'}).decode())
            elif lower=='/verify-approve':
                if self.confirm is None:raise ContractError('Interactive local terminal required for authorization')
                if record['state']!='PREPARED':raise ContractError('Candidate verification not awaiting authorization')
                self.show_check_plan(record);expected=cv.challenge(record)
                response=self.confirm(f'Type {expected} to authorize native execution of this exact candidate, or cancel: ')
                if response!=expected:self.show('Verification authorization cancelled; no execution.');return True
                cv.authorize(self.store,record['id'],LocalBoundary(),reviewed_plan_ref=record['plan_ref'],confirmation=response)
                self.show('Candidate verification authorized for one campaign. Select /verify-start to execute.')
            elif lower=='/verify-start':self.start_check(record)
            elif lower=='/verify-discard':cv.discard(self.store,record['id'],LocalBoundary());self.show('Unlaunched verification discarded.')
            else:
                if self.confirm is None:raise ContractError('Interactive local terminal required for recovery')
                if record['state']!='PROMOTION_INTENT':raise ContractError('No recoverable promotion intent')
                if self.confirm('Type RECOVER to inspect the recorded promotion without executing code or Git, or cancel: ')!='RECOVER':self.show('Recovery cancelled.');return True
                recovered=cv.recover_promotion(self.store,record['id'],LocalBoundary());self.show('Recovery result: '+recovered['state']+' (diagnostic only)')
            return True
        if lower=='/lab-evidence':
            record=latest_lab(self.store,self.run)
            self.show(encode(record).decode() if record else 'No completed fixture lab.')
            return True
        if lower in ('/lab','/lab-results'):
            if lower=='/lab':
                self.show('Running only built-in fixtures in a disposable repository; no Codex or user repository execution.')
                record=run_lab(self.store,self.run,LocalBoundary())
            else:
                record=latest_lab(self.store,self.run)
            if record is None: self.show('No completed fixture lab.')
            else:
                result=record['result']
                for mode,v in result['results'].items(): self.show(f'{mode}: {v["claims"]}')
                self.show('Fixture adequacy: '+str(result['adequacy_campaign_pass']))
                self.show('Disposable Git ref: '+result['promotion']['status'])
                self.show('Production conformance: NOT_EVALUATED')
                self.show('Evidence lab ID: '+record['lab_id'])
            for lab in pending_labs(self.store,self.run): self.show('Uncertain prior lab: '+lab)
            return True
        if lower=='/source':
            if 'general' in s:
                _,m=gc.manifest(self.store,self.run)
                for d in m['documents']:self.show('--- '+d['path']+' ---');self.show(self.store.artifact(d['source_ref'],'source').decode())
            else:self.show(self.store.artifact(s['source_ref'],'source').decode())
            return True
        if lower=='/requirements':
            if 'general' in s:
                r=gc.latest(self.store,self.run)
                if r is None or not r['package']['obligations']:self.show('No reviewed semantic obligation inventory; not evidence of empty requirements.')
                else:
                    for o in r['package']['obligations']:self.show(f"{o['id']} [candidate, not verified] {o['statement']}")
            elif s['contract'] is None: self.show('No semantic obligation inventory: source is unreviewed, not empty.')
            else:
                for o in s['contract']['obligations']: self.show(f"{o['id']} [candidate, not verified] {o['statement']}")
            return True
        if lower=='/context':
            p=gc.context_preview(self.store,self.run) if 'general' in s else preview(self.store,self.run); self.show(f"Candidate context only; dispatch_authorized=false\n{p['size_bytes']} bytes; SHA-256 {p['sha256']}\nMandatory IDs: {', '.join(p['payload']['mandatory_inventory'])}"); return True
        if lower=='/review':
            self.status()
            if 'general' in s:
                r=gc.latest(self.store,self.run)
                if r:self.show(encode(r).decode())
            if s['contract']:
                for o in s['contract']['oracles']: self.show(f"Proposed oracle {o['id']}: {o['expected']!r}")
            return True
        if lower in ('/report','/request-review'):
            b=LocalBoundary(); action='request_report' if lower=='/report' else 'request_approval'
            params={'subject_ref':s['baseline_ref']}
            if action=='request_approval': params['scope_ref']=s['policy_ref']
            r=self.store.submit(self.store.proposal(self.run,action,params,b),b)
            self.show(r['status']); self.show(self.store.artifact(r['record_ref']).decode()); return True
        if lower=='/events':
            for event in self.store.events(self.run): self.show(f"{event['seq']} {event['kind']} {event['payload']}")
            return True
        if lower in ('/start','start','continue','resume'):
            self.show('LIVE EXECUTION BLOCKED for production. Disposable qualification trials use separate explicit review and authorization.'); self.status(); return True
        self.show('Unsupported input; no action was executed. Type / to discover actions.'); return True


def main():
    state=Path(os.environ.get('SEH_STATE_DIR') or (Path(os.environ.get('XDG_STATE_HOME',str(Path.home()/'.local/state')))/'seh-foundation'))
    try:
        store = Store(state/'state.sqlite3')
    except StateSchemaMismatch as error:
        print('\n'.join(schema_mismatch_lines(error.version, SCHEMA_VERSION)), file=sys.stderr)
        return 1
    except StateBindingInvalid:
        print('\n'.join(invalid_state_binding_lines()), file=sys.stderr)
        return 1
    with store:
        tty=sys.stdin.isatty() and sys.stdout.isatty()
        session=PromptSession(completer=Palette(store),complete_while_typing=True) if tty else None
        shell=Shell(store,confirm=(lambda message: PromptSession().prompt(message)) if tty else None)
        shell.show('SEH — construction foundation 0.10.1 (unqualified)\nDevelopment composer; disposable trials only; no production dispatch or conformance acceptance.\nType / for actions, /example for the fixed fixture, or implement @path/to/spec.md (or a Markdown directory).')
        shell.status()
        while True:
            try:
                text=session.prompt(FormattedText([('class:prompt','seh › ')])) if session else input('seh > ')
                if not shell.dispatch(text): break
            except KeyboardInterrupt:
                shell.show('Input cancelled. Active operations are controlled separately.')
            except EOFError:
                break
            except (ValueError,OSError,subprocess.SubprocessError) as e:
                shell.show('Blocked: '+str(e))
        shell.close()
        shell.show('Session state retained.')
    return 0
