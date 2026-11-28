"""W3 operational projections. No authority is derived from prose or telemetry."""
from dataclasses import dataclass
from pathlib import Path
import os
import stat
import tomllib
from .contracts import digest, decode

@dataclass(frozen=True)
class Intent:
    action: str
    argument: str | None = None

# Exact, intentionally bounded natural-language routing. No model execution,
# shell evaluation, approval or authority mutation can be selected by prose.
ALIASES = {
    'what next?':'/continue', 'what next':'/continue', 'continue working':'/continue',
    'continue':'/continue', 'resume':'/continue', 'show status':'/activity',
    'status':'/activity', 'show evidence':'/evidence', 'show verification':'/evidence',
    'show verification results':'/evidence', 'open recorded verification evidence':'/evidence',
    'open the recorded verification evidence for inspection':'/evidence', 'open recorded evidence':'/evidence',
    'open verification evidence':'/evidence', 'open operational diagnostics':'/diagnostics',
    'open the operational diagnostics':'/diagnostics', 'open original specification':'/requirements',
    'open original specification for inspection':'/requirements', 'show requirements':'/requirements',
    'open recorded advice':'/conversation-history', 'open conversation archive':'/transcript',
    'open recovery review':'/recovery', 'open exact advisory record':'/advice-details', 'review action proposals':'/proposals',
    'open conformance report':'/report',
    'show report':'/report', 'why is this blocked?':'/diagnostics',
    'why is it blocked?':'/diagnostics', 'show diagnostics':'/diagnostics', 'show recovery':'/recovery',
    'check agent write access':'/write-check', 'check write access':'/write-check', 'show configuration':'/provenance',
    'engineering access':'/permissions', 'permissions':'/permissions',
    'saved sessions':'/sessions', 'run qualification':'/implement',
    'start qualification':'/implement', 'new qualification':'/implement',
    'open specification':'/import', 'choose a file':'/import',
}

def route(text):
    value=text.strip(); folded=value.casefold()
    if folded.startswith(('implement @','/import @','/import ')):
        arg=value.split(' ',1)[1].strip().removeprefix('@')
        return Intent('/import',arg) if arg else Intent('/import')
    if folded in ALIASES:return Intent(ALIASES[folded])
    # These are proposals for navigation only; even slash actions don't grant authority.
    if folded.startswith('/') and ' ' not in folded and '\n' not in folded:
        return Intent(folded)
    return Intent('unrecognized')


def next_step(p):
    """Pure routing over current durable projection; does not launch or authorize."""
    t,c=p.get('trial'),p.get('check')
    if p.get('active'):return {'action':'blocked','reason':'UNRESOLVED_EXECUTION'}
    if not p.get('run'):return {'action':'new_fixture'}
    if c:
        if c['state'] in ('PREPARED','AUTHORIZED'):return {'action':'review','kind':'check','id':c['id']}
        if c['state']=='SUPPORTED':return {'action':'evidence'}
        if c['state']=='REJECTED' and p['remaining']>0:return {'action':'repair','id':c['id']}
        return {'action':'blocked','reason':'VERIFICATION_'+c['state']}
    if t and t['state'] in ('PREPARED','AUTHORIZED'):return {'action':'review','kind':'trial','id':t['id']}
    if t and t['state']=='CAPTURED':return {'action':'prepare_verification','id':t['id']}
    if p.get('snapshot',{}).get('contract') is None:return {'action':'blocked','reason':'GENERAL_DISPATCH_UNQUALIFIED'}
    if p.get('remaining',0)<=0:return {'action':'blocked','reason':'PREPARATION_BUDGET_EXHAUSTED'}
    return {'action':'prepare_trial'}

REASONS={
 'UNRESOLVED_EXECUTION':'An active or uncertain execution is recorded. Reconcile ownership; no automatic replay.',
 'GENERAL_DISPATCH_UNQUALIFIED':'General implementation is not authorized in this preview.',
 'PREPARATION_BUDGET_EXHAUSTED':'Preparation budget exhausted. Review preserved history before explicitly creating another session.',
 'VERIFICATION_REJECTED':'Verification rejected the candidate and the preparation budget is exhausted.',
 'VERIFICATION_INCONCLUSIVE':'Verification evidence is insufficient; inspect the observation limits.',
 'VERIFICATION_UNCERTAIN':'Verification execution remains uncertain; no automatic retry.',
 'VERIFICATION_DISCARDED':'Verification review was discarded; inspect history before preparing new work.',
}

def _verification_monitoring(check):
    evidence=check.get('evidence') or {}
    candidate=evidence.get('candidate') or {}
    records=[candidate, *(candidate.get('scenarios') or {}).values()]
    for control in (evidence.get('controls') or {}).values():
        # Campaign controls group observations by scenario. Fixed controls are flat.
        records.extend([control] if 'observation' in control else control.values())
    return _monitoring_findings(records)


def _general_verification_monitoring(check):
    records = []
    for case in check['result']['cases'].values():
        records.extend(case['controls'].values())
        records.extend(case.get('mutants', {}).values())
        if case['candidate']:
            records.append(case['candidate'])
    return _monitoring_findings(records)


def _monitoring_findings(records):
    findings=set()
    for record in records:
        observation=record.get('observation') or {}
        available=observation.get('monitor_available')
        if available is False:
            findings.add('unavailable')
        elif available is True and observation.get('monitor_loss') is True:
            findings.add('lost')
    return findings

def diagnostic_summary(p, *, general_check=None, general_unreconciled=False):
    """Allowlisted, value-free summaries. Never export prompts, code, paths or raw output."""
    findings=[];t,c=p.get('trial'),p.get('check')
    def add(code,source,certainty,message,next_action):
        findings.append({'code':code,'source':source,'certainty':certainty,'message':message,'next_action':next_action})
    if p.get('active'):add('UNRESOLVED_EXECUTION','controller','observed','An active or uncertain operation is recorded.','Inspect ownership; do not replay or signal saved PIDs.')
    if t:
        state=t['state'];result=t.get('result') or {};obs=result.get('execution') or {}
        reports={e.get('payload',{}).get('event',{}).get('diagnostic') for e in p.get('events',[]) if e.get('kind')=='trial_agent_event' and e.get('payload',{}).get('trial_id')==t['id']}
        reports.update(p.get('reported_diagnostic_counts',{}))
        if 'REPORTED_READ_ONLY_DENIAL' in reports:add('REPORTED_READ_ONLY_DENIAL','agent_telemetry','reported','Codex reported a read-only write denial.','Review requested permissions; never escalate automatically.')
        elif 'REPORTED_PERMISSION_DENIED' in reports:add('REPORTED_PERMISSION_DENIED','agent_telemetry','reported','Codex reported permission denial.','Inspect permissions and instruction provenance.')
        if 'REPORTED_COMMAND_FAILURE' in reports:add('REPORTED_COMMAND_FAILURE','agent_telemetry','reported','A command returned a nonzero exit status.','Inspect /agent-activity for recorded command observations; this alone is not a conformance decision.')
        if state=='FAILED':
            if result.get('recovery_ref'):add('OPERATION_ABANDONED','controller','scoped','Interrupted operation abandoned after reviewed boot reconciliation.','Inspect preserved history; prepare a fresh reviewed attempt if authorized.')
            elif result.get('capture_detail')=='Required candidate tool.py missing':add('REQUIRED_ARTIFACT_MISSING','controller','observed','Required tool.py was not captured.','Inspect agent activity and permissions before a fresh reviewed attempt.')
            elif result.get('capture_error')=='PermissionError':
                add('CAPTURE_PERMISSION_DENIED','controller','observed','The operating system denied access during candidate capture.','Review candidate file and directory permissions before preparing a fresh attempt.')
            elif result.get('capture_error'):add('CAPTURE_FAILED','controller','observed','Candidate inventory could not be captured.','Inspect the exact local capture record; do not edit the captured subject.')
            elif obs.get('reason') in ('cancelled','timeout','output_budget','event_budget'):add('EXECUTION_'+obs['reason'].upper(),'controller','observed','Execution ended under a configured stop or resource limit.','Inspect the resource budget and execution outcome.')
            else:add('EXECUTION_FAILED','controller','observed','Agent execution did not meet capture conditions.','Inspect exit and protocol observations before retrying.')
        if state=='CAPTURED' and not c:add('VERIFICATION_PENDING','controller','observed','Candidate captured; independent verification has not been prepared.','Continue to prepare a separate verification review.')
    if c and c['state']=='REJECTED':add('VERIFICATION_REJECTED','independent_verification','scoped','Independent verification contradicted required behavior.','Inspect evidence and prepare a new reviewed repair if budget permits.')
    elif general_check or (c and c['state']=='INCONCLUSIVE'):
        if general_check:
            monitoring = _general_verification_monitoring(general_check)
            next_action = 'Open /inspect evidence to inspect the recorded observation limits.'
        else:
            monitoring = _verification_monitoring(c)
            next_action = 'Open /evidence to inspect the recorded observation limits.'
        if 'lost' in monitoring:
            add('VERIFICATION_MONITOR_LOST','independent_verification','observed','File monitoring was lost during a verification observation.',next_action)
        if 'unavailable' in monitoring:
            add('VERIFICATION_MONITOR_UNAVAILABLE','independent_verification','observed','File monitoring was unavailable for a verification observation.',next_action)
        if not monitoring:
            add('VERIFICATION_INCONCLUSIVE','independent_verification','scoped','Verification evidence is insufficient to reach a decision.',next_action)
    elif general_unreconciled:
        add('VERIFICATION_EVIDENCE_UNRECONCILED','independent_verification','scoped','The saved project verification evidence could not be reconciled.','Open /inspect readiness to review the evidence status.')
    probe=p.get('write_probe')
    if probe:
        state=probe['state']
        probe_result=probe.get('result') or {};probe_reports=probe_result.get('reported_diagnostics',{})
        if probe_reports.get('REPORTED_READ_ONLY_DENIAL'):add('WRITE_CHECK_READ_ONLY_REPORTED','agent_telemetry','reported','The write-check backend reported a read-only denial.','Review the requested profile and managed policy.')
        elif probe_reports.get('REPORTED_PERMISSION_DENIED'):add('WRITE_CHECK_PERMISSION_REPORTED','agent_telemetry','reported','The write-check backend reported permission denial.','Review the requested profile and managed policy.')
        if state=='FAILED':add('WRITE_CHECK_FAILED','controller','observed','Write check did not establish the requested operation.','Review permissions or failure evidence; replace the trial only with explicit review.')
        elif state=='OBSERVED':add('WRITE_CHECK_OBSERVED','controller','scoped','A matching agent-created marker was observed in a separate disposable repository.','This is not a guarantee for the implementation workspace.')
        elif state in ('LAUNCH_INTENT','RUNNING','UNCERTAIN'):add('WRITE_CHECK_UNRESOLVED','controller','observed','Write-check lifecycle remains unresolved.','Do not replay or start implementation.')
    advice=(p.get('advisory') or {}).get('entries',[])
    if advice:
        latest=advice[-1];reason=latest.get('reason')
        if latest['state']=='UNCERTAIN':
            message=('The recorded advisory has unresolved process quiescence.' if reason=='process_quiescence_uncertain' else 'The recorded advisory has unresolved launch or collection evidence.')
            add('ADVISORY_UNCERTAIN','controller','observed',message,'Inspect /advice-details and /recovery. Do not retry or infer termination from a missing PID.')
        elif latest['state']=='UNRECONCILED':
            message=('The stored advisory result could not be reconciled with its recorded state.'
                     if reason=='result_receipt_unreconciled' else
                     'The saved answer could not be reconciled with the advisory journal.')
            add('ADVISORY_UNRECONCILED','controller','observed',message,
                'Inspect /transcript for recorded events. This advisory is unavailable for reuse.')
        elif latest['state']=='FAILED':
            message={'response_validation_failed':'The structured advisory response did not pass validation.',
                     'response_capture_unavailable':'The expected advisory response was unavailable.',
                     'transport_not_successful':'Advisory transport or terminal protocol did not meet acceptance conditions.',
                     'cancelled_after_transport':'Advisory cancelled after transport; no answer accepted.',
                     'cancelled_before_agent':'Advisory cancelled before backend execution.'}.get(reason,'Advisory did not produce an accepted response.')
            add('ADVISORY_FAILED','controller','observed',message,'Inspect /advice-details for recorded transport, protocol, lifecycle and response observations. No raw rejected response is retained.')
    if p.get('run') and p.get('remaining')==0:add('PREPARATION_BUDGET_EXHAUSTED','controller','observed','No additional trial preparations remain in this session.','Inspect existing plans; a new session is an explicit decision.')
    return {'findings':findings,'budgets':{'trial_preparations_remaining':p.get('remaining') if p.get('run') else None,'write_check_max_per_trial':1,'write_check_timeout_seconds':45,'implementation_timeout_seconds':180},'event_window':{'shown':len(p.get('events',[])), 'total':p.get('event_count',len(p.get('events',[]))), 'raw_transcript_retained':False},'production_acceptance':'NOT_EVALUATED','scope':'cooperative local, categorical diagnostics only'}


def _identity(path):
    """Only regular, bounded, non-symlink selected files; no content disclosed."""
    try:
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size>2_000_000:return {'state':'unsupported'}
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            opened=os.fstat(f.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev,opened.st_ino)!=(st.st_dev,st.st_ino):return {'state':'changed'}
            raw=f.read(2_000_001)
        after=path.lstat()
        if len(raw)!=st.st_size or (st.st_ino,st.st_dev,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_ino,after.st_dev,after.st_mtime_ns,after.st_ctime_ns):return {'state':'changed'}
        return {'state':'present','sha256':digest(raw)},raw
    except FileNotFoundError:return {'state':'absent'}
    except OSError:return {'state':'unavailable'}


def provenance(workspace=None):
    home=Path(os.environ.get('CODEX_HOME',str(Path.home()/'.codex'))).expanduser().resolve()
    result={'scope':'discoverable local files only; not effective instructions or permissions','config':{},'instruction_sources':[]}
    value=_identity(home/'config.toml');raw=None
    if isinstance(value,tuple):value,raw=value
    result['config']=value
    if raw is not None:
        try:
            cfg=tomllib.loads(raw.decode('utf-8'));result['config']['parse']='ok'
            result['config']['recognized_keys_present']=[k for k in ('sandbox_mode','approval_policy','profile','profiles','skills','mcp_servers','plugins','project_doc_max_bytes','project_doc_fallback_filenames') if k in cfg]
            for k in ('profiles','mcp_servers','plugins'):
                if isinstance(cfg.get(k),dict):result['config'][k+'_entry_count']=len(cfg[k])
        except (ValueError,UnicodeError):result['config']['parse']='unavailable'
    roots=[('codex-home',home)]
    if workspace is not None:
        p=Path(workspace).resolve();roots.extend((f'workspace-ancestor-{i}',d) for i,d in enumerate((p,*p.parents)) if i<32)
    for label,root in roots:
        for name in ('AGENTS.md','AGENTS.override.md'):
            ident=_identity(root/name)
            if isinstance(ident,tuple):ident=ident[0]
            if ident['state']!='absent':result['instruction_sources'].append({'location':label,'filename':name,**ident})
    # Presence only. No traversal of plugin, skill, auth or session directories.
    result['additional_sources_not_resolved']=True
    return result
