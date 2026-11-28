"""Pure W2 presentation helpers. No controller mutations or agent instructions."""
from dataclasses import dataclass
from pathlib import Path
import os
import stat
import unicodedata
from collections import Counter


def plain(value, limit=2000):
    # Strip terminal control semantics; preserve ordinary newlines and Unicode.
    text = str(value)
    escaped = ''.join(c if c == '\n' or not (unicodedata.category(c).startswith('C') or unicodedata.category(c) in ('Zl','Zp')) else
                      ('    ' if c == '\t' else f'\\u{ord(c):04x}') for c in text[:limit])
    return escaped + (' … [excerpt limited]' if len(text) > limit else '')


def quoted(value, limit=2000):
    # Every untrusted line is visually inside a labeled quote, never a status.
    return ['│ ' + s for s in plain(value, limit).split('\n')]


def schema_mismatch_lines(saved, current):
    lines = ['SEH could not open the saved state.', f'Saved state schema: {saved}. Runtime schema: {current}.']
    if saved == 14:
        lines.append('Schema 14 staging is unavailable in this runtime.')
    return lines + ['Reopen the original state with its matching SEH runtime.',
                    'For a separate session, set SEH_STATE_DIR to a fresh directory.']


def invalid_state_binding_lines():
    return ['SEH could not verify the saved session.',
            'The database is missing valid session ownership information.',
            'Preserve the original database for recovery review.',
            'For a separate session, set SEH_STATE_DIR to a fresh directory.']


def recovery_lifecycle_lines(item):
    journal = (item.get('ownership_evidence') or {}).get('journal') or []
    if not journal:
        return []
    observation = journal[-1]['record'].get('observation') or {}
    if observation.get('quiescence') != 'uncertain':
        return []
    lifecycle = observation.get('lifecycle') or {}
    first = lifecycle.get('first_sample') or {}
    last = lifecycle.get('last_sample') or {}
    lines = []
    if first.get('classification') == 'live_members':
        lines.append('The first scan observed live processes.')
    if lifecycle.get('outcome') == 'scope_observation_incomplete' and 'proc_scan_budget' in (last.get('errors') or ()):
        lines.append('The final scan exhausted its time budget.')
    elif last.get('classification') == 'live_members':
        lines.append('The final scan still observed live processes.')
    return lines


def recovery_composition_lines(item, *, exact=False):
    evidence = (item.get('ownership_evidence') or {}).get('composition')
    if not evidence:
        return []
    phases = {
        'NO_RECEIPT': 'No composition receipt was recorded.',
        'BOUND': 'Composition guardian was bound.',
        'RELEASE_AUTHORIZED': 'Composition guardian release was authorized.',
        'CHILD_BOUND': 'Composition child was bound.',
        'CHILD_RELEASE_AUTHORIZED': 'Composition child was authorized to run. Terminal receipt unavailable.',
        'UNRELEASED': 'Composition guardian recorded that release did not occur.',
        'TERMINAL_SCOPED': 'Composition process exit recorded. The batch is still unresolved.',
        'TERMINAL_UNCERTAIN': 'Composition termination is uncertain.',
    }
    lines = [phases.get(evidence.get('phase'), 'Composition receipt phase unavailable.')]
    if exact and evidence.get('receipt_sha256'):
        lines.append('Composition receipt SHA-256: '+plain(evidence['receipt_sha256'],64))
    return lines


def recovery_worker_lines(item):
    workers = (item.get('ownership_evidence') or {}).get('workers') or []
    phases = {
        'NO_RECEIPT': 'No guardian receipt recorded.',
        'BOUND': 'Guardian identity recorded. Release unrecorded.',
        'RELEASE_AUTHORIZED': 'Guardian release authorized. Child identity unrecorded.',
        'CHILD_BOUND': 'Child identity recorded. Child release unrecorded.',
        'CHILD_RELEASE_AUTHORIZED': 'Child release authorized. Worker terminal receipt unrecorded.',
        'CHILD_TERMINAL': 'A child exit was recorded. Worker terminal receipt unrecorded.',
        'UNRELEASED': 'Guardian recorded that release did not occur.',
        'TERMINAL_SCOPED': 'Scoped worker terminal receipt recorded.',
        'TERMINAL_UNCERTAIN': 'Worker termination is uncertain.',
    }
    lines = []
    for worker in workers:
        label = plain(worker['worker'], 80).replace('\n', '\\n')
        phase = phases.get(worker.get('phase'), 'Worker receipt phase unavailable.')
        lines.append(f'Worker {label} · {phase}')
    return lines


@dataclass(frozen=True)
class Action:
    command: str
    title: str
    summary: str
    aliases: str = ''


# One registry for the new UI's search, entry points and labels. The legacy
# composer remains a diagnostic fallback; all effects use existing services.
ACTIONS = (
    Action('/implement', 'Run qualification', 'Prepare a disposable trial; implementation and verification need separate approvals', 'build implement new example test'),
    Action('/import', 'Open specification', 'Browse Markdown files and directories', 'file folder document design project'),
    Action('/continue', 'Continue work', 'Open the next available review or recovery step', 'resume next repair'),
    Action('/sessions', 'Saved sessions', 'Choose a previous implementation session', 'resume history open'),
    Action('/permissions', 'Engineering access', 'Choose the requested Codex permission profile', 'permissions sandbox native write settings'),
    Action('/ask', 'Ask about this session', 'Review and send a natural-language question to Codex for advice only', 'question explain assistant conversation'),
    Action('/propose', 'Plan an action', 'Interpret an engineering objective as a reviewed action proposal', 'objective instruction intent plan'),
    Action('/context-actions', 'Contextual actions', 'Select an exact local inspection or review a recorded proposal', 'current action next subject'),
    Action('/proposals', 'Review action proposals', 'Inspect recorded proposals and open an eligible preparation or inspector', 'intent handoff proposal review'),
    Action('/conversation-history', 'Recorded advice', 'Read previous explicitly authorized advisory questions and answers', 'chat transcript history'),
    Action('/transcript', 'Conversation archive', 'Browse durable records; /transcript SEQUENCE opens an exact window', 'timeline older history'),
    Action('/advice-details', 'Exact advisory record', 'Inspect one reviewed disclosure and its recorded outcome locally', 'advice question answer technical evidence'),
    Action('/agent-activity', 'Agent activity inspector', 'Inspect exact reported command and tool observations locally', 'command failure telemetry retained excerpts'),
    Action('/inspect', 'Engineering inspectors', 'Read pinned source, requirements, plan, workers, candidate, diff, evidence or readiness. Use /inspect KIND [FILE] [PAGE]', 'artifact inspection'),
    Action('/activity', 'Conversation', 'Return to your session and activity', 'home status transcript'),
    Action('/requirements', 'Original specification', 'Read the exact imported source', 'requirements source obligations'),
    Action('/evidence', 'Verification evidence', 'Inspect scenarios, claims and recorded controls', 'test results verification'),
    Action('/report', 'Conformance report', 'Compare scoped diagnostic and production status', 'report acceptance'),
    Action('/details', 'Technical details', 'Inspect exact records and identities', 'logs raw json diagnostics'),
    Action('/write-check', 'Check agent write access', 'Run a separately approved marker probe for the prepared trial', 'capability readiness'),
    Action('/recovery', 'Recovery review', 'Inspect unresolved operation ownership and recovery eligibility', 'blocked uncertain reboot reconcile'),
    Action('/diagnostics', 'Operational diagnostics', 'Understand blockers and suggested recovery', 'why failure errors recovery'),
    Action('/export-diagnostics', 'Export diagnostic summary', 'Save categorical observations without code or raw output', 'export troubleshooting'),
    Action('/provenance', 'Instruction provenance', 'Inspect discoverable local instruction identities and configuration presence', 'config skills mcp agents provenance'),
    Action('/doctor', 'Environment checks', 'Find installed Codex, Git, Python and uv', 'doctor environment tools'),
    Action('/stop', 'Request interruption', 'Cancel the current owned execution', 'stop cancel interrupt'),
    Action('/exit', 'Close session', 'Close safely and keep recorded state', 'exit quit'),
)
ACTION_MAP = {a.command: a for a in ACTIONS}


def search_actions(query):
    q=query.strip().lstrip('/').casefold();terms=q.split()
    matches=[a for a in ACTIONS if all(t in ' '.join((a.command, a.title, a.summary, a.aliases)).casefold() for t in terms)]
    return sorted(matches,key=lambda a:0 if a.command[1:]==q else 1 if q and a.command[1:].startswith(q) else 2 if q and a.title.casefold()==q else 3)



@dataclass(frozen=True)
class FileChoice:
    kind: str
    path: Path
    label: str


def browse(directory, query='', limit=120):
    """Bounded read-only directory picker. No symlink following; no import yet."""
    directory = Path(directory).expanduser()
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('Choose an existing regular directory')
    rows = [FileChoice('select', directory, 'Use this directory')]
    if directory.parent != directory:
        rows.append(FileChoice('directory', directory.parent, '..  Parent directory'))
    matched = []
    scanned = 0
    clipped = False
    with os.scandir(directory) as entries:
        for entry in entries:
            scanned += 1
            if scanned > 2000:
                clipped = True; break
            if entry.name.startswith('.') or query.casefold() not in entry.name.casefold() or entry.is_symlink():
                continue
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError:
                continue
            if stat.S_ISDIR(mode):
                matched.append(FileChoice('directory', Path(entry.path), entry.name + '/'))
            elif stat.S_ISREG(mode) and Path(entry.name).suffix.lower() in ('.md', '.markdown'):
                matched.append(FileChoice('select', Path(entry.path), entry.name))
    matched.sort(key=lambda r: (r.kind != 'directory', r.label.casefold()))
    return rows + matched[:limit], clipped or len(matched) > limit


def activity_summary(events, trial_id=None):
    """Summarize recorded event window. No inference of implementation success."""
    selected = [e for e in events if e.get('kind') == 'trial_agent_event' and
                (trial_id is None or e.get('payload', {}).get('trial_id') == trial_id)]
    counts = Counter(); diagnostics = Counter()
    for record in selected:
        event = record.get('payload', {}).get('event', {})
        if event.get('item_type') == 'reasoning':
            continue
        typ = event.get('type'); item = event.get('item_type')
        if typ == 'item.completed':
            if item == 'command_execution':
                counts['commands'] += 1
                if isinstance(event.get('command_exit_code'), int) and event['command_exit_code'] != 0:
                    counts['nonzero'] += 1
            elif item == 'file_change': counts['changes'] += 1
            elif item == 'agent_message': counts['messages'] += 1
        elif typ == 'thread.started': counts['threads'] += 1
        elif typ == 'turn.completed': counts['turn_completed'] += 1
        elif typ in ('turn.failed', 'error'): counts['errors'] += 1
        if event.get('diagnostic'):
            diagnostics[event['diagnostic']] += 1
    lines = []
    if selected:
        if counts['commands']:
            lines.append(f"{counts['commands']} command completions reported · {counts['nonzero']} nonzero exits")
        if counts['changes']:
            lines.append(f"{counts['changes']} file-change completions reported")
        if counts['messages']:
            lines.append(f"{counts['messages']} agent messages reported")
        if counts['turn_completed']:
            lines.append('Agent turn completed — not a verification result')
        if counts['errors']:
            lines.append(f"{counts['errors']} agent error events reported")
        for key, label in [('REPORTED_READ_ONLY_DENIAL', 'Read-only write denial'), ('REPORTED_PERMISSION_DENIED', 'Permission denial'), ('REPORTED_COMMAND_FAILURE', 'Command failure')]:
            if diagnostics[key]:lines.append(f'! {label} reported ({diagnostics[key]})')
    return lines


def verification_observation_line(observation):
    if 'monitor_available' not in observation:
        monitoring = 'file monitoring status unrecorded'
    elif not observation['monitor_available']:
        monitoring = 'file monitoring unavailable'
    elif observation.get('monitor_loss'):
        monitoring = 'file monitoring lost'
    else:
        monitoring = 'file monitoring available'
    events = len(observation.get('events', []))
    return f"  Exit {observation.get('exit_code')} · {monitoring} · Events recorded: {events}"


def evidence_lines(record, *, narrow=False):
    if not record:
        return ['# No verification evidence', 'An independently evaluated candidate will appear here.']
    e = record.get('evidence') or {}; r = record.get('result') or {}; p = record.get('plan') or {}
    candidate=e.get('candidate') or {};cases=candidate.get('scenarios') or {};controls=e.get('controls') or {}
    claim_count=sum(len(v.get('claims',{})) for v in cases.values())
    supported=sum(v=='SUPPORTED' for case in cases.values() for v in case.get('claims',{}).values())
    good=sum(bool(c.get('claims')) and all(v=='SUPPORTED' for v in c['claims'].values()) for c in cases.values())
    control_count=sum(len(v) for v in controls.values())
    negative=sum(1 for scenario in controls.values() for name,v in scenario.items() if name!='correct' and any(x=='CONTRADICTED' for x in v.get('claims',{}).values()))
    negative_total=sum(name!='correct' for scenario in controls.values() for name in scenario)
    status=record.get('state','UNKNOWN')
    out=['# '+('Scoped verification supported' if status=='SUPPORTED' else 'Verification '+status.lower()),
         'Production acceptance: NOT EVALUATED', 'Cooperative observations · finite scenarios','']
    if cases:
        metrics=[f'{good}/{len(cases)} scenarios supported',f'{supported}/{claim_count} case-level claims',f'{negative}/{negative_total} injected defect runs contradicted',f'{control_count} controls recorded']
        out += (metrics if narrow else ['    '.join(metrics[:2]),'    '.join(metrics[2:])])+['','SCENARIOS']
        scenario_names={x['scenario']['id']: x['scenario'].get('target') for x in p.get('campaign',{}).get('cases',[]) if 'scenario' in x}
        for key,case in cases.items():
            claims=case.get('claims',{});obs=case.get('observation',{});passed=bool(claims) and all(x=='SUPPORTED' for x in claims.values())
            name=scenario_names.get(key) or key
            out.append(('✓ ' if passed else '! ')+plain(name,100)+'  ·  '+str(sum(v=='SUPPORTED' for v in claims.values()))+'/'+str(len(claims))+' claims supported')
            out.append(verification_observation_line(obs))
            for cid,value in claims.items():
                if value!='SUPPORTED':out.append('  ! '+plain(cid,100)+' '+plain(value,100))
        out += ['', 'ASSURANCE', 'Verification adequacy: '+('supported' if e.get('adequate') is True else 'not established')]
    elif observation := candidate.get('observation'):
        out.append(verification_observation_line(observation))
    if r.get('reason'):out += ['Decision: '+plain(r['reason'],160).replace('_',' ')]
    out += ['Candidate commit: '+plain(str(p.get('candidate_commit','unknown')),100),
            'Scope: '+plain(r.get('qualification_scope','pinned candidate scenarios only'),200)]
    if record.get('id'):out+=['Verification record: '+plain(record['id'],120)]
    if record.get('evidence_ref'):out+=['Evidence SHA-256: '+plain(record['evidence_ref'].get('sha256','unknown'),100)]
    return out


def protocol_activity(event):
    """Allowlisted categorical activity; no backend-supplied text or paths."""
    labels={'thread.started':'Thread started','turn.started':'Turn started',
            'turn.completed':'Turn completion reported — not result acceptance',
            'turn.failed':'Turn failure reported','error':'Protocol error reported'}
    kind=event.get('type');text=labels.get(kind)
    if kind in ('item.started','item.updated','item.completed') and event.get('item_type') in ('command_execution','file_change','mcp_tool_call','agent_message','web_search','todo_list'):
        text=event['item_type'].replace('_',' ')+' '+kind.split('.')[1]+' reported'
        if type(event.get('command_exit_code')) is int:text+=' · exit '+str(event['command_exit_code'])
    return {'kind':'protocol','text':text} if text is not None else None
