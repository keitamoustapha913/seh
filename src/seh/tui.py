"""Full-screen interactive preview. All authoritative operations go through Service.

The legacy development composer remains available as seh --diagnostic.
This increment qualifies the UI for the bundled workflow, not arbitrary projects.
"""
import asyncio
import json
import os
from pathlib import Path
import queue
import sys
import threading
import unicodedata
from prompt_toolkit.application import Application
from prompt_toolkit.completion import Completer, Completion, PathCompleter
from prompt_toolkit.document import Document
from prompt_toolkit.filters import Condition, has_focus
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import Layout, HSplit, VSplit, Window, FloatContainer, Float
from prompt_toolkit.layout.controls import FormattedTextControl
from prompt_toolkit.layout.menus import CompletionsMenu
from prompt_toolkit.lexers import Lexer
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import TextArea
from .application import Service, PROFILES
from .presentation import verification_observation_line
from .contracts import ContractError

ACTIONS={
    '/implement':'Start the bundled qualification workflow',
    '/import':'Select a Markdown specification or directory (type @path)',
    '/continue':'Continue the current session / review next action',
    '/sessions':'Choose a saved session',
    '/permissions':'Choose engineering access',
    '/requirements':'Inspect source and obligations',
    '/evidence':'Inspect the latest verification campaign',
    '/activity':'Return to the session timeline',
    '/report':'Inspect scoped diagnostic and incomplete production report',
    '/doctor':'Check installed development tools',
    '/details':'Inspect exact plan or technical evidence',
    '/stop':'Request cancellation of owned work',
    '/help':'Browse actions',
    '/exit':'Close SEH and retain session state',
}


def safe(text):
    return ''.join(c if c in '\n\t' or not (unicodedata.category(c).startswith('C') or unicodedata.category(c) in ('Zl','Zp')) else f'\\u{ord(c):04x}' for c in str(text))


def pretty(obj):return json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True)


def status_of(p):
    if not p.get('run'):return 'Ready'
    t,c=p.get('trial'),p.get('check')
    if c:return 'Scoped verification '+c['state'].lower().replace('_',' ')
    if t:return 'Implementation '+t['state'].lower().replace('_',' ')
    return 'Specification imported'


def event_line(e):
    kind=e['kind'];payload=e['payload'];time=e['ts'][11:19]
    if kind=='trial_agent_event':
        ev=payload.get('event',{});typ=ev.get('type','unknown');item=ev.get('item_type')
        if item=='reasoning':return None
        diagnostic={'REPORTED_READ_ONLY_DENIAL':'read-only write denial reported',
                    'REPORTED_PERMISSION_DENIED':'permission denied reported',
                    'REPORTED_COMMAND_FAILURE':'nonzero command exit reported'}.get(ev.get('diagnostic'))
        if diagnostic:return f'! {time}  Agent telemetry · {diagnostic}'
        labels={'thread.started':'Codex session opened','turn.started':'Agent turn started','turn.completed':'Agent turn completed (not verification)', 'turn.failed':'Agent turn failed','error':'Agent reported an error'}
        if typ in labels:return f'· {time}  Agent · {labels[typ]}'
        if item:
            label={'agent_message':'Message','command_execution':'Command','file_change':'File change','mcp_tool_call':'MCP tool','todo_list':'Task list','web_search':'Web search'}.get(item,item)
            code=ev.get('command_exit_code');suffix=f' · exit {code}' if code is not None else ''
            return f'· {time}  Agent · {label} {typ.split(".")[-1]}{suffix}'
        return None
    label={
        'trial_prepared':'Exact implementation contract prepared', 'trial_authorized':'Implementation authorized by operator',
        'trial_process_started':'Implementation process started', 'trial_finished':'Candidate capture: '+str(payload.get('outcome','')),
        'candidate_check_prepared':'Independent verification plan prepared', 'candidate_check_authorized':'Verification authorized by operator',
        'candidate_check_finished':'Verification decision: '+str(payload.get('state','')), 'trial_uncertain':'Execution state uncertain; replay blocked',
    }.get(kind)
    if label:return f'· {time}  SEH · {label}'
    return None


def evidence_text(record):
    if not record:return 'No candidate verification has been recorded.'
    e=record.get('evidence') or {};r=record.get('result') or {};p=record['plan']
    out=['VERIFICATION  /  Scoped diagnostic','',f"# {record['state'].replace('_',' ').title()}",
         'Production acceptance: NOT EVALUATED','Cooperative native observations; not tamper-resistant.','']
    candidate=e.get('candidate') or {};cases=candidate.get('scenarios',{})
    if cases:
        out.append('SCENARIOS')
        for key,v in cases.items():
            claims=v['claims']; obs=v.get('observation',{});supported=all(x=='SUPPORTED' for x in claims.values())
            mark='✓' if supported else '!'
            out.append(f"{mark} {key}   {sum(x=='SUPPORTED' for x in claims.values())}/{len(claims)} claims supported")
            out.append(verification_observation_line(obs))
        controls=e.get('controls',{});n=sum(len(v) for v in controls.values());out.extend(['',f"Controls: {n} recorded · adequacy {'supported' if e.get('adequate') is True else 'not established'}"])
    elif observation := candidate.get('observation'):
        out.append(verification_observation_line(observation))
    if r:out.append('Decision: '+str(r.get('reason','unavailable')).replace('_',' '))
    out += ['','Candidate: '+p.get('candidate_commit','unknown')[:12],
            'Scope: '+str(r.get('qualification_scope','pinned candidate scenarios only')),
            '', 'F4 /details opens exact evidence and plan.']
    return '\n'.join(out)


class Palette(Completer):
    def __init__(self,availability=lambda cmd:None): self.availability=availability
    def get_completions(self,document,complete_event):
        text=document.text_before_cursor
        if text.startswith('/') and ' ' not in text and '\n' not in text:
            for cmd,desc in ACTIONS.items():
                query=text[1:].casefold()
                if query in cmd.casefold() or query in desc.casefold():
                    reason=self.availability(cmd)
                    yield Completion(cmd,start_position=-len(text),display_meta=('Unavailable: '+reason) if reason else desc)
        elif '@' in text:
            part=text.rsplit('@',1)[1]
            if '\n' not in part:
                yield from PathCompleter(expanduser=True).get_completions(Document(part),complete_event)


class BodyLexer(Lexer):
    def lex_document(self,document):
        lines=document.lines
        def render(i):
            line=lines[i];style='class:body'
            if line.startswith('# '):style='class:title'
            elif line.startswith('✓'):style='class:success'
            elif line.startswith('!'):style='class:warning'
            elif line.startswith('·'):style='class:muted'
            elif line.startswith('›'):style='class:accent'
            elif line.isupper() and len(line)<75:style='class:section'
            return [(style,('  '+line[2:]) if line.startswith('# ') else line)]
        return render


class UI:
    def __init__(self,service,*,input=None,output=None):
        self.service=service;self.run=None;self.p={'run':None};self.screen='activity';self.review=None;self.kind=None
        self.profile='workspace-write';self.local=[];self.live_queue=queue.Queue(maxsize=100)
        self.busy=False;self.cancel=None;self.work_task=None;self.closing=False;self.selected=0;self.choices=[]
        self.last_body='';self.last_screen=None;self.permission_continuation=False;self.refresh_task=None;self.notice='';self.initialized=False;self.details=False;self.projection_stale=False;self.read_error='';self.dropped_live=0;self.live_lock=threading.Lock()
        self._setup_application(input,output)

    def _setup_application(self,input,output):
        self.body=TextArea(text='',read_only=True,scrollbar=True,wrap_lines=True,lexer=BodyLexer(),style='class:body')
        self.composer=TextArea(height=3,multiline=True,wrap_lines=True,completer=Palette(self.action_blocker),complete_while_typing=True,
             prompt=[('class:accent',' › ')],style='class:composer')
        kb=KeyBindings();self.kb=kb
        @kb.add('enter',filter=has_focus(self.composer))
        def submit(event):
            b=self.composer.buffer
            if b.complete_state and b.complete_state.current_completion:b.apply_completion(b.complete_state.current_completion)
            text=b.text.strip();b.reset();self.submit(text)
        @kb.add('c-j',filter=has_focus(self.composer))
        def newline(event):self.composer.buffer.insert_text('\n')
        @kb.add('f2')
        def actions(event):self.select_screen('actions')
        @kb.add('f3')
        def permissions(event):self.open_permissions()
        @kb.add('f4')
        def details(event):self.open_details()
        @kb.add('f5')
        def advance(event):self.advance()
        @kb.add('f6')
        def sessions(event):self.open_sessions()
        @kb.add('f7')
        def evidence(event):self.select_screen('evidence')
        @kb.add('f8')
        def approve(event):self.approve()
        @kb.add('f9')
        def discard(event):self.discard()
        @kb.add('escape',eager=False)
        def back(event):
            if self.composer.buffer.complete_state:self.composer.buffer.cancel_completion()
            elif self.screen!='activity':self.select_screen('activity')
            else:self.composer.buffer.reset()
            self.permission_continuation=False
        @kb.add('c-c')
        def stop(event):self.stop()
        @kb.add('c-q')
        def leave(event):self.exit()
        @kb.add('tab',filter=Condition(lambda:self.screen in ('permissions','sessions','actions','app-server') and self.app.layout.has_focus(self.body)))
        @kb.add('down',filter=Condition(lambda:self.screen in ('permissions','sessions','actions','app-server') and self.app.layout.has_focus(self.body)))
        def down(event):self.selected=min(max(0,len(self.choices)-1),self.selected+1);self.render()
        @kb.add('up',filter=Condition(lambda:self.screen in ('permissions','sessions','actions','app-server') and self.app.layout.has_focus(self.body)))
        def up(event):self.selected=max(0,self.selected-1);self.render()
        @kb.add('enter',filter=Condition(lambda:self.screen in ('permissions','sessions','actions','app-server') and self.app.layout.has_focus(self.body)))
        def choose(event):self.choose()
        @kb.add('tab',filter=Condition(lambda:self.screen not in ('permissions','sessions','actions','app-server') and self.app.layout.has_focus(self.body)))
        def focus_composer(event):self.app.layout.focus(self.composer)
        @kb.add('pageup',filter=has_focus(self.composer))
        def scroll(event):self.app.layout.focus(self.body);self.body.buffer.cursor_position=max(0,self.body.buffer.cursor_position-1)
        self.style=Style.from_dict({'header':'bg:#202938 #eef2f7 bold','brand':'bg:#202938 #91c4f8 bold',
            'subheader':'bg:#121922 #a1adbd','body':'bg:#10161e #d2d9e3','muted':'#8896a8',
            'title':'#edf2f8 bold','section':'#9bbee9 bold','success':'#79c8a5','warning':'#edbb80',
            'accent':'#9bc6fb bold','composer':'bg:#1b2532 #f0f3f7','rule':'#364455',
            'footer':'bg:#202938 #c2ccda','scrollbar.background':'bg:#263241','scrollbar.button':'bg:#637287',
            'completion-menu.completion':'bg:#1c2938 #c8d6e7','completion-menu.completion.current':'bg:#3b5470 #ffffff',
            'completion-menu.meta.completion':'bg:#1c2938 #95a8bc'})
        root=FloatContainer(content=HSplit([
            Window(FormattedTextControl(self.header),height=1,style='class:header'),
            Window(FormattedTextControl(self.subheader),height=1,style='class:subheader'),
            Window(height=1,char='─',style='class:rule'),
            VSplit([Window(width=2,style='class:body'),self.body,Window(width=1,style='class:body')]),
            Window(height=1,char='─',style='class:rule'),
            Window(FormattedTextControl(self.hint),height=1,style='class:subheader'),
            self.composer,
            Window(FormattedTextControl(self.footer),height=1,style='class:footer'),
        ]),floats=[Float(xcursor=True,ycursor=True,content=CompletionsMenu(max_height=10,scroll_offset=1))])
        self.app=Application(layout=Layout(root,focused_element=self.composer),key_bindings=kb,
          full_screen=True,mouse_support=False,style=self.style,input=input,output=output)

    def narrow(self):return self.app.output.get_size().columns<82
    def header(self):
        right='  WORKING' if self.busy else '  LOCAL SESSION'
        title=' SEH W1 internal'+right if self.narrow() else ' Specification Enforcement Harness   •   0.12 internal'+right
        return [('class:brand','  seh  '),('class:header',title)]
    def subheader(self):
        text='  '+('STALE · '+safe(status_of(self.p)) if self.projection_stale else safe(status_of(self.p)))
        if not self.narrow():text+='  ·  Next profile: '+PROFILES[self.profile]
        else:text+='  ·  Diagnostic only'
        return [('class:subheader',text)]
    def hint(self):
        if self.screen=='review':return [('class:accent','  F8 Approve   F9 Discard   F4 Details   Esc Back' if self.narrow() else '  F8 Approve & start   F9 Discard   F4 Full contract   Esc Back')]
        if self.screen in ('permissions','sessions','actions','app-server'):return [('class:accent','  ↑ ↓ Navigate   Enter select   Esc Back')]
        if self.busy:return [('class:accent','  Working · Ctrl+C Stop   F7 Evidence' if self.narrow() else '  Working · live updates   Ctrl+C Request stop   F7 Evidence')]
        return [('class:accent','  F2 Actions   F3 Access   F5 Continue   F7 Evidence' if self.narrow() else '  F2 Actions   F3 Permissions   F5 Continue   F6 Sessions   F7 Evidence')]
    def footer(self):return [('class:footer','  / Actions   @ Files   Ctrl+Q Exit   Esc Back' if self.narrow() else '  / Actions   @ Files   Ctrl+J New line   PgUp Inspect   Ctrl+Q Exit')]
    def action_blocker(self,cmd):
        # Only presentation availability. Domain services still enforce all guards.
        if cmd=='/app-server':return 'App Server is disabled pending live qualification'
        if cmd in ('/implement','/import','/continue','/sessions','/permissions','/doctor') and self.busy:
            return 'An owned operation is in progress'
        if cmd in ('/implement','/import','/continue') and self.projection_stale:
            return 'Saved state is stale; wait for successful refresh'
        if cmd in ('/requirements','/report') and not self.p.get('run'):
            return 'Open or resume a specification first'
        if cmd=='/evidence' and not self.p.get('last_check') and not self.p.get('check'):
            return 'No candidate verification has been recorded'
        if cmd=='/continue' and self.p.get('active'):
            return 'Active or uncertain operation; replay blocked'
        if cmd=='/stop' and not self.cancel:
            return 'No cancellable owned operation'
        return None
    def note(self,text):
        self.local.append(safe(text)[:2400]);self.local=self.local[-35:]
        self.render()
    def select_screen(self,screen):
        self.screen=screen;self.selected=0;self.details=False
        if screen=='actions':self.choices=list(ACTIONS)
        self.render();self.app.layout.focus(self.composer if screen=='activity' else self.body)
    def open_permissions(self):
        self.screen='permissions';self.choices=list(PROFILES);self.selected=self.choices.index(self.profile);self.render();self.app.layout.focus(self.body)
    def open_sessions(self):
        if self.busy:return self.note('! Finish or stop the owned operation before switching sessions.')
        self.screen='sessions';self.choices=self.p.get('sessions',[]);self.selected=0;self.render();self.app.layout.focus(self.body)
    def choose(self):
        if not self.choices:return
        choice=self.choices[self.selected]
        if self.screen=='permissions':
            self.profile=choice;self.select_screen('activity');self.note('› Selected '+PROFILES[choice]+' for future preparations. Existing approvals unchanged.')
            if self.permission_continuation:
                self.permission_continuation=False
                self.prepare()
        elif self.screen=='sessions':
            self.run=choice['id'];self.p={'run':None};self.local=[];self.review=None;self.kind=None;self.select_screen('activity')
        elif self.screen=='actions':self.select_screen('activity');self.submit(choice)
        elif self.screen=='app-server':
            self.select_screen('activity');self.note('! App Server disabled pending live qualification.')
    def open_details(self):
        if self.screen=='review':self.details=not self.details;self.render();return
        if self.screen=='evidence':self.details=not self.details;self.render();return
        self.screen='details';self.render();self.app.layout.focus(self.body)
    def review_plan(self,kind,record):
        self.kind=kind;self.review=record;self.screen='review';self.details=False;self.render();self.app.layout.focus(self.body)
    def operation_started(self,label,subject=None):pass
    def operation_finished(self):pass
    def operation_failed(self,message):
        self.select_screen('activity');self.note('! '+message)
    def start(self,label,fn,done=None,*,cancellable=False,subject=None):
        if self.busy:return self.note('! An operation is already in progress.')
        self.busy=True;self.cancel=threading.Event() if cancellable else None;self.notice=label;self.operation_started(label,subject)
        async def work():
            try:
                result=await asyncio.to_thread(fn)
                if done and not self.closing:done(result)
            except Exception as exc:
                self.operation_failed(label+' blocked: '+str(exc)[:600])
            finally:
                self.operation_finished();self.busy=False;self.cancel=None;self.notice='';self.render()
        self.work_task=self.app.create_background_task(work());self.render()
    def open_fixture(self):
        if self.projection_stale:return self.note('! Saved state is stale; wait for refresh.')
        if self.busy:return self.note('! Another operation is running.')
        def ready(run):
            self.run=run;self.p={'run':None};self.review=None;self.local=[];self.select_screen('activity');self.permission_continuation=True;self.open_permissions()
        self.start('Create qualification session',self.service.import_fixture,ready)
    def prepare(self,repair=None):
        if self.projection_stale:return self.note('! Saved state is stale; wait for refresh.')
        run=self.run;profile=self.profile if repair is None else self.p['trial']['plan']['backend']['profile']
        self.start('Prepare reviewed implementation',lambda:self.service.prepare(run,profile,repair_id=repair),lambda r:self.review_plan('trial',r))
    def advance(self):
        if self.projection_stale:return self.note('! Saved state is stale; wait for refresh.')
        if not self.initialized or self.p.get('run')!=self.run:return self.note('· Reading saved session state; continue when ready.')
        if self.busy:return self.note('· The current operation is still running.')
        if not self.p.get('run'):return self.open_fixture()
        if self.p.get('active'):return self.note('! An active or uncertain operation is recorded. No automatic replay. Inspect details or use diagnostic recovery.')
        t,c=self.p.get('trial'),self.p.get('check')
        if c:
            if c['state'] in ('PREPARED','AUTHORIZED'):return self.review_plan('check',c)
            if c['state']=='SUPPORTED':return self.select_screen('evidence')
            if c['state']=='REJECTED' and self.p['remaining']>0:return self.prepare(c['id'])
            return self.note('! Verification '+c['state'].lower()+'; inspect evidence. No automatic retry.')
        if t and t['state'] in ('PREPARED','AUTHORIZED'):return self.review_plan('trial',t)
        if t and t['state']=='CAPTURED':
            return self.start('Prepare independent verification',lambda:self.service.prepare_verification(t['id']),lambda r:self.review_plan('check',r))
        if self.p['snapshot'].get('contract') is None:return self.note('! General compilation is available in seh-diagnostic; this UI does not authorize general dispatch.')
        if self.p['remaining']<=0:return self.note('! Preparation budget exhausted (3 per session). Previous history retained; choose a new qualification session explicitly.')
        return self.prepare()
    def approve(self):
        if self.projection_stale:return self.note('! Approval blocked: saved state is stale. Wait for refresh.')
        if self.screen!='review' or self.review is None:return self.note('! No visible review to approve.')
        if self.busy:return self.note('! An operation is running.')
        rec=self.review;kind=self.kind
        # Exact immutable subject stays bound to this visible review. No typed
        # command or external event can reach this callback as an approval.
        self.select_screen('activity')
        cancel=threading.Event()
        def live(ev):
            try:self.live_queue.put_nowait(dict(ev,run_ref=self.run,trial_id=rec['id']))
            except queue.Full:
                with self.live_lock:self.dropped_live+=1
        async def workflow():
            try:
                coordinated=await asyncio.to_thread(self.service.execute_workflow,kind,rec,cancelled=cancel.is_set,live=live)
                result=coordinated['record']
                self.note('✓ Candidate captured; verification required.' if kind=='trial' and result['state']=='CAPTURED' else ('✓ Scoped verification supported.' if result['state']=='SUPPORTED' else '! '+result['state']+' — inspect the recorded result.'))
                if kind=='trial' and result['state']=='CAPTURED' and not cancel.is_set() and not self.closing:
                    check=coordinated['next_review']
                    if check and not self.closing:self.show_automatic_review(check)
                    elif coordinated['preparation_error']:self.note('! Candidate retained; verification preparation blocked: '+coordinated['preparation_error'])
                elif kind=='check' and not self.closing:self.show_workflow_evidence(result)
            except Exception as exc:self.operation_failed('Operation blocked: '+str(exc)[:600])
            finally:self.operation_finished();self.busy=False;self.cancel=None;self.notice='';self.render()
        self.busy=True;self.cancel=cancel;self.notice='Codex implementation' if kind=='trial' else 'Independent verification'
        self.operation_started(self.notice,rec['id'])
        self.work_task=self.app.create_background_task(workflow());self.render()
    def show_automatic_review(self,check):self.review_plan('check',check)
    def show_workflow_evidence(self,record=None):self.select_screen('evidence')
    def discard(self):
        if self.projection_stale:return self.note('! Discard blocked: saved state is stale. Wait for refresh.')
        if self.screen!='review' or self.review is None:return self.note('! Open the unlaunched review before discarding.')
        rec=self.review;kind=self.kind
        self.start('Discard unlaunched plan',lambda:self.service.discard(kind,rec),lambda r:(self.select_screen('activity'),self.note('· Plan discarded. History and preparation budget retained.')))
    def stop(self):
        if self.cancel:self.cancel.set();self.note('! Cancellation requested; termination is not yet established.')
        elif self.busy:self.note('· Local preparation is bounded; no agent to signal.')
        else:self.note('· No owned operation is running.')
    def exit(self):
        if self.closing:return
        self.closing=True
        if self.cancel:self.cancel.set()
        async def finish():
            if self.work_task and not self.work_task.done():await self.work_task
            self.app.exit(result=0)
        self.app.create_background_task(finish())
    def submit(self,text):
        if not text:return
        cmd=text.lower().strip()
        if cmd in ('/','/help','help'):return self.select_screen('actions')
        if cmd in ACTIONS and (blocker:=self.action_blocker(cmd)):return self.note('! '+blocker)
        if cmd in ('/implement','/example','run qualification','start qualification','new qualification'):return self.open_fixture()
        if cmd in ('/continue','continue','resume','what next?','what next'):return self.advance()
        if cmd in ('/permissions','permissions'):return self.open_permissions()
        if cmd in ('/sessions','/resume'):return self.open_sessions()
        if cmd in ('/activity','status','/status','show status'):return self.select_screen('activity')
        if cmd in ('/evidence','/verify-status','show evidence'):return self.select_screen('evidence')
        if cmd=='/details':return self.open_details()
        if cmd=='/stop':return self.stop()
        if cmd in ('/exit','exit','quit'):return self.exit()
        if cmd=='/app-server':return self.note('! App Server disabled pending independent live runtime qualification. Exec remains available for approved diagnostic workflows.')
        if cmd=='/doctor':return self.start('Inspect tools',self.service.doctor,lambda r:self.note('\n'.join(f'{k}: {v or "not found"}' for k,v in r.items())))
        if cmd=='/report' and self.run:return self.start('Read report',lambda:self.service.preview_report(self.run),self.show_report)
        if cmd=='/requirements' and self.run:
            self.start('Read exact source',lambda:self.service.source(self.run),lambda r:self.show_source(r));return
        if cmd=='/import':self.note('› Type Implement @ followed by the file or directory path. Tab completes paths.');return
        if cmd.startswith(('implement @','/import @','/import ')):
            if self.projection_stale:return self.note('! Saved state is stale; wait for refresh.')
            path=text.split(' ',1)[1].strip().removeprefix('@')
            def imported(r):self.run=r;self.p={'run':None};self.local=[];self.review=None;self.select_screen('activity');self.note('✓ Specification imported. Review required; production dispatch disabled.')
            return self.start('Import specification',lambda:self.service.import_path(path),imported)
        self.note('› '+text[:300]);self.note('· This preview understands bounded workflow requests, not arbitrary agent chat. Use / to discover supported actions.')
    def show_report(self,report):
        self.report_preview=report;self.screen='report';self.render();self.app.layout.focus(self.body)
    def show_source(self,raw):
        self.source_text=raw;self.screen='source';self.render();self.app.layout.focus(self.body)
    def render(self):
        p=self.p;t=p.get('trial');c=p.get('check');snap=p.get('snapshot',{});lines=[]
        if self.screen=='permissions':
            lines=['ENGINEERING ACCESS','', '# Choose a requested profile','No profile selection changes global configuration or existing approvals.','']
            desc=['Request edits in the selected workspace. Recommended for this small fixture.','Keep current Codex settings; may be read-only.','Ordinary host access. Not contained; subject to configured policy.']
            for i,(k,v) in enumerate(PROFILES.items()):lines.extend([('› ' if self.selected==i else '  ')+v,'    '+desc[i],''])
            lines+=['Effective capability is not independently attested. No automatic escalation.','Selection applies to future preparations only. F5 continues after selection.']
        elif self.screen=='actions':
            lines=['ACTIONS','','# What would you like to do?','']
            for i,k in enumerate(self.choices):
                reason=self.action_blocker(k)
                lines.append(('› ' if i==self.selected else '  ')+k+'  '+ACTIONS[k])
                if reason:lines.append('    Unavailable: '+reason)
        elif self.screen=='sessions':
            lines=['SESSIONS','','# Resume saved work','']+[('› ' if i==self.selected else '  ')+r['created'][:19].replace('T',' ')+'  '+r['id'][:12]+('  (current)' if r['id']==self.run else '') for i,r in enumerate(self.choices)]
            if not self.choices:lines.append('No saved sessions.')
        elif self.screen=='app-server':
            lines=['BACKEND STATUS','','! App Server disabled pending live qualification.','Exec remains the implementation backend.']
        elif self.screen=='review' and self.review:
            rec=self.review;plan=rec['plan'];lines=['REVIEW  /  Exact plan','']
            if self.kind=='trial':
                lines+=['# Review implementation','Disposable qualification only · consumes Codex usage','Requested access: '+PROFILES[plan['backend']['profile']], 'Approval policy: '+plan['backend']['approval_policy'], 'Backend: '+plan['backend']['version'],'Effective write capability not independently attested.', 'Workspace: disposable qualification repository', 'Timeout: '+str(plan['trial_policy']['timeout_seconds'])+' seconds','Production dispatch and acceptance disabled.','', 'SOURCE OBLIGATIONS']
                lines += [x['id']+'  '+x['statement'] for x in plan['context']['payload']['candidate_contract']['obligations']]
                lines += ['', 'Agent messages are displayed locally in memory; may contain sensitive content.', 'Verification is separately authorized after code capture.', 'F8 approves this exact plan and starts one execution.']
            else:
                lines+=['# Review generated code','! Native execution uses ordinary OS-user privileges; no containment.','Review every byte before approving.','Candidate SHA-256: '+plan['code_sha256'],'', 'EXACT CANDIDATE',bytes.fromhex(plan['code_hex']).decode('utf-8','backslashreplace'),'','REQUIRED SCENARIOS']
                for case in plan.get('campaign',{}).get('cases',[{'scenario':plan['scenario'],'oracles':plan['oracles']} ]):
                    lines += [case['scenario']['id']+' · '+repr(case['scenario']['argv'])]+[o['type']+' = '+repr(o['expected']) for o in case['oracles']]
                lines+=['','Scoped support only; production acceptance is not evaluated.','F8 approves native execution of this exact candidate.']
            if self.details:lines+=['','FULL IMMUTABLE CONTRACT',pretty(plan)]
            else:lines+=['','F4 opens the complete immutable plan and runtime identity.']
        elif self.screen=='evidence':lines=[evidence_text(c or p.get('last_check'))];lines+=['',pretty(c or p.get('last_check'))] if self.details and (c or p.get('last_check')) else []
        elif self.screen=='details':lines=['TECHNICAL DETAILS','Exact diagnostic records. Press Esc to return.','',pretty({'trial':t,'check':c,'blockers':snap.get('blockers'),'active':p.get('active',[])})]
        elif self.screen=='report':
            report=getattr(self,'report_preview',{});diagnostic=report.get('scoped_diagnostic')
            lines=['REPORT  /  Read-only snapshot','','# Production acceptance: NOT EVALUATED',
                   'Outcome: '+report.get('outcome','INCOMPLETE'),'Semantic status: '+report.get('semantic_status','unknown'),
                   'Trust: '+report.get('trust','unknown'),'','PRODUCTION BLOCKERS']
            lines += ['! '+x for x in report.get('blockers',[])]
            lines += ['','SEPARATE SCOPED DIAGNOSTIC']
            if diagnostic:lines += [diagnostic['state']+' · '+diagnostic['qualification_scope'], 'Check: '+diagnostic['check_id'], 'No production acceptance follows.']
            else:lines+=['No scoped diagnostic recorded.']
            lines+=['','Viewing this report does not change the authority generation.']
        elif self.screen=='source':lines=['ORIGINAL SPECIFICATION','',getattr(self,'source_text','')]
        elif not p.get('run'):
            lines=['SESSION','','# What would you like to build?','', 'Open a design specification or run the qualification workflow.','Current directory (not an authorized target): '+str(Path.cwd()),'', '› /implement     Start the disposable qualification','› /import        Open a Markdown file or directory','› /sessions      Resume an existing session','', 'Use the composer below or open the action palette.','This is an interactive preview; production work is not authorized.']+['']+self.local[-10:]
        else:
            lines=['SESSION  /  '+('Safe cleanup qualification' if snap.get('contract') else 'Specification collection'),'', '# '+status_of(p), 'Production acceptance: NOT EVALUATED',f"Preparation budget: {p.get('remaining',0)} of 3 remaining",'']
            if c and c['state']=='SUPPORTED':lines+=['✓ Scoped diagnostic supported','  F7 opens the verification report. Production remains incomplete.','']
            elif t and t['state']=='FAILED':
                result=t.get('result') or {};lines+=['! Implementation failed: '+str(result.get('capture_detail') or result.get('capture_error') or 'See recorded execution observations')]
                if any(e['payload'].get('trial_id')==t['id'] and e['payload'].get('event',{}).get('diagnostic')=='REPORTED_READ_ONLY_DENIAL' for e in p.get('events',[])):lines+=['  Agent telemetry reported read-only write denial. Review F3 permissions.']
                lines+=['  F5 prepares a new reviewed attempt if budget permits. No silent retry.','']
            elif t and t['state']=='CAPTURED' and not c:lines+=['✓ Captured candidate · F5 prepares independent verification.','']
            elif not t:lines+=['› F5 Continue to prepare an implementation plan.','']
            if self.busy:lines+=['· '+self.notice+' …','']
            lines+=['ACTIVITY  /  bounded local excerpts']
            lines += [line for e in p.get('events',[]) if (line:=event_line(e))][-14:]
            lines+=self.local[-14:]
            if not p.get('events') and not self.local:lines+=['· No execution activity recorded.']
        if self.projection_stale:
            lines=['! STALE STATE — last successful observation '+str(p.get('observed_at','unavailable')),
                   '  Read failed; no approval or new preparation until refresh. '+self.read_error,'']+lines
        text=safe('\n'.join(lines))
        if text!=self.last_body:
            old=0 if self.last_screen!=self.screen else self.body.buffer.cursor_position
            # Keep the reader's position when reviewing; follow the timeline only
            # while the composer owns focus and work is active.
            if self.screen in ('permissions','sessions','actions','app-server'):
                pos=next((sum(len(x)+1 for x in lines[:i]) for i,line in enumerate(lines) if line.startswith('› ')),0)
            else:pos=len(text) if self.screen=='activity' and self.busy and self.app.layout.has_focus(self.composer) else min(old,len(text))
            self.body.buffer.set_document(Document(text,pos),bypass_readonly=True)
            self.last_body=text;self.last_screen=self.screen
        self.app.invalidate()
    async def refresh(self):
        while not self.closing:
            try:
                selected=self.run
                p=await asyncio.to_thread(self.service.projection,selected)
                if selected==self.run and not self.closing:
                    self.p=p;self.run=p['run'];self.initialized=True;self.projection_stale=False;self.read_error=''
                for _ in range(16):
                    try:ev=self.live_queue.get_nowait()
                    except queue.Empty:break
                    label={'file_change':'file change: ','agent_message':'message: ','diagnostic':'diagnostic: '}.get(ev['kind'],'activity: ')
                    self.local.append('· Agent reported '+label+safe(ev['text'])[:1600])
                    self.local=self.local[-35:]
                with self.live_lock:
                    dropped=self.dropped_live;self.dropped_live=0
                if dropped:self.local.append('! '+str(dropped)+' transient activity records omitted due to buffer limit; durable categorical events retained.')
                self.render()
            except Exception as e:
                self.projection_stale=True;self.read_error=safe(str(e))[:300];self.render()
            await asyncio.sleep(.65)
    def run_ui(self):
        self.render()
        try:return self.app.run(pre_run=lambda:self.app.create_background_task(self.refresh()))
        finally:
            if self.cancel:self.cancel.set()


def state_path():
    override = os.environ.get('SEH_STATE_DIR')
    if override:
        return Path(override) / 'state.sqlite3'
    state_home = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local' / 'state')
    return state_home / 'seh' / 'workspace' / 'state.sqlite3'


def main():
    if sys.argv[1:]==['--diagnostic']:
        from .shell import main as legacy
        return legacy()
    if sys.argv[1:]:
        print('Usage: seh [--diagnostic]',file=sys.stderr);return 2
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print('SEH interactive preview needs a terminal. Use seh --diagnostic for the legacy composer.',file=sys.stderr);return 2
    return UI(Service(state_path())).run_ui()
