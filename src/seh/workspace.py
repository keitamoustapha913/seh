"""W2 internal interaction candidate: compact inline transcript + inspectors.

Uses the same guarded application services as the W1 composer. This is not a
new execution backend, persistent chat model, or release authorization path.
"""
import asyncio
from collections import deque
import copy
import os
from pathlib import Path
import queue
import sys
import time
from .viewport import Reflow, reflow, fit
from prompt_toolkit.application import Application
from prompt_toolkit.document import Document
from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.filters import Condition, has_focus
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import Layout, HSplit, VSplit, Window, FloatContainer, Float, ConditionalContainer
from prompt_toolkit.layout.containers import HorizontalAlign
from prompt_toolkit.layout.controls import FormattedTextControl
from prompt_toolkit.layout.dimension import Dimension
from prompt_toolkit.layout.menus import CompletionsMenu
from prompt_toolkit.lexers import Lexer
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import TextArea
from prompt_toolkit.utils import get_cwidth
from .tui import UI, state_path, safe, pretty
from .application import Service, PROFILES
from .contracts import ContractError
from .store import SCHEMA_VERSION, RuntimePayloadUnavailable, StateBindingInvalid, StateDatabaseInvalid, StateSchemaMismatch
from . import conversation, activity, conversation_items, contextual, inspectors, write_probe, __version__
from .intent import LABELS as INTENT_LABELS, VIEWS as INTENT_VIEWS
from .operations import route, next_step, REASONS
from .presentation import ACTION_MAP, search_actions, browse, plain, quoted, activity_summary, evidence_lines, protocol_activity, recovery_lifecycle_lines
from .presentation import invalid_state_binding_lines, recovery_composition_lines, recovery_worker_lines, schema_mismatch_lines


LEGACY_COMMANDS={'/help':'/','/resume':'/sessions','/example':'/implement','/status':'/activity','/verify-status':'/evidence','/app-server':'/app-server'}


def picker_label(value):
    """Show complete filesystem names without allowing embedded terminal lines."""
    text=str(value).replace('\\','\\\\').replace('\t','\\t')
    return plain(text,len(text)).replace('\n','\\n')


class WorkspaceCompleter(Completer):
    def __init__(self, blocker):self.blocker=blocker
    def get_completions(self,document,event):
        text=document.text
        if document.is_cursor_at_the_end and text.startswith('/') and not any(c.isspace() for c in text):
            for a in search_actions(text):
                if not a.command.startswith(text.casefold()):continue
                reason=self.blocker(a.command)
                yield Completion(a.command,start_position=-len(text),display=a.command,display_meta='Unavailable: '+reason if reason else a.summary)



class TranscriptLexer(Lexer):
    def lex_document(self, document):
        lines = document.lines
        def render(i):
            line=lines[i]
            style='class:body'
            if line.startswith('# '): style='class:title';line='  '+line[2:]
            elif line.startswith(('• ','* ')):style='class:accent'
            elif line.startswith('│ '): style='class:quote'
            elif line.startswith('! ') or line.lstrip().startswith('! '): style='class:warning'
            elif line.startswith(('✓ ','+ ')): style='class:success'
            elif line.startswith(('› ','> ')): style='class:selected'
            elif line.startswith('· ') or line.startswith('  '): style='class:muted'
            elif line.startswith(('You  ·','Codex ·','Codex  ·','SEH  ·')): style='class:role'
            elif line.isupper() and len(line)<75: style='class:label'
            return [(style,line)]
        return render


class WorkspaceUI(UI):
    """Presentation-specific subclass; the W1 approval/dispatch bridge is retained."""
    def _setup_application(self, input, output):
        self.ascii_chrome=os.environ.get("SEH_ASCII", "")=="1";self.last_source="";self.last_line_count=1;self.reflow=Reflow("");self.last_layout_width=None;self.owned_since=None;self.owned_label=None;self.owned_subject=None;self.latest_activity=None;self.last_duration=None;self.evidence_record=None;self.history=[]; self.history_dropped=0; self.drafts={}; self.follow=True; self.body_positions={}
        self.pending_updates=False; self.failed_notice_pending=False; self.frozen_transcript=None; self.projection_revision=0; self.last_notice_sequence=None; self.archive_page=None; self.archive_stack=[]; self.advice_detail=None; self.advice_rows=[]; self.agent_activity=None; self.file_dir=Path.cwd(); self.file_rows=[]; self.file_truncated=False; self.file_error=''
        self.context_rows=[];self.contextual_intent=False;self.navigation_review=None;self.navigation_handoff=None;self.navigation_profile=None;
        self.confirmation=None; self.confirm_kind=None; self.advisory_pending=None; self.advisory_confirmation=None; self.advisory_history_record=None; self.live_records=deque(maxlen=24);self.live_omitted=0
        self.owned_advisory_profile=None
        self.search=TextArea(height=1,multiline=False,prompt=[('class:muted',' Search  ')],style='class:search')
        self.inspection_issue=None
        self.search.buffer.on_text_changed += lambda _: self.update_choices() if hasattr(self,'app') and self.screen in ('actions','files') else None
        self.body=TextArea(text='',read_only=True,scrollbar=False,wrap_lines=True,lexer=TranscriptLexer(),style='class:body',height=self.body_height)
        self.composer=TextArea(height=self.composer_height,multiline=True,wrap_lines=True,completer=WorkspaceCompleter(self.action_blocker),complete_while_typing=True,
            prompt=[('class:accent','> ' if self.ascii_chrome else '❯ ')],style='class:composer')
        self.composer.buffer.on_text_changed += lambda _: self.app.invalidate() if hasattr(self,'app') else None
        kb=KeyBindings();self.kb=kb
        @kb.add('enter',filter=has_focus(self.composer))
        def submit(event):
            b=self.composer.buffer
            if b.complete_state and b.complete_state.current_completion:
                b.apply_completion(b.complete_state.current_completion);return
            if b.complete_state:b.cancel_completion()
            text=b.text.strip()
            if not text:return self.open_actions()
            if text=='/':b.reset();return self.open_actions()
            if text=='@':b.reset();return self.open_files()
            if error:=self.input_error(text):return self.note('! '+error)
            b.reset();self.submit(text)
        @kb.add('tab',filter=has_focus(self.composer))
        def complete(event):
            b=self.composer.buffer
            if b.complete_state and b.complete_state.current_completion:
                b.apply_completion(b.complete_state.current_completion)
            elif b.complete_state:b.complete_next()
            else:b.start_completion(select_first=True)
        @kb.add('c-j',filter=has_focus(self.composer))
        def newline(event):self.composer.buffer.insert_text('\n')
        @kb.add('c-p')
        @kb.add('f2')
        def actions(event):self.open_actions()
        @kb.add('f3')
        def permissions(event):self.submit('/permissions')
        @kb.add('f4')
        def details(event):self.open_details()
        @kb.add('f5')
        def advance(event):self.advance()
        @kb.add('f6')
        def sessions(event):self.open_sessions()
        @kb.add('f7')
        def evidence(event):self.submit('/evidence')
        @kb.add('f10',filter=Condition(lambda:self.screen=='activity'))
        def contextual_actions(event):self.open_context_actions()
        @kb.add('f8')
        def approve(event):self.request_confirmation('approve')
        @kb.add('f9')
        def discard(event):self.request_confirmation('discard')
        @kb.add('escape')
        def back(event):
            if self.composer.buffer.complete_state:self.composer.buffer.cancel_completion()
            elif self.screen=='confirm':self.select_screen('review');self.confirmation=None
            elif self.screen=='recovery_confirm':self.recovery_confirmation=None;self.select_screen('recovery')
            elif self.screen=='intent_confirm':self.intent_confirmation=None;self.select_screen('intent_review')
            elif self.screen=='navigation_confirm':
                self.navigation_review=None;self.navigation_handoff=None;self.navigation_profile=None;self.select_screen('intent_review')
            elif self.screen=='intent_review':self.select_screen('context_actions' if self.contextual_intent else 'intent_list' if self.intent_rows else 'activity')
            elif self.screen=='advice_detail':self.select_screen('advice_list')
            elif self.screen=='advisory_confirm':self.advisory_confirmation=None;self.select_screen('advisory_review')
            elif self.screen=='advisory_review':self.advisory_pending=None;self.select_screen('activity')
            elif self.screen!='activity':self.select_screen('activity');self.permission_continuation=False
            else:self.app.layout.focus(self.composer)
        @kb.add('c-c')
        def stop(event):self.stop()
        @kb.add('c-q')
        def leave(event):self.exit()
        menu=Condition(lambda:self.screen in ('actions','files','permissions','sessions','confirm','recovery_confirm','advisory_confirm','intent_list','intent_confirm','advice_list','context_actions','navigation_confirm'))
        @kb.add('down',filter=menu)
        def down(event):self.selected=min(max(0,len(self.choices)-1),self.selected+1);self.render()
        @kb.add('up',filter=menu)
        def up(event):self.selected=max(0,self.selected-1);self.render()
        @kb.add('enter',filter=menu & ~has_focus(self.composer))
        def choose(event):self.choose()
        @kb.add('tab',filter=menu & ~has_focus(self.composer))
        def tab(event):self.selected=(self.selected+1)%max(1,len(self.choices));self.render()
        @kb.add('enter',filter=Condition(lambda:self.screen=='review') & has_focus(self.body))
        def review(event):self.request_confirmation('approve')
        @kb.add('enter',filter=Condition(lambda:self.screen=='recovery') & has_focus(self.body))
        def recovery(event):self.request_recovery_confirmation()
        for n in range(4):
            def bind_history(count):
                @kb.add(str(count),filter=Condition(lambda:self.screen=='advisory_review') & has_focus(self.body))
                def select_history(event):self.change_history(count)
            bind_history(n)
        @kb.add('e',filter=Condition(lambda:self.screen=='advisory_review') & has_focus(self.body))
        def toggle_evidence(event):self.change_evidence()
        @kb.add('enter',filter=Condition(lambda:self.screen=='advisory_review') & has_focus(self.body))
        def advisory_review(event):self.confirm_advisory()
        @kb.add('enter',filter=Condition(lambda:self.screen=='intent_review') & has_focus(self.body))
        def handoff_review(event):self.confirm_intent()
        @kb.add('tab',filter=Condition(lambda:self.screen not in ('actions','files','permissions','sessions','confirm','recovery_confirm','advisory_confirm','intent_list','intent_confirm','advice_list','context_actions','navigation_confirm')) & has_focus(self.body))
        def return_draft(event):self.app.layout.focus(self.composer)
        @kb.add('pageup',filter=has_focus(self.composer))
        def scroll(event):
            self.follow=False;self.app.layout.focus(self.body)
            self.body.buffer.cursor_up(count=max(1,self.body_height().preferred-3))
        @kb.add('pageup',filter=has_focus(self.body))
        def body_up(event):
            if self.screen=='activity':self.follow=False
            self.body.buffer.cursor_up(count=max(1,self.body_height().preferred-3))
        @kb.add('pagedown',filter=has_focus(self.body))
        def body_down(event):self.body.buffer.cursor_down(count=max(1,self.body_height().preferred-3))
        @kb.add('pageup',filter=has_focus(self.search))
        def search_body_up(event):self.body.buffer.cursor_up(count=max(1,self.body_height().preferred-3))
        @kb.add('pagedown',filter=has_focus(self.search))
        def search_body_down(event):self.body.buffer.cursor_down(count=max(1,self.body_height().preferred-3))
        @kb.add('left',filter=Condition(lambda:self.screen=='conversation_archive') & has_focus(self.body))
        def older(event):self.archive_move(older=True)
        @kb.add('right',filter=Condition(lambda:self.screen=='conversation_archive') & has_focus(self.body))
        def newer(event):self.archive_move(older=False)
        @kb.add('left',filter=Condition(lambda:self.screen=='engineering_inspector') & has_focus(self.body))
        def inspector_prev(event):self.move_inspector(-1)
        @kb.add('right',filter=Condition(lambda:self.screen=='engineering_inspector') & has_focus(self.body))
        def inspector_next(event):self.move_inspector(1)
        @kb.add('c-end')
        def follow(event):
            self.follow=True;self.pending_updates=False;self.failed_notice_pending=False;self.frozen_transcript=None
            if self.screen!='activity':self.select_screen('activity')
            self.app.layout.focus(self.composer);self.render();self.body.buffer.cursor_position=len(self.last_body)
        self.style=Style.from_dict({
            'body':'#d9dce2','brand':'#c6d9f2 bold','heading':'#d9dce2 bold','title':'#f0f2f5 bold',
            'label':'#a5b8d0 bold','role':'#a5b8d0 bold','accent':'#a9d1ff bold','selected':'bg:#283a4c #e8f1fb bold',
            'muted':'#9ca6b5','quote':'#bec7d1','success':'#8dd2b0','warning':'#f0bf8a',
            'rule':'#59636e','composer':'bg:#242b34 #f1f3f6','search':'bg:#242b34 #f1f3f6',
            'footer':'#a1acba','status':'#c0c8d4','completion-menu.completion':'bg:#202a34 #e0e5ed',
            'completion-menu.completion.current':'bg:#334c65 #ffffff','completion-menu.meta.completion':'bg:#202a34 #b4bfd0',
        })
        header=HSplit([Window(FormattedTextControl(self.header),height=1),Window(FormattedTextControl(self.subheader),height=1)])
        content=HSplit([header,Window(height=1,char='-' if self.ascii_chrome else '─',style='class:rule'),
            ConditionalContainer(self.search,filter=Condition(lambda:self.screen in ('actions','files'))),
            self.body,Window(height=1,char='-' if self.ascii_chrome else '─',style='class:rule'),
            Window(FormattedTextControl(self.hint),height=1),
            self.composer,Window(FormattedTextControl(self.footer),height=1)],width=self.content_width)
        # Inline, content-sized display rather than an alternate-screen dashboard.
        # Use the terminal width, retaining inline presentation.
        root=FloatContainer(VSplit([Window(width=2),content],align=HorizontalAlign.LEFT),
                           floats=[Float(xcursor=True,ycursor=True,content=CompletionsMenu(max_height=8,scroll_offset=1))])
        self.app=Application(layout=Layout(root,focused_element=self.composer),key_bindings=kb,full_screen=False,refresh_interval=.25,
                             erase_when_done=False,mouse_support=False,style=self.style,input=input,output=output)
        self.last_geometry=self.geometry()
        self.app.before_render += self.resize_if_needed

    def resize_if_needed(self,app):
        size=self.geometry()
        if size!=self.last_geometry:
            self.last_geometry=size;self.render()

    def geometry(self):
        size=self.app.output.get_size() if hasattr(self,'app') else None
        return (size.rows,size.columns) if size else (24,80)
    def content_width(self):return Dimension.exact(max(1,self.geometry()[1]-2))
    def narrow(self):return self.geometry()[1]<82
    def undersized(self):
        rows,cols=self.geometry();return rows<16 or cols<56
    def body_width(self):
        width=self.content_width().preferred
        if self.screen=='activity':
            # Only the conversation has a prose cap. Inspectors keep full width.
            try:target=int(os.environ.get('SEH_PROSE_WIDTH','96'))
            except ValueError:target=96
            return min(width,max(72,min(120,target)))
        return width
    def chrome(self,text):
        if not self.ascii_chrome:return text
        return text.translate(str.maketrans({'·':'|','✓':'+','›':'>','•':'*','←':'<','→':'>','↑':'^','↓':'v','–':'-','—':'-','…':'.'}))
    def composer_height(self):
        rows,cols=self.geometry();width=max(8,cols-5)
        count=sum(max(1,(get_cwidth(line)+width-1)//width) for line in self.composer.text.split('\n')) if hasattr(self,'composer') else 1
        n=max(1 if rows<20 else 2,min(8,count,max(1,rows//4)))
        return Dimension.exact(n)
    def body_height(self):
        rows,cols=self.geometry()
        chrome=6+self.composer_height().preferred+int(self.screen in ('actions','files'))
        n=max(1,min(self.last_line_count,max(1,rows-chrome-1)))
        return Dimension.exact(n)
    def header(self):
        w=self.content_width().preferred
        text=' seh '+__version__+' · W5C combined · evaluation scope'
        return [('class:brand',fit(self.chrome(text),w))]
    def elapsed(self):
        if self.owned_since is None:return '00:00'
        n=max(0,int(time.monotonic()-self.owned_since));return f'{n//60:02d}:{n%60:02d}'
    def subheader(self):
        t,c=self.p.get('trial'),self.p.get('check')
        general=self.p.get('snapshot',{}).get('general') or {}
        batch=general.get('implementation_batch')
        compact_advisory=self.narrow() and self.busy and self.owned_advisory_profile=='advisory-read-only'
        if self.undersized():status='Resize: min 56 x 16; actions blocked'
        elif self.projection_stale:status='STALE — refresh required'
        elif not self.initialized or self.p.get('run')!=self.run:status='Reading saved state'
        elif self.busy:
            label='Codex · Read-only requested' if compact_advisory else (self.owned_label or self.notice or 'Local operation')
            status=self.elapsed()+' · '+('Stop requested · ' if self.cancel and self.cancel.is_set() else '')+label
        elif self.p.get('state_mode')=='STAGED':status='Inspection-only history'
        elif self.p.get('active'):status='Unresolved operation · dispatch blocked'
        elif self.failed_notice_pending:status='Operation failed · return to live conversation'
        elif self.screen=='activity' and not self.follow:status=('New records · ' if self.pending_updates else '')+'History paused · Ctrl+End follows'
        elif c:status='Diagnostic: '+c['state'].lower().replace('_',' ')
        elif t:status='Candidate: '+t['state'].lower().replace('_',' ')
        elif batch:status='Batch recorded: '+plain(batch.get('state','unknown'),80).lower().replace('_',' ')
        elif general.get('excluded_non_markdown'):status='Specification imported · '+str(len(general['excluded_non_markdown']))+' excluded'
        elif self.p.get('run'):status='Specification imported'
        else:status='Ready · diagnostic only'
        if (self.pending_updates and self.screen!='activity' and not self.busy
              and not self.undersized() and not self.projection_stale and self.initialized
              and self.p.get('run')==self.run and not self.p.get('active') and not self.failed_notice_pending):
            status='New records · return to conversation to view'
        if compact_advisory:
            suffix=''
        elif self.p.get('run') and not self.narrow():
            suffix='  ·  Production not evaluated'
        else:
            advisory_review={'advisory_review':self.advisory_pending,
                             'advisory_confirm':self.advisory_confirmation}.get(self.screen)
            requested=advisory_review and advisory_review['plan']['backend']['profile']=='advisory-read-only'
            suffix='  ·  '+('Read-only requested' if requested else PROFILES[self.profile])
        return [('class:warning' if self.projection_stale else 'class:status',fit(self.chrome(' '+status+suffix),self.content_width().preferred))]
    def operation_started(self,label,subject=None):
        self.owned_since=time.monotonic();self.owned_label=label;self.owned_subject=subject;self.latest_activity=None
        if subject is not None:self.last_duration=None
    def operation_finished(self):
        self.drain_live()
        if self.owned_since is not None and self.owned_subject is not None:self.last_duration=(self.owned_label,self.elapsed())
        self.owned_since=None;self.owned_label=None;self.owned_subject=None
        self.owned_advisory_profile=None
    def operation_failed(self,message):
        # No focus transfer on failure; the local notice is separate from the pinned review.
        self.pending_updates=True;self.failed_notice_pending=self.screen!='activity' or not self.follow
        if self.screen=='files':self.file_error=plain(message,240).replace('\n','\\n')
        self.note('! '+message)
        if self.screen=='files':
            pos=self.last_source.find('! '+self.file_error)
            if pos>=0:self.body.buffer.cursor_position=self.reflow.visual(pos)
    def progress_sink(self,subject):
        run=self.run
        def push(event):
            try:self.live_queue.put_nowait(dict(event,run_ref=run,operation_id=subject))
            except queue.Full:
                with self.live_lock:self.dropped_live+=1
        return push
    def progress_lines(self):
        if not self.busy:return []
        out=['','SEH  ·  In progress',self.notice+' …']
        if self.owned_subject:
            out+=['· Reviewed operation: '+plain(self.owned_subject,120)]
            rec=next((x for x in self.p.get('active',[]) if x.get('id')==self.owned_subject and x.get('run_id')==self.run),None)
            out+=['· Controller observation: '+(rec['state'] if rec and not self.projection_stale else 'awaiting current recorded state')]
        latest=self.latest_activity
        if self.owned_subject and latest is None:
            for row in reversed(self.p.get('events',[])):
                payload=row.get('payload',{})
                if row.get('kind')=='trial_agent_event' and payload.get('trial_id')==self.owned_subject:
                    item=protocol_activity(payload.get('event',{}))
                    if item:latest=(item['kind'],item['text']);break
        if latest:
            kind,text=latest
            out+=['· Latest '+('collected observation' if kind=='verification_observation' else 'backend-reported activity')+' (not acceptance)']+quoted(text,400)
        if self.cancel and self.cancel.is_set():out+=['! Stop requested; termination not established.']
        return out
    def hint(self):
        if self.undersized():return [('class:warning',fit(' Resize to 56 x 16; Ctrl+Q exit',self.content_width().preferred))]
        if self.screen=='review':text='PgUp/PgDn: read   Enter: decision   F4: exact   F9: discard   Esc: back'
        elif self.screen=='intent_review':text='Enter: handoff decision   Esc: back'
        elif self.screen=='advisory_review':text='0–3: history   E: evidence   Enter: send options   F4: exact   Esc: cancel'
        elif self.screen=='advice_detail':text='Esc: advice list   PgUp/PgDn: read'
        elif self.screen in ('confirm','recovery_confirm','advisory_confirm','intent_list','intent_confirm','advice_list','context_actions','navigation_confirm'):text='↑↓ Choose · PgUp/PgDn read · Enter select · Esc back'
        elif self.screen=='conversation_archive':text='← older   → newer   PgUp/PgDn: read   Esc: conversation'
        elif self.screen=='recovery':
            text = 'Esc: back'
            record = getattr(self, 'recovery_record', None)
            if record and not (self.busy or self.projection_stale):
                action = 'refresh & review' if record['plan']['eligible'] else 'refresh recovery'
                text = f'Enter: {action}   {text}'
        elif self.screen=='permissions':text='↑↓ Choose · PgUp/PgDn Read · Enter '+('prepare' if self.permission_continuation else 'select')+' · Esc back'
        elif self.screen in ('actions','files'):text='↑↓ Choose · PgUp/PgDn read · Enter open · Esc back'
        elif self.screen=='sessions':text='↑ ↓ Choose   Enter: open   Esc: return to draft'
        elif self.screen!='activity':text='Esc: conversation   PgUp/PgDn: read   F4: details'
        elif not self.follow:text='History paused · Ctrl+End: follow live activity'
        elif self.busy:text='Live activity   Ctrl+C: request stop   Ctrl+End: follow'
        else:text='F10: contextual actions · Empty Enter: actions · @: files'
        if self.narrow():
            if self.screen=='advisory_review':text='0–3 history · E evidence · Enter review · F4 exact · Esc back'
            elif self.screen=='review':text='PgUp/PgDn read · Enter decide · F4 exact · F9 discard'
            elif self.screen=='conversation_archive':text='← older · → newer · PgUp/PgDn · Esc back'
            elif self.screen=='activity' and not self.follow:text='PgUp/PgDn read · Ctrl+End follow'
            elif self.screen=='activity' and self.busy:text='Ctrl+C stop · Ctrl+End follow'
        return [('class:muted',fit(self.chrome(' '+text),self.content_width().preferred))]
    def footer(self):
        s=' / Command   Tab Complete   @ Files   Ctrl+Q Exit'
        if not self.narrow():s+='   Ctrl+P Search'
        return [('class:footer',fit(self.chrome(s),self.content_width().preferred))]

    def clear_live(self):
        self.last_duration=None;self.latest_activity=None;self.live_records.clear();self.live_omitted=0;self.history_dropped=0;self.pending_updates=False;self.failed_notice_pending=False;self.frozen_transcript=None
        while True:
            try:self.live_queue.get_nowait()
            except queue.Empty:break
        with self.live_lock:self.dropped_live=0
    def review_plan(self,kind,record):
        if self.busy and (self.screen not in ('activity','review') or self.composer.text or not self.follow or (self.screen=='activity' and not self.app.layout.has_focus(self.composer))):
            self.note('Review prepared; use /continue or /write-check when ready. No execution authorized.');return
        self.body_positions.pop('review',None);self.kind=kind;self.review=record
        if self.screen=='review':
            self.body.buffer.cursor_position=0;self.details=False;self.render()
        else:self.select_screen('review')
    def show_automatic_review(self,check):
        if self.screen!='activity' or self.composer.text or not self.follow or not self.app.layout.has_focus(self.composer):
            self.note('✓ Verification review is ready. Choose Continue work when ready.');return
        self.review_plan('check',check)
    def show_workflow_evidence(self,record=None):
        if self.screen!='activity' or self.composer.text or not self.follow or not self.app.layout.has_focus(self.composer):
            self.note('✓ Verification decision recorded. Open Verification evidence when ready.');return
        self.evidence_record=record;self.select_screen('evidence')
    def record(self,role,text):
        if len(self.history)>=32:self.history_dropped+=1
        self.history.append((role,plain(text,2400)));self.history=self.history[-32:]
    def drain_live(self):
        for _ in range(100):
            try:ev=self.live_queue.get_nowait()
            except queue.Empty:break
            if ev.get('run_ref') is not None and ev['run_ref']!=self.run:continue
            if ev.get('operation_id',ev.get('trial_id')) not in (None,self.owned_subject):continue
            value=(str(ev.get('kind','activity')),plain(ev.get('text',''),1600))
            if not self.live_records or self.live_records[-1]!=value:
                self.live_records.append(value)
                self.latest_activity=value
                self.record('SEH' if value[0]=='verification_observation' else 'Codex · reported '+value[0].replace('_',' '),value[1])
        with self.live_lock:
            self.live_omitted+=self.dropped_live;self.dropped_live=0

    def note(self,text):
        # Internal UI notices only. Untrusted texts use their own labeled blocks.
        self.drain_live()
        self.local.append(safe(text)[:2400]);self.local=self.local[-35:]
        self.record('SEH',text);self.last_notice_sequence=(self.p.get('transcript') or {}).get('latest_sequence');self.render()
    def select_screen(self,screen):
        returning_advice = self.advice_detail['id'] if self.screen=='advice_detail' and self.advice_detail else None
        if hasattr(self,'app') and self.screen!=screen:
            self.composer.buffer.cancel_completion()
            self.body_positions[self.screen]=self.reflow.raw(self.body.buffer.cursor_position)
            if self.screen=='activity' and not self.follow:self.frozen_transcript=self.last_source
        if screen!='evidence':self.evidence_record=None
        if screen=='engineering_inspector':self.inspection_issue=None
        if screen=='activity' and self.follow:self.pending_updates=False;self.failed_notice_pending=False
        self.screen=screen;self.selected=0;self.details=False
        if screen=='advice_list':
            self.choices=[e['id'] for e in self.advice_rows]
            if returning_advice in self.choices:
                self.selected=self.choices.index(returning_advice)
        if screen=='context_actions':self.choices=self.context_rows
        if screen=='intent_list':self.choices=[e['id'] for e in self.intent_rows if e['state']=='ANSWERED']
        if screen in ('actions','files'):
            self.search.buffer.reset();self.update_choices()
        self.render()
        self.app.layout.focus(self.search if screen in ('actions','files') else self.composer if screen=='activity' else self.body)
    def open_actions(self):self.select_screen('actions')
    def open_permissions(self):
        self.choices=list(PROFILES);self.select_screen('permissions')
        self.selected=self.choices.index(self.profile);self.render()
    def open_sessions(self):
        if self.busy:return self.note('! Finish or stop the owned operation before switching sessions.')
        self.choices=self.p.get('sessions',[]);self.select_screen('sessions')
    def open_files(self):
        if reason:=self.action_blocker('/import'):return self.note('! '+reason)
        self.select_screen('files')
    def update_choices(self):
        query=self.search.text
        if self.screen=='actions':
            self.choices=[a.command for a in search_actions(query)]
            self.selected=0
        elif self.screen=='files':
            try:self.file_rows,self.file_truncated=browse(self.file_dir,query);self.file_error=''
            except (OSError,ValueError) as e:self.file_rows=[];self.file_truncated=False;self.file_error=plain(e,240)
            # Navigation shortcuts do not match a filename search.  Keeping
            # them selected could import the directory instead of a result.
            self.choices=[r for r in self.file_rows if r.path != self.file_dir and r.path != self.file_dir.parent] if query else self.file_rows
            self.selected=0
        self.selected=min(self.selected,max(0,len(self.choices)-1));self.render()
    def choose(self):
        if self.undersized():return self.note('! Enlarge terminal before choosing an action.')
        if not self.choices:return
        if self.screen=='actions':
            cmd=self.choices[self.selected]
            if reason:=self.action_blocker(cmd):return self.note('! '+reason)
            self.select_screen('activity');return self.submit(cmd)
        if self.screen=='advice_list':
            oid=self.choices[self.selected];run=self.run
            def ready(record):
                if self.run==run and self.screen=='advice_list':
                    self.advice_detail=record;self.body_positions.pop('advice_detail',None);self.select_screen('advice_detail')
            return self.start('Read exact advisory record',lambda:self.service.advisory_record(run,oid),ready)
        if self.screen=='context_actions':
            selected=self.choices[self.selected];run=self.run;profile=self.profile;draft=self.composer.buffer.document
            if not selected['eligible']:return self.note('! '+selected['blocker'])
            if self.busy or self.projection_stale or selected['run_id']!=run:return self.note('! Contextual action unavailable; reopen actions.')
            def ready(result):
                if self.run!=run or self.profile!=profile or self.screen!='context_actions' or self.composer.buffer.document!=draft:return
                if result['action']=='proposal_review':
                    self.contextual_intent=True;self.intent_review=result['review'];self.select_screen('intent_review')
                elif result['action']=='recovery_review':self.recovery_record=result['review'];self.select_screen('recovery')
                elif result['action']=='engineering_inspection':
                    self.inspection_record=result['data'];self.body_positions.pop('engineering_inspector',None);self.select_screen('engineering_inspector')
                else:self.show_local_view(result)
            return self.start('Resolve exact contextual action',lambda:self.service.open_contextual_action(selected,profile),ready)
        if self.screen=='intent_list':
            oid=self.choices[self.selected];run=self.run;profile=self.profile
            def ready(review):
                if self.run!=run or self.screen!='intent_list':return
                self.contextual_intent=False;self.intent_review=review;self.select_screen('intent_review')
            return self.start('Validate recorded action proposal',lambda:self.service.review_intent(run,oid,profile),ready)
        if self.screen=='intent_confirm':
            choice=self.choices[self.selected];review=self.intent_confirmation;self.intent_confirmation=None
            if choice=='back':return self.select_screen('intent_review')
            if not review or review!=self.intent_review or self.busy or self.projection_stale or review['plan']['run_id']!=self.run or (review['plan']['profile'] is not None and review['plan']['profile']!=self.profile):
                self.select_screen('intent_review');return self.note('! Handoff stale or unavailable; reopen the proposal.')
            if choice in ('record-inspection','record-dismissal'):
                run=self.run;profile=self.profile;decision='inspected' if choice=='record-inspection' else 'dismissed'
                self.select_screen('intent_review')
                def ready(packet):
                    if self.run!=run or self.profile!=profile or self.screen!='intent_review' or self.intent_review!=review:return
                    self.navigation_review=packet;self.navigation_handoff=review;self.navigation_profile=profile
                    self.screen='navigation_confirm';self.choices=['back','record'];self.selected=0;self.render();self.app.layout.focus(self.body)
                return self.start('Review optional local navigation receipt',lambda:self.service.review_navigation(review,profile,decision),ready)
            if choice!='open':return self.note('! Unknown handoff decision.')
            return self.apply_handoff(review)
        if self.screen=='navigation_confirm':
            choice=self.choices[self.selected];packet=self.navigation_review;review=self.navigation_handoff;profile=self.navigation_profile
            self.navigation_review=None;self.navigation_handoff=None;self.navigation_profile=None
            self.select_screen('intent_review')
            if choice=='back':return
            if choice!='record' or not packet or not review or review!=self.intent_review or self.busy or self.projection_stale or review['plan']['run_id']!=self.run or profile!=self.profile:
                return self.note('! Navigation receipt review stale; no decision recorded.')
            return self.apply_handoff(review,packet)
        if self.screen=='advisory_confirm':
            choice=self.choices[self.selected];review=self.advisory_confirmation;self.advisory_confirmation=None
            if choice in ('back','inspect'):
                self.select_screen('advisory_review')
                if choice=='inspect':self.details=True;self.render()
                return
            if review is None or review!=self.advisory_pending or review['plan']['run_id']!=self.run or self.projection_stale or self.busy:
                self.advisory_pending=None;self.select_screen('activity');return self.note('! Advisory review stale; no request sent.')
            self.advisory_pending=None;self.select_screen('activity');run=self.run;profile=self.profile
            def work():
                r=self.service.execute_advisory(review,cancelled=self.cancel.is_set,progress=self.progress_sink(review['plan']['id']))
                # Read the committed outcome before finishing the visible task.
                # A concurrently started poll must not overwrite this snapshot.
                return r,self.service.projection(run)
            def done(result):
                r,projection=result
                if self.run!=run:return
                self.install_projection(projection)
                # Keep the conversational result in the primary surface. Never
                # steal focus or automatically open a proposal/authorize action.
                if self.screen!='activity' or not self.follow:self.pending_updates=True
                self.render()
            self.owned_advisory_profile=review['plan']['backend']['profile']
            return self.start('Interpret reviewed objective' if 'intent_context' in review['plan']['packet'] else 'Ask Codex for reviewed session advice',work,done,cancellable=True,subject=review['plan']['id'])
        if self.screen=='recovery_confirm':
            choice=self.choices[self.selected];record=self.recovery_confirmation;self.recovery_confirmation=None
            self.select_screen('recovery')
            if choice=='back':return
            if self.busy or self.projection_stale or record is None or record!=getattr(self,'recovery_record',None):return self.note('! Recovery review stale or unavailable; reopen it.')
            def work():
                from .recovery import StaleRecoveryReview
                try:return {'result':self.service.reconcile_operation(record)}
                except StaleRecoveryReview:return {'refreshed':self.service.recovery_review()}
            def done(response):
                if 'refreshed' in response:
                    if self.screen=='recovery' and self.recovery_record==record:
                        self.recovery_record=response['refreshed'];self.select_screen('recovery')
                    self.note('! Recovery review changed. Review current observations and confirm again; no abandonment recorded.');return
                result=response['result']
                self.recovery_record=None;self.review=None;self.kind=None;self.select_screen('activity')
                self.note('✓ Operation abandoned; '+str(result['invalidated_plans'])+' pending plans discarded. No execution resumed. Inspect history or create a new reviewed session.')
            return self.start('Record reviewed abandonment',work,done)
        if self.screen=='confirm':
            choice=self.choices[self.selected];kind=self.confirm_kind;record=self.confirmation
            if choice=='back':self.confirmation=None;return self.select_screen('review')
            if record is None or self.review is None or self.review!=record or self.projection_stale or self.busy:
                self.confirmation=None;self.select_screen('review');return self.note('! Approval blocked: review changed or state is stale. Reopen the exact review.')
            self.confirmation=None;self.select_screen('review')
            if choice=='write-check':
                if (self.p.get('trial') or {}).get('id')!=record['id']:
                    return self.note('! Write check subject changed. Reopen the current implementation review.')
                return self.submit('/write-check')
            if kind=='approve' and write_probe.blocks_trial(self.review_write_probe(record)):
                return self.note('! Approval blocked by the current write check.')
            if choice=='retain-confirm':
                packet=activity.review(record)
                self.review=dict(record,activity_review=packet,activity_confirmation=activity.challenge(packet))
                return super().approve()
            if self.kind=='probe':return self.complete_probe_decision(record,kind)
            return super().approve() if kind=='approve' else super().discard()
        if self.screen=='files':
            choice=self.choices[self.selected]
            if choice.kind=='directory':
                self.file_dir=choice.path;self.selected=0;self.search.buffer.reset();return self.update_choices()
            return self.import_selected(choice.path)
        if self.screen=='sessions':
            self.drafts[self.run]=self.composer.buffer.document
            self.advisory_pending=None;self.advisory_confirmation=None;self.advisory_history_record=None;self.intent_review=None;self.intent_confirmation=None;self.intent_rows=[];self.context_rows=[];self.contextual_intent=False;self.navigation_review=None;self.navigation_handoff=None;self.navigation_profile=None
            self.history=[];self.clear_live();self.body_positions.clear();self.follow=True;self.archive_page=None;self.archive_stack=[];self.advice_detail=None;self.advice_rows=[];self.frozen_transcript=None;self.projection_revision+=1
            super().choose();self.composer.buffer.set_document(self.drafts.get(self.run,Document('')));return
        super().choose()
    def apply_handoff(self,review,packet=None):
        run=self.run;profile=self.profile;draft=self.composer.buffer.document;follow=self.follow;context=self.contextual_intent
        self.select_screen('activity')
        def work():
            if packet is None:return self.service.apply_intent(review,profile),None
            result=self.service.apply_intent(review,profile,navigation_review=packet,navigation_confirmation=contextual.challenge(packet))
            return result,self.service.projection(run)
        def done(value):
            result,projection=value
            if self.run!=run:return
            if projection is not None:self.install_projection(projection)
            if result['action']=='dismissed':return self.note('Local proposal dismissal recorded. No execution authorized.')
            safe_focus=(self.screen=='activity' and self.composer.buffer.document==draft and self.follow==follow and self.app.layout.has_focus(self.composer))
            if not safe_focus or (not context and packet is None and (self.composer.text or not self.follow)):
                return self.note('Handoff completed; open Continue work or the selected inspector when ready. No agent launched.')
            if result['action']=='review':self.review_plan(result['kind'],result['record'])
            else:self.show_local_view(result)
        return self.start('Open reviewed action — no execution',work,done)

    def request_recovery_confirmation(self):
        if self.undersized():return self.note('! Enlarge terminal before reviewing a decision.')
        record=getattr(self,'recovery_record',None)
        if self.screen!='recovery' or not record or self.busy or self.projection_stale:
            return self.note('! Recovery review unavailable; reopen it.')
        # A fresh read may turn a blocked review into an eligible one or vice
        # versa. Never carry the previous operator decision over that change.
        run=self.run
        def ready(current):
            if self.screen!='recovery' or self.run!=run or self.recovery_record!=record:return
            if current!=record:
                self.recovery_record=current;self.select_screen('recovery')
                return self.note('! Recovery observations changed. Review the refreshed record before confirming.')
            if not current['plan']['eligible']:
                return self.note('! Recovery not eligible; review the recorded blockers.')
            if self.undersized() or self.projection_stale:return self.note('! Recovery confirmation unavailable; reopen the review.')
            self.recovery_confirmation=copy.deepcopy(current);self.screen='recovery_confirm';self.choices=['back','abandon'];self.selected=0;self.render();self.app.layout.focus(self.body)
        return self.start('Refresh exact recovery observations',self.service.recovery_review,ready)
    def request_confirmation(self,kind):
        if self.undersized():return self.note('! Enlarge terminal before reviewing a decision.')
        if self.screen!='review' or not self.review:return self.note('! Open an exact review first.')
        if self.busy or self.projection_stale:return self.note('! Approval blocked: state is stale or work is active.')
        self.confirm_kind=kind;self.confirmation=copy.deepcopy(self.review)
        self.screen='confirm';self.choices=['back','confirm']
        if kind=='approve' and self.kind=='trial' and self.review['state']=='PREPARED':
            probe=self.review_write_probe(self.review)
            if write_probe.blocks_trial(probe):
                self.choices=['back','write-check'] if probe['state']=='PREPARED' else ['back']
            else:
                if not probe:self.choices.append('write-check')
                self.choices.append('retain-confirm')
        self.selected=0;self.render();self.app.layout.focus(self.body)
    def review_write_probe(self,record):
        probe=self.p.get('write_probe')
        if self.kind=='trial' and record and probe and probe['trial_id']==record['id']:
            return probe
    # Do not allow a direct caller to turn F8 or typed prose into automatic approval.
    def approve(self):self.request_confirmation('approve')
    def discard(self):self.request_confirmation('discard')
    def import_selected(self,path):
        if reason:=self.action_blocker('/import'):return self.note('! '+reason)
        path=Path(path).expanduser()
        def imported(run):
            self.drafts[self.run]=self.composer.buffer.document
            self.advisory_pending=None;self.advisory_confirmation=None;self.advisory_history_record=None;self.intent_review=None;self.intent_confirmation=None;self.intent_rows=[];self.context_rows=[];self.contextual_intent=False;self.navigation_review=None;self.navigation_handoff=None;self.navigation_profile=None
            self.run=run;self.p={'run':None};self.review=None;self.kind=None;self.local=[];self.history=[];self.clear_live();self.follow=True
            self.composer.buffer.reset();self.select_screen('activity');self.record('You','Open specification: '+str(path));self.note('✓ Specification imported. General implementation is not authorized.')
        self.start('Import specification',lambda:self.service.import_path(path),imported)
    def open_fixture(self):
        if reason:=self.action_blocker('/implement'):return self.note('! '+reason)
        def ready(run):
            self.drafts[self.run]=self.composer.buffer.document
            self.advisory_pending=None;self.advisory_confirmation=None;self.advisory_history_record=None;self.intent_review=None;self.intent_confirmation=None;self.intent_rows=[];self.context_rows=[];self.contextual_intent=False;self.navigation_review=None;self.navigation_handoff=None;self.navigation_profile=None
            self.run=run;self.p={'run':None};self.review=None;self.kind=None;self.local=[];self.history=[];self.clear_live();self.follow=True
            self.composer.buffer.reset();self.record('You','Run the disposable qualification.');self.permission_continuation=True;self.open_permissions()
        self.start('Create qualification session',self.service.import_fixture,ready)
    def advance(self):
        if self.projection_stale:return self.note('! Saved state is stale; wait for refresh.')
        if not self.initialized or self.p.get('run')!=self.run:return self.note('· Reading saved session state; continue when ready.')
        if self.busy:return self.note('· The current operation is still running.')
        decision=next_step(self.p);action=decision['action']
        if action=='new_fixture':return self.open_fixture()
        if action=='blocked':return self.note('! '+REASONS.get(decision['reason'],'Inspect recorded evidence; no automatic retry.'))
        if action=='review':return self.review_plan(decision['kind'],self.p['trial'] if decision['kind']=='trial' else self.p['check'])
        if action=='evidence':return self.open_local_view('/evidence')
        if action=='repair':return self.prepare(decision['id'])
        if action=='prepare_trial':return self.prepare()
        if action=='prepare_verification':
            run=self.run
            def ready(result):
                if result['action']=='review':self.review_plan(result['kind'],result['record'])
                else:self.note('! Current state changed; inspect the next available action.')
            return self.start('Prepare independent verification',lambda:self.service.continue_workflow(run),ready)
    def complete_probe_decision(self,record,kind):
        self.select_screen('activity')
        if kind=='discard':
            return self.start('Discard write check',lambda:self.service.discard_write_check(record),lambda _:self.note('Write check discarded; no write capability established.'))
        def done(result):
            self.note('✓ Agent write check observed a matching marker; limited to the probe repository.' if result['state']=='OBSERVED' else '! Write check '+result['state'].lower()+'. Inspect Operational diagnostics before continuing.')
        return self.start('Run separately authorized agent write check',lambda:self.service.execute_write_check(record,cancelled=self.cancel.is_set,progress=self.progress_sink(record['id'])),done,cancellable=True,subject=record['id'])
    def show_diagnostics(self,record):
        self.operational_record=record;self.select_screen('diagnostics')
    def show_provenance(self,record):
        self.provenance_record=record;self.select_screen('provenance')
    def show_source(self,raw):
        self.source_text=raw;self.body_positions.pop('source',None);self.select_screen('source')
    def show_report(self,report):
        self.report_preview=report;self.body_positions.pop('report',None);self.select_screen('report')
    def ask(self,question,*,propose=False):
        if reason:=self.action_blocker('/ask'):return self.note('! '+reason)
        if self.advisory_pending:return self.note('! Review or cancel the existing unsent request first. Open Ask about this session or Plan an action.')
        run=self.run
        def ready(review):
            if self.run!=run:return self.note('Unsent advisory review discarded after session change.')
            self.advisory_pending=review
            if self.screen=='activity' and not self.composer.text and self.follow:self.select_screen('advisory_review')
            else:self.note('Disclosure review ready. Open Ask about this session or Plan an action before sending.')
        self.start('Prepare advisory disclosure review',lambda:self.service.prepare_advisory(run,question,propose=propose,history_limit=0),ready)
    def change_history(self,count):
        return self.rebuild_advisory_selection(count=count)
    def change_evidence(self):
        return self.rebuild_advisory_selection(toggle_evidence=True)
    def rebuild_advisory_selection(self,*,count=None,toggle_evidence=False):
        from .evidence_context import selected
        old=self.advisory_pending
        if self.screen!='advisory_review' or not old or self.busy or self.projection_stale:return
        plan=old['plan'];run=self.run
        include=selected(plan['packet'])
        if toggle_evidence:include=not include
        if count is None:count=plan['packet']['history_selection']['maximum_turns']
        if plan['run_id']!=run:return self.note('! Select a current disclosure.')
        self.advisory_confirmation=None
        def ready(review):
            if self.run==run and self.screen=='advisory_review' and self.advisory_pending is old:
                self.advisory_pending=review;self.details=False;self.render()
        return self.start('Rebuild reviewed disclosure selection',lambda:self.service.prepare_advisory(run,plan['question'],propose='intent_context' in plan['packet'],history_limit=count,include_evidence=include),ready)
    def show_local_view(self,result):
        if result['run_id']!=self.run:return
        view=result['view'];data=result['data']
        if view=='requirements':self.show_source(data)
        elif view=='report':self.show_report(data)
        elif view=='diagnostics':self.show_diagnostics(data)
        elif view=='evidence':
            self.evidence_record=data;self.select_screen('evidence')
    def open_local_view(self,cmd):
        run=self.run;screen=self.screen;draft=self.composer.buffer.document
        action=next(a for a,v in INTENT_VIEWS.items() if v==cmd[1:])
        def ready(result):
            if self.run==run and self.screen==screen and self.composer.buffer.document==draft:self.show_local_view(result)
            elif self.run==run:self.note('Inspection completed; reopen the requested view when ready.')
        return self.start('Read recorded '+cmd[1:],lambda:self.service.local_view(run,action),ready)
    def input_error(self,text):
        # Slash-led command lists never become sequential actions or model requests.
        # Explicit /ask or /propose carry one reviewed text argument, even multiline.
        stripped=text.strip();folded=stripped.casefold()
        if self.undersized() and folded not in ('/exit','/stop','exit','quit'):return 'Enlarge terminal to at least 56 columns by 16 rows before submitting.'
        if folded.startswith(('/ask ','/propose ')):
            return self.action_blocker('/ask' if folded.startswith('/ask ') else '/propose')
        if any(c in stripped for c in ('\n','\r')) and (stripped.startswith(('/','@')) or any(line.lstrip().startswith(('/','@')) for line in stripped.splitlines())):
            return 'Multiline command-like text retained as draft. Use /ask or /propose for reviewed text.'
        if stripped.startswith('@') and stripped!='@':return 'Literal file reference retained. Use /import followed by a path, or @ then Enter for the picker.'
        if stripped=='/':return None
        if folded=='/inspect' or folded.startswith('/inspect '):
            try:inspectors.parse(stripped)
            except ValueError as exc:return str(exc)
            return self.action_blocker('/inspect')
        if folded.startswith('/transcript '):
            parts=folded.split()
            if not (len(parts)==2 and parts[1].isascii() and parts[1].isdigit() and 1<=len(parts[1])<=18 and int(parts[1])>0):return 'Use /transcript SEQUENCE with a positive journal sequence.'
            return self.action_blocker('/transcript')
        if folded.startswith('/agent-activity '):
            parts=folded.split()
            if not ((len(parts)==2 and parts[1].isascii() and parts[1].isdigit() and len(parts[1])<=18) or (len(parts)==3 and parts[1]=='before' and parts[2].isascii() and parts[2].isdigit() and len(parts[2])<=18)):
                return 'Use /agent-activity, /agent-activity SEQUENCE or /agent-activity before SEQUENCE.'
            return self.action_blocker('/agent-activity')
        if stripped.startswith('/'):
            parsed=route(stripped)
            cmd=parsed.action
            if cmd not in ACTION_MAP and cmd not in LEGACY_COMMANDS:return 'Unknown or incomplete slash command. Complete it with Tab or open Ctrl+P.'
            return self.action_blocker(LEGACY_COMMANDS.get(cmd,cmd))
        parsed=route(stripped)
        if parsed.action in ACTION_MAP:return self.action_blocker(parsed.action)
        return None

    def move_inspector(self,delta):
        if self.undersized() or self.busy or self.projection_stale:return self.note('! Inspector navigation unavailable; reopen current record.')
        if self.inspection_issue:return
        record=self.inspection_record;d=record['descriptor'];page=d['page']+delta;draft=self.composer.buffer.document
        if not 1<=page<=record['page_count']:return
        def read_page():
            try:
                return self.service.move_engineering_inspection(d,page=page),None
            except ContractError as exc:
                return None,str(exc)
        def ready(result):
            if self.run!=d['run_id'] or self.screen!='engineering_inspector' or self.inspection_record is not record:
                return
            view,issue=result
            if issue is not None:
                self.inspection_issue=issue
            elif self.composer.buffer.document==draft:
                self.inspection_record=view
            else:
                return
            self.body.buffer.cursor_position=0
            self.render()
        return self.start('Read next pinned inspection page',read_page,ready)
    def open_context_actions(self):
        if reason:=self.action_blocker('/context-actions'):return self.note('! '+reason)
        run=self.run;profile=self.profile;screen=self.screen;draft=self.composer.buffer.document
        def ready(rows):
            if self.run!=run or self.profile!=profile or self.screen!=screen or self.composer.buffer.document!=draft:return
            self.context_rows=rows;self.contextual_intent=False;self.select_screen('context_actions')
        return self.start('Read contextual actions',lambda:self.service.contextual_actions(run,profile),ready)

    def open_proposals(self):
        if reason:=self.action_blocker('/proposals'):return self.note('! '+reason)
        run=self.run;screen=self.screen
        def ready(h):
            if self.run!=run or self.screen!=screen:return
            self.intent_rows=[e for e in reversed(h['entries']) if e.get('is_proposal')]
            self.select_screen('intent_list')
        return self.start('Read recorded action proposals',lambda:self.service.advisory_history(run),ready)
    def confirm_intent(self):
        if self.undersized():return self.note('! Enlarge terminal before reviewing a decision.')
        review=self.intent_review
        if self.screen!='intent_review' or not review or not review['plan']['eligible'] or self.busy or self.projection_stale or review['plan']['run_id']!=self.run:
            return self.note('! No eligible current action proposal.')
        self.intent_confirmation=copy.deepcopy(review);self.screen='intent_confirm';self.choices=['back','open'];
        if review['plan']['action'] in INTENT_VIEWS and (d:=self.p.get('dispositions',{}).get(review['plan']['proposal_id'],{})).get('receipt_journal_valid',True) and not d.get('receipt_sequence'):
            self.choices+=['record-inspection','record-dismissal']
        self.selected=0;self.render();self.app.layout.focus(self.body)
    def open_details(self):
        if self.screen in ('advisory_review','review','evidence'):
            self.details=not self.details;self.render();return
        self.select_screen('details')
    def confirm_advisory(self):
        if self.undersized():return self.note('! Enlarge terminal before reviewing a decision.')
        if self.screen!='advisory_review' or not self.advisory_pending or self.busy or self.projection_stale or self.advisory_pending['plan']['run_id']!=self.run:
            return self.note('! No current advisory review to send.')
        self.advisory_confirmation=copy.deepcopy(self.advisory_pending);self.screen='advisory_confirm';self.choices=['back','send','inspect'];self.selected=0;self.render();self.app.layout.focus(self.body)
    def install_projection(self,p):
        if self.p.get('run')==p.get('run') and (p.get('transcript') or {}).get('latest_sequence',0)>(self.p.get('transcript') or {}).get('latest_sequence',0) and (self.screen!='activity' or not self.follow):self.pending_updates=True
        self.p=p;self.run=p['run'];self.initialized=True;self.projection_stale=False;self.read_error=''
        self.projection_revision+=1
    def open_archive(self,sequence=None):
        run=self.run;screen=self.screen
        def ready(page):
            if self.run!=run or self.screen!=screen:return
            self.archive_page=page;self.archive_stack=[];self.body_positions.pop('conversation_archive',None)
            self.select_screen('conversation_archive')
        self.start('Read recorded conversation',lambda:self.service.conversation_page(run) if sequence is None else self.service.conversation_at(run,sequence),ready)
    def archive_move(self,*,older):
        page=self.archive_page
        if self.busy or not page or self.screen!='conversation_archive':return
        if older:
            before=page['older_before']
            if before is None:return
            stack=self.archive_stack+[page['before']]
        else:
            if not self.archive_stack:return
            before=self.archive_stack[-1];stack=self.archive_stack[:-1]
        run=self.run
        def ready(new):
            if self.run==run and self.screen=='conversation_archive' and self.archive_page is page:
                self.archive_stack=stack;self.archive_page=new;self.body_positions.pop('conversation_archive',None)
                self.body.buffer.cursor_position=0;self.render()
        self.start('Read conversation page',lambda:self.service.conversation_page(run,before=before,through=page['through']),ready)
    def submit(self,text):
        if not text:return
        stripped=text.strip()
        if error:=self.input_error(stripped):return self.note('! '+error)
        if stripped.casefold()=='/inspect' or stripped.casefold().startswith('/inspect '):
            kind,file,page=inspectors.parse(stripped);run=self.run;screen=self.screen;draft=self.composer.buffer.document
            def ready(view):
                if self.run==run and self.screen==screen and self.composer.buffer.document==draft:
                    self.inspection_record=view;self.body_positions.pop('engineering_inspector',None);self.select_screen('engineering_inspector')
                elif self.run==run:self.note('Inspection completed; reopen the requested view when ready.')
            return self.start('Read exact recorded engineering artifact',lambda:self.service.engineering_inspection(run,kind,file,page),ready)
        if stripped.casefold().startswith('/transcript '):return self.open_archive(int(stripped.split()[1]))
        if stripped.casefold().startswith('/propose '):return self.ask(stripped[9:].strip(),propose=True)
        if stripped.casefold().startswith('/ask '):return self.ask(stripped[5:].strip())
        if stripped.casefold()=='/agent-activity' or stripped.casefold().startswith('/agent-activity '):
            parts=stripped.casefold().split();kwargs={}
            if len(parts)==2:kwargs['sequence']=int(parts[1])
            elif len(parts)==3:kwargs['before']=int(parts[2])
            run=self.run;screen=self.screen
            def ready(view):
                if self.run==run and self.screen==screen:
                    self.agent_activity=view;self.body_positions.pop('agent_activity',None);self.select_screen('agent_activity')
            return self.start('Read recorded agent activity',lambda:self.service.activity_records(run,**kwargs),ready)
        intent=route(text);cmd=LEGACY_COMMANDS.get(intent.action,intent.action)
        if cmd in ACTION_MAP and (reason:=self.action_blocker(cmd)):return self.note('! '+reason)
        if cmd in ('/requirements','/diagnostics','/evidence','/report'):return self.open_local_view(cmd)
        if cmd=='/context-actions':return self.open_context_actions()
        if cmd=='/proposals':return self.open_proposals()
        if cmd in ('/transcript','/advice-details','/agent-activity'):
            if reason:=self.action_blocker(cmd):return self.note('! '+reason)
            if cmd=='/transcript':return self.open_archive()
            run=self.run;screen=self.screen
            def ready(h):
                if self.run==run and self.screen==screen:
                    self.advice_rows=list(reversed(h['entries']));self.select_screen('advice_list')
            return self.start('Read exact advisory record index',lambda:self.service.advisory_history(run),ready)
        if cmd=='/propose':
            if self.advisory_pending:return self.select_screen('advisory_review')
            if reason:=self.action_blocker(cmd):return self.note('! '+reason)
            if self.composer.text:return self.note('Finish or clear your current draft; use /propose followed by the objective.')
            self.select_screen('activity');self.composer.buffer.set_document(Document('/propose ',9));return self.note('Describe your engineering objective. Review disclosure, then the proposed operation.')
        if cmd=='/ask':
            if self.advisory_pending:return self.select_screen('advisory_review')
            if reason:=self.action_blocker(cmd):return self.note('! '+reason)
            if self.composer.text:return self.note('Finish or clear your current draft; use /ask followed by the question.')
            self.select_screen('activity');self.composer.buffer.set_document(Document('/ask ',5));return self.note('Type your question. You will review the exact disclosure before Codex receives it.')
        if cmd=='/conversation-history':
            if reason:=self.action_blocker(cmd):return self.note('! '+reason)
            run=self.run;screen=self.screen
            def ready(h):
                if self.run==run and self.screen==screen:
                    self.advisory_history_record=h;self.select_screen('conversation_history')
            return self.start('Read recorded advice',lambda:self.service.advisory_history(run),ready)
        if cmd in ('/','/help') or text.strip().casefold()=='help':return self.open_actions()
        if cmd=='/import' and intent.argument is not None:return self.import_selected(intent.argument)
        if cmd=='/import' or text.strip()=='@':return self.open_files()
        if cmd in ('/sessions','/resume'):return self.open_sessions()
        if cmd=='/permissions':return super().submit('/permissions')
        if cmd in ('/implement','/example'):return self.open_fixture()
        if cmd=='/continue':return self.advance()
        if cmd in ('/status','/activity'):return self.select_screen('activity')
        if cmd=='/recovery':
            if reason:=self.action_blocker(cmd):return self.note('! '+reason)
            def ready(record):
                self.recovery_record=record;self.select_screen('recovery')
            return self.start('Inspect recovery eligibility',self.service.recovery_review,ready)
        if cmd in ('/write-check','/export-diagnostics','/provenance'):
            if reason:=self.action_blocker(cmd):return self.note('! '+reason)
            run=self.run
            if cmd=='/write-check':
                tid=self.p['trial']['id']
                def ready(r):
                    if r['state']=='PREPARED':self.review_plan('probe',r)
                    else:self.note('Write check already '+r['state'].lower()+'. Inspect Operational diagnostics.')
                return self.start('Prepare write-check review',lambda:self.service.prepare_write_check(tid),ready)
            if cmd=='/provenance':return self.start('Inspect instruction provenance',lambda:self.service.provenance(run),self.show_provenance)
            return self.start('Export categorical diagnostics',lambda:self.service.export_diagnostics(run),lambda path:self.note('Diagnostic summary saved: '+path))
        if cmd.startswith('/') or text.strip().casefold() in ('exit','quit'):return super().submit(cmd if cmd.startswith('/') else text)
        if stripped.endswith('?') or stripped.casefold().startswith(('why ', 'how ', 'what ', 'which ', 'explain ', 'can you ', 'is ', 'are ')):
            self.select_screen('activity');return self.ask(stripped)
        if self.screen=='activity' and self.run:return self.ask(stripped,propose=True)
        self.record('You',text);self.record('SEH','Free-form actions cannot authorize work. Return to conversation or choose Plan an action.');self.select_screen('activity')
    def action_blocker(self,cmd):
        if self.undersized() and cmd not in ('/exit','/stop'):return 'Enlarge terminal to at least 56 columns by 16 rows'
        if self.p.get('state_mode')=='STAGED' and cmd in ('/ask','/propose','/continue','/implement','/import','/write-check'):
            return 'Staged history is inspection only. Use a fresh session for new work.'
        if cmd in ('/requirements','/diagnostics','/evidence','/report'):
            if not self.initialized or self.projection_stale or self.busy or not self.run or self.p.get('run')!=self.run:return 'Wait for current saved session and owned operation'
            if cmd=='/evidence' and (self.p.get('check') or {}).get('state') not in ('SUPPORTED','REJECTED','INCONCLUSIVE'):return 'No current recorded verification evidence'
        if cmd in ('/ask','/propose','/proposals','/context-actions','/conversation-history','/transcript','/advice-details','/agent-activity','/inspect'):
            if not self.initialized or self.projection_stale or self.busy or self.p.get('run')!=self.run:return 'Wait for current saved session and owned operation'
            if not self.run:return 'Open or resume a specification first'
            if cmd in ('/ask','/propose') and self.p.get('active'):return 'An active or uncertain operation is recorded; no model dispatch'
            if cmd in ('/ask','/propose') and self.p.get('advisory',{}).get('remaining',1)<=0:return 'Advisory request budget exhausted'
        if cmd in ('/write-check','/diagnostics','/export-diagnostics','/provenance','/recovery') and (not self.initialized or self.projection_stale or self.busy):return 'Wait for current saved state and owned operation'
        if cmd=='/write-check':
            if self.p.get('active'):return 'An active or uncertain operation is recorded'
            if not self.p.get('trial') or self.p['trial']['state']!='PREPARED':return 'Prepare an implementation review first'
        reason=super().action_blocker(cmd)
        if reason:return reason
        if cmd in ('/implement','/import','/continue') and not self.initialized:return 'Reading saved state; try after refresh'
        if cmd in ('/implement','/import') and self.p.get('active'):return 'An active or uncertain execution is recorded; reconcile it first'
        if cmd=='/continue' and self.p.get('run') and self.p.get('snapshot',{}).get('contract') is None:return 'General implementation is not authorized in this preview'
        return None
    def transcript(self):
        p=self.p;t=p.get('trial');c=p.get('check');snap=p.get('snapshot',{});out=[]
        if p.get('state_mode')=='STAGED':
            out=['', '# Historical records · inspection only',
                 '  Saved approvals belong to the historical session.',
                 '  Open /inspect source to read the saved specification.', '']
        elif not p.get('run'):
            out=['', '# What would you like to build?', 'Open a design specification or qualify the local Codex workflow.', '',
                 '• Run qualification     Create a disposable project', '• Open specification   Browse Markdown files', '• Saved sessions        Resume earlier work', '',
                 'Current directory: '+plain(str(Path.cwd()),180),'· The directory is not an authorized implementation target.', '',
                 'General project execution is not authorized.','']
        else:
            out=['', '# '+('Safe cleanup qualification' if snap.get('contract') else 'Specification collection'),
                 '· Production acceptance: NOT EVALUATED', '']
            general=snap.get('general')
            if general:
                count=general.get('document_count');excluded=general.get('excluded_non_markdown')
                if type(count) is int and isinstance(excluded,list):
                    n=len(excluded)
                    out += [f'· {count} document'+('' if count==1 else 's')+' imported · '+f'{n} non-Markdown file'+('' if n==1 else 's')+' excluded',
                            '  Use /inspect source to review recorded paths and identities.','']
                if general.get('execution_plan'):
                    out+=['  Open /inspect plan for scheduling and dependencies.','']
            if c and c['state']=='SUPPORTED':
                cases=((c.get('evidence') or {}).get('candidate') or {}).get('scenarios',{})
                out+=['✓ Scoped verification supported',f'  {len(cases)} recorded scenario results · Open verification evidence to inspect.','']
            elif c and c['state']=='REJECTED':out+=['! Candidate rejected by independent verification','  Continue work prepares a new reviewed repair if budget permits.','']
            elif c:out+=['# Verification '+c['state'].lower().replace('_',' '),'']
            elif t and t['state']=='FAILED':
                result=t.get('result') or {};out+=['! Implementation did not produce an accepted candidate', '  '+plain(result.get('capture_detail') or result.get('capture_error') or (('Abandoned after reviewed reconciliation; no implementation support established.') if result.get('recovery_ref') else 'Inspect execution observations'),240),'  Review engineering access and technical details before retrying.','']
            elif t and t['state']=='CAPTURED':out+=['✓ Implementation captured','  Independent verification has not yet been established.','']
            elif t:out+=['# Implementation '+t['state'].lower().replace('_',' '),'']
            elif not (snap.get('general') or {}).get('implementation_batch'):out+=['✓ Specification imported','  Review and authorization remain outstanding.','']
            batch=(snap.get('general') or {}).get('implementation_batch')
            if batch:
                out+=['# Recorded implementation batch: '+plain(batch.get('state','unknown'),80),
                      '  Open /inspect workers for recorded attempts and worker outcomes.']
                if batch.get('state')=='CAPTURED':
                    out+=['  Open /inspect readiness to check the saved result and its evidence.']
                out+=['  Production acceptance remains not evaluated.','']
            if t:
                execution=(t.get('result') or {}).get('execution') or {}
                if type(execution.get('elapsed_ms')) is int:
                    out+=['· Implementation process: '+str(execution['elapsed_ms'])+' ms · exit '+str(execution.get('exit_code','unknown'))]
                failures=p.get('reported_diagnostic_counts',{}).get('REPORTED_COMMAND_FAILURE',0)
                if failures:out+=['! '+str(failures)+' reported command failure(s); inspect /agent-activity. Not a candidate verdict.']
            probe=p.get('write_probe')
            if probe:
                observation=(probe.get('result') or {}).get('execution') or {}
                out+=['· Agent write check: '+probe['state']+' (separate repository only).'+(' '+str(observation['elapsed_ms'])+' ms.' if type(observation.get('elapsed_ms')) is int else '')]
            if probe and probe['state']=='FAILED' and t and t['state']=='PREPARED':out+=['! This trial cannot be approved after a failed check. Review or discard the trial, then select an authorized profile for a new preparation.']
            out += ['· '+str(p.get('remaining',0))+' of 3 trial preparations remaining (discarded plans count).']
            if p.get('event_count',0)>len(p.get('events',[])):out+=['· Showing '+str(len(p.get('events',[])))+' of '+str(p['event_count'])+' durable events; earlier events omitted from this view.']
            if p.get('active') and not self.busy:out+=['! Active or uncertain execution recorded; no automatic replay.']
            if self.advisory_pending:out+=['! Unsent request ready for review. Open Ask about this session or Plan an action.']
            advice=p.get('advisory',{})
            out+=['· '+str(advice.get('total',0))+' reviewed requests · '+str(advice.get('remaining',0))+' remaining.','']
        # Transient excerpts are explicitly separate, never interleaved as if
        # they were durable user messages or accepted model results.
        # Only explicit local instructions/notices belong here. Backend reports are grouped below.
        local_history=[(role,txt) for role,txt in self.history if role in ('You','SEH')]
        if local_history:
            out+=['LOCAL EXCERPTS  /  not durable conversation','']
            visible=6 if self.busy else 2
            if len(local_history)>visible:out+=['· Latest '+str(visible)+' of '+str(len(local_history))+' retained local excerpts.']
            for role,txt in local_history[-visible:]:
                out+=[('You  ·  local instruction' if role=='You' else 'SEH  ·  local notice' if role=='SEH' else role)]+quoted(txt,1200)+['']
        if self.live_omitted or self.history_dropped:out+=['· '+str(self.live_omitted+self.history_dropped)+' transient records dropped.']
        if p.get('run'):out+=conversation_items.lines(p.get('transcript'),p.get('dispositions'))
        if self.busy:out+=self.progress_lines()
        elif self.history and self.history[-1][0]=='SEH' and self.last_notice_sequence==(p.get('transcript') or {}).get('latest_sequence'):
            out+=['','SEH  ·  latest local notice']+quoted(self.history[-1][1],300)
        if not self.busy and self.last_duration:out+=['· Last local operation: '+plain(self.last_duration[0],120)+' · elapsed '+self.last_duration[1]]
        if hint:=conversation_items.recommendation(p,stale=self.projection_stale,busy=self.busy):out+=[hint]
        return out
    def advisory_lines(self,entries,generation,*,compact=False):
        lines=[]
        for entry in entries:
            lines+=['You  ·  reviewed objective' if entry.get('is_proposal') else 'You  ·  reviewed question']+quoted(entry['question'],300 if compact else 4000)
            older=not entry.get('matches_current_facts',entry['based_on_generation']==generation)
            lines+=['Codex · advisory only — '+('earlier state snapshot' if older else 'reviewed state snapshot')]
            response=entry.get('response')
            if response:
                lines+=quoted(response['answer'],1200 if compact else 6000)
                lines+=['· Limits:']+[line for x in (response['limitations'][:1] if compact else response['limitations']) for line in quoted(x,400)]
                if compact and len(response['limitations'])>1:lines+=['· Additional limitations in Recorded advice.']
                if entry.get('is_proposal'):lines+=['· Proposed (not authorized): '+INTENT_LABELS[response['proposed_action']]]
                if response['suggested_view']!='none':lines+=['· Suggested inspector (not executed): '+response['suggested_view']]
            else:
                lines+=['· Request '+entry['state'].lower()+'; no answer accepted.']
                if entry.get('reason'):lines+=['· '+plain(entry['reason'].replace('_',' '),300)]
            lines+=['']
        return lines
    def render(self):
        p=self.p;t=p.get('trial');c=p.get('check');snap=p.get('snapshot',{});lines=[]
        if self.screen=='activity':lines=self.transcript()
        elif self.screen=='actions':
            lines=['# Choose an action','Search titles, descriptions or aliases.','']
            for i,cmd in enumerate(self.choices):
                a=ACTION_MAP[cmd];lines += [('› ' if self.selected==i else '  ')+a.title, '  '+(('Unavailable: '+self.action_blocker(cmd)) if self.action_blocker(cmd) else a.summary)]
            if not self.choices:lines+=['No actions match. Change your search.']
        elif self.screen=='files':
            lines=['# Open specification',picker_label(self.file_dir),'Select Markdown source, not a target workspace.',
                   'Hidden entries, symlinks and other files are not shown.',
                   'Folder import includes hidden and nested Markdown;',
                   'unsupported entries may be excluded or rejected.','']
            if self.file_error:lines+=['! '+self.file_error]
            for i,r in enumerate(self.choices):
                label=picker_label(r.label)
                if r.kind=='select' and r.path==self.file_dir:
                    label+=': '+picker_label(r.path)
                lines.append(('› ' if i==self.selected else '  ')+label)
            if not self.choices and not self.file_error:lines+=['No matches in the scanned entries. Change your search.']
            if self.file_truncated:lines+=['! Directory listing limited; search or navigate to a smaller folder.']
        elif self.screen=='permissions':
            lines=['# Engineering access','Choose the requested profile for the next preparation.','']
            if self.permission_continuation:
                lines+=['Enter prepares a trial and uses one preparation from this session’s limit.',
                        'Preparation does not authorize execution; review comes next.','']
            descriptions={'workspace-write':'Request workspace edits using the selected Codex profile.', 'configured':'Inherit Codex configuration; access may be read-only.', 'native-full-access':'Ordinary host privileges. No sandbox containment.'}
            for i,(key,title) in enumerate(PROFILES.items()):lines += [('› ' if i==self.selected else '  ')+title,'  '+descriptions[key],'']
            lines+=['! Effective write capability is not independently attested.','Approval policy inherited · no automatic escalation.']
        elif self.screen=='sessions':
            lines=['# Saved sessions','Resume without repeating completed work.','']
            for i,r in enumerate(self.choices):lines += [('› ' if i==self.selected else '  ')+r['created'][:19].replace('T',' ')+'  '+r['id'][:12]+(' · current' if r['id']==self.run else '')]
            if not self.choices:lines+=['No saved sessions.']
        elif self.screen=='advisory_review' and self.advisory_pending:
            plan=self.advisory_pending['plan'];packet=plan['packet']
            proposal='intent_context' in packet
            lines=['# Review your objective' if proposal else '# Review your question','Proposal only · no execution or acceptance' if proposal else 'Advisory response only · no implementation or acceptance',
                   '! Sends reviewed information to configured Codex service; usage may apply.',
                   '! Read-only requested, not a privacy or containment boundary.',
                   'Question, previous advice and response retained locally. Do not include secrets.','',
                   'OBJECTIVE' if proposal else 'QUESTION']+quoted(packet['question'],4000)+['','REVIEWED INFORMATION']
            labels={'generation':'Session generation','scope':'Specification scope','semantic_status':'Semantic status','production_acceptance':'Production acceptance',
                    'source_bytes':'Source bytes','source_span_count':'Source span count','trial_state':'Implementation trial','verification_state':'Verification campaign',
                    'scenario_count':'Recorded scenarios','remaining_trial_preparations':'Trial preparations remaining','recorded_active_operations':'Active operations',
                    'implementation_dispatch':'Production dispatch','trust':'Assurance profile','source_semantic_completeness':'Semantic completeness',
                    'fixture_obligation_count':'Fixture obligations','observed_agent_exit_code':'Observed agent exit','capture_failed':'Capture failed','reported_diagnostics':'Reported diagnostic categories'}
            for key,value in packet['recorded_facts'].items():
                if isinstance(value,dict):text=', '.join(f'{k}: {v}' for k,v in value.items()) or 'None recorded'
                else:text='Not recorded' if value is None else str(value)
                lines+=[labels.get(key,key)+': '+plain(text,500)]
            ec=packet.get('evidence_context')
            if ec:
                from .evidence_context import review_lines
                lines+=['']+review_lines(ec)
            if proposal:
                lines+=['','AVAILABLE ACTIONS (controller-selected)']+[x for x in packet['intent_context']['available_actions'].values()]
            selection=packet.get('history_selection')
            if selection:lines+=['','HISTORY DISCLOSURE',str(selection['included_turns'])+' of '+str(selection['eligible_answered_turns'])+' accepted turns included; maximum '+str(selection['maximum_turns'])+'.','Only reviewed context; no raw execution excerpts. Press 0–3 to choose the maximum number of recent accepted turns.']
            prior=packet['previous_advisory_turn']
            if prior:
                lines+=['','PREVIOUS TURNS INCLUDED IN THIS REQUEST']
                for x in prior:
                    lines+=['Earlier question']+quoted(x['question'],4000)+['Earlier advisory answer']+quoted(x['response']['answer'],6000)
                    lines+=['Earlier limitations']+[line for v in x['response']['limitations'] for line in quoted(v,400)]
                    lines+=['Earlier suggested view: '+x['response']['suggested_view'], 'Earlier generation: '+str(x['based_on_generation']), 'Matches current facts: '+str(x['matches_current_facts'])]
            else:lines+=['· No previous conversation sent.']
            lines+=['','! Uses configured Codex service and consumes usage.',
                   '! Read-only access requested. Codex may read files or use configured tools; not a privacy boundary.',
                   'Question and prior advice are passed to Codex and recorded locally with the response. Do not include secrets.',
                   'SEH does not automatically select source text, paths, raw execution output or credentials.',
                   'Exact disclosure available via F4 or the send decision. Enter opens options. Esc cancels.']
            if self.details:lines+=['','EXACT DISCLOSURE']+quoted(plan['prompt'],len(plan['prompt']))
        elif self.screen=='advisory_confirm':
            plan=(self.advisory_confirmation or {}).get('plan')
            proposal=bool(plan and 'intent_context' in plan['packet'])
            lines=['# Confirm sending objective' if proposal else '# Confirm sending question','Review the disclosure before deciding.','']
            if plan:
                preview=plan['question'].replace('\n', r'\n')
                lines+=['Objective preview' if proposal else 'Question preview', *quoted(preview,96), '']
            lines+=['! One model request; reviewed question and facts sent to configured Codex service.',
                   '! Read-only requested, not a privacy or containment boundary.',
                   'Local history retained; no action or acceptance authority.','']
            for i,label in enumerate(['Return to review','Send exact reviewed objective' if proposal else 'Send exact reviewed question','Inspect exact request']):lines+=[('› ' if self.selected==i else '  ')+label]
        elif self.screen=='context_actions':
            lines=['# Contextual actions','Local typed subjects · selection opens inspection or a separate review.','']
            for i,entry in enumerate(self.context_rows):
                lines+=[('› ' if i==self.selected else '  ')+entry['label']+' · '+entry['effect'].replace('_',' ')]
                if entry['blocker']:lines+=['! '+entry['blocker']]
                else:lines+=['· Exact subject: '+entry['identity'][:16]]
            if not self.context_rows:lines+=['No contextual actions available.']
        elif self.screen=='intent_list':
            lines=['# Recorded action proposals','Select an answered proposal for independent validation.','']
            for entry in self.intent_rows:
                if entry['state']=='ANSWERED':
                    i=self.choices.index(entry['id']);lines+=[('› ' if i==self.selected else '  ')+INTENT_LABELS[entry['response']['proposed_action']]+(' · earlier facts' if not entry['matches_current_facts'] else '')]+quoted(entry['question'],300)
                    d=p.get('dispositions',{}).get(entry['id'])
                    if d:lines+=['· Disposition: '+d['state']+' — '+d['reason']]
                else:lines+=['· '+entry['state'].lower()+' — no proposal available']+quoted(entry['question'],300)
            if not self.intent_rows:lines+=['No proposals recorded. Describe an objective or choose Plan an action.']
        elif self.screen=='intent_review' and self.intent_review:
            plan=self.intent_review['plan'];lines=['# Review action proposal','Controller validation · preparation/navigation only','', 'USER OBJECTIVE']+quoted(plan['instruction'],4000)
            lines+=['','MODEL PROPOSAL',plan['label']]+quoted(plan['explanation'],6000)
            lines+=['','MODEL LIMITATIONS']+[line for x in plan['limitations'] for line in quoted(x,400)]
            lines+=['','LOCAL SUBJECT',plain(plan['run_id'],120)]
            if plan.get('inspection_subject'):
                subject=plan['inspection_subject'];lines+=['Inspection generation: '+str(subject['generation']),'Subject binding: '+subject['binding']]
                if subject.get('check_id'):lines+=['Verification: '+subject['check_id'],'Evidence digest: '+(subject.get('evidence_ref') or {}).get('sha256','unavailable')]
            if plan['subject']:lines+=[plain(plan['subject']['id'],120), 'State: '+plan['subject']['state'],'Plan digest: '+plan['subject']['plan_ref']['sha256']]
            if plan['profile']:lines+=['Requested access (local selection): '+PROFILES[plan['profile']]]
            if plan['eligible']:lines+=['✓ Eligible for a separately reviewed handoff.','Enter opens a decision. Any prepared operation needs its normal authorization.']
            else:lines+=['! '+x for x in plan['blockers']]
            lines+=['','No execution, acceptance, permission escalation or recovery authority.']
        elif self.screen=='intent_confirm':
            plan=self.intent_confirmation['plan'];lines=['# Confirm action handoff',plan['label'],'', 'No implementation or verification launch. Separate approval still required.','']
            if plan['profile']:lines+=['Requested access: '+PROFILES[plan['profile']]]
            labels={'back':'Return to review','open':'Open exact reviewed action','record-inspection':'Review optional receipt and open','record-dismissal':'Review optional receipt and dismiss'}
            for i,choice in enumerate(self.choices):lines+=[('› ' if self.selected==i else '  ')+labels[choice]]
        elif self.screen=='navigation_confirm' and self.navigation_review:
            packet=self.navigation_review;plan=packet['plan']
            effect=('Record this dismissal. The original proposal stays in history.' if plan['decision']=='dismissed'
                    else 'Read the selected local view before recording this decision.')
            lines=['# Review local navigation receipt','Optional immutable local metadata; no model call or execution permission.',
                effect,
                'Decision: '+plan['decision'],'Proposal: '+plan['proposal_id'],'Action: '+INTENT_LABELS[plan['action']],
                'Exact review: '+plan['handoff_sha256'],'Subject binding: '+plan['subject']['binding'],
                'No prompt, answer or retained activity text copied into receipt. One decision per proposal.','']
            for i,label in enumerate(['Return without recording','Record exact reviewed decision']):lines+=[('› ' if self.selected==i else '  ')+label]
        elif self.screen=='conversation_archive' and self.archive_page:
            page=self.archive_page
            lines=['# Conversation archive','Recorded through event #'+str(page['through'])+' · freshness assessed at generation '+str(page['generation']),
                   'Use ← older / → newer; Esc returns to the live conversation.','']
            latest=(p.get('transcript') or {}).get('latest_sequence',0)
            if latest>page['through'] or snap.get('generation')!=page['generation']:
                lines+=['! Newer state exists; reopen archive to refresh. No action authority.','']
            lines+=conversation.lines(page,legacy=page['before'] is None)
        elif self.screen=='advice_list':
            lines=['# Exact advisory records','Select a record to inspect its original reviewed disclosure and outcome. Local only.','']
            for i,e in enumerate(self.advice_rows):
                lines+=[('› ' if i==self.selected else '  ')+e['state']+' · '+e['id']]+quoted(e['question'],300)
            if not self.advice_rows:lines+=['No reviewed advisory records.']
        elif self.screen=='advice_detail' and self.advice_detail:
            rec=self.advice_detail
            lines=['# Exact advisory record','Local reviewed disclosure and immutable references. No action or acceptance authority.','! May contain sensitive text supplied in earlier approved requests.','']
            if rec['result']:
                lines += conversation.observation_lines(conversation.observation(rec['result'])) + ['']
            record = pretty(rec)
            lines += quoted(record, len(record))
        elif self.screen=='agent_activity' and self.agent_activity is not None:
            lines=activity.lines(self.agent_activity)
        elif self.screen=='conversation_history':
            h=self.advisory_history_record or {};lines=['# Recorded advice','Only authorized advisory requests. No acceptance authority.','']+self.advisory_lines(h.get('entries',[]),snap.get('generation'))
            if not h.get('entries'):lines+=['No recorded questions.']
            lines+=['· '+str(h.get('total',0))+' recorded questions.']
        elif self.screen=='review' and self.review:
            plan=self.review['plan'];lines=['# '+('Review implementation' if self.kind=='trial' else 'Review agent write check' if self.kind=='probe' else 'Review generated code'),'']
            lines+=['Reviewed subject: '+plain(self.review.get('id','unavailable'),200),
                    'Plan SHA-256: '+plain((self.review.get('plan_ref') or {}).get('sha256','unavailable'),128),'']
            if self.kind=='trial':
                lines+=['Disposable qualification · consumes Codex usage','Requested access: '+PROFILES[plan['backend']['profile']],'Approval policy: '+plan['backend']['approval_policy'],'Backend: '+plan['backend']['version'], 'Effective write capability not independently attested.','Workspace: disposable qualification repository','', 'REQUIRED OBLIGATIONS']
                for x in plan['context']['payload']['candidate_contract']['obligations']:lines += [x['id'],*quoted(x['statement'],10000)]
                probe=self.review_write_probe(self.review)
                if probe:
                    lines+=['','Write check: '+probe['state']+' · separate repository only']
                    if probe['state']=='FAILED':lines+=['! Approval blocked. Discard the unlaunched trial before preparing another.']
                    elif probe['state']=='PREPARED':lines+=['! Finish or discard the separately reviewed write check first.']
                else:lines+=['','Optional: choose Check agent write access before approval.']
                lines+=['','Verification is separately authorized after capture.','Default: metadata-only persistent activity; local transient excerpts may contain sensitive content.','Optional separate retention approval: agent messages, command and output excerpts, tool/server names.','4 KiB per field / 256 KiB per operation / 1 MiB per session; UTF-8 bytes.','! Retained text may contain secrets; immutable local record, no secure erase or automatic export/disclosure. Owner-only state required.']
            elif self.kind=='probe':
                lines+=['Separate disposable diagnostic · consumes Codex usage','Requested access: '+PROFILES[plan['backend']['profile']], 'Timeout: '+str(plan['timeout_seconds'])+' seconds','Only a regular marker file should be created.','The result is not target-workspace or containment attestation.','No implementation follows automatically.','']+quoted(plan['prompt'],len(plan['prompt']))
            else:
                lines+=['! Native execution uses ordinary OS-user privileges; no containment.','Review every byte before approving.','', 'EXACT CANDIDATE',
                        'Control characters escaped for display; F4 contains recorded hex bytes.']
                # Never truncate the reviewed code; quote all lines without markup interpretation.
                code=bytes.fromhex(plan['code_hex']).decode('utf-8','backslashreplace');lines+=quoted(code,len(code))
                cases=plan['campaign']['cases'] if 'campaign' in plan else [{'scenario':plan['scenario'],'oracles':plan['oracles']}]
                lines+=['',f'REQUIRED SCENARIOS · {len(cases)} total']
                for i,case in enumerate(cases,1):
                    lines+=[f'{i}/{len(cases)} · '+case['scenario']['id'],*quoted(repr(case['scenario']['argv']),5000)]+[o['type']+' = '+plain(repr(o['expected']),5000) for o in case['oracles']]
            lines+=['','Production acceptance: NOT EVALUATED','Enter opens a separate approval decision. F9 offers discard.']
            if self.details:lines+=['','FULL IMMUTABLE CONTRACT',safe(pretty(plan))]
        elif self.screen=='confirm':
            label='Approve exact plan & start' if self.confirm_kind=='approve' else 'Discard unlaunched plan'
            probe=self.review_write_probe(self.confirmation) if self.confirm_kind=='approve' else None
            blocked=write_probe.blocks_trial(probe)
            title='Approval blocked' if blocked else 'Confirm authorization' if self.confirm_kind=='approve' else 'Confirm discard'
            lines=['# '+title,'',
                   'Reviewed subject: '+(self.confirmation or {}).get('id','unavailable'),
                   'Plan SHA-256: '+plain(((self.confirmation or {}).get('plan_ref') or {}).get('sha256','unavailable'),128),'']
            if self.confirm_kind=='approve' and self.kind=='check':lines+=['! Runs reviewed code with native OS-user access.','']
            if self.confirm_kind=='approve' and self.kind in ('trial','probe') and (self.confirmation or {}).get('plan',{}).get('backend',{}).get('profile')=='native-full-access':lines+=['! Requests native full access; no containment.','']
            if blocked:
                lines += ['! Write check '+probe['state'].lower()+'.',
                          'Review the prepared check before continuing.' if probe['state']=='PREPARED' else
                          'Return to the implementation review for the available next actions.', '']
            labels={'back':'Return to review','confirm':label,
                    'write-check':'Review prepared write check' if probe and probe['state']=='PREPARED' else 'Prepare optional write check',
                    'retain-confirm':'Approve exact plan & separately retain bounded activity text'}
            if 'retain-confirm' in self.choices and not blocked:
                lines+=['Optional text retention: '+activity.review(self.confirmation)['sha256'],
                    'Scope: one disposable trial; agent messages, command/output excerpts, tool/server names.',
                    '! May retain secrets permanently in local immutable journal artifacts. 4 KiB/field, 256 KiB/trial; no automatic export or model disclosure.','']
            for i,choice in enumerate(self.choices):
                label='Unavailable while the write check blocks approval' if blocked and choice in ('confirm','retain-confirm') else labels[choice]
                lines+=[('› ' if self.selected==i else '  ')+label]
        elif self.screen=='engineering_inspector':lines=inspectors.render(self.inspection_record,issue=self.inspection_issue)
        elif self.screen=='evidence':
            record=self.evidence_record or c or p.get('last_check')
            lines=evidence_lines(record,narrow=self.narrow())
            if self.evidence_record:
                current=c and c.get('id')==record.get('id') and c.get('evidence_ref')==record.get('evidence_ref') and c.get('state')==record.get('state')
                lines+=['','· Pinned read-only snapshot; reopen evidence to refresh.', '· Current subject matches pinned evidence' if current and not self.projection_stale else '! Current subject differs or freshness unavailable.']
            if self.details and record:lines+=['','TECHNICAL RECORD',safe(pretty(record))]
        elif self.screen=='report':
            r=getattr(self,'report_preview',{});d=r.get('scoped_diagnostic');lines=['# Conformance report','Read-only snapshot · separate assurance scopes','', 'PRODUCTION ACCEPTANCE: NOT EVALUATED','Outcome: '+r.get('outcome','INCOMPLETE')]+['! '+plain(x,400) for x in r.get('blockers',[])]+['','SCOPED DIAGNOSTIC', (d['state']+' · '+d['qualification_scope']) if d else 'No scoped diagnostic recorded.','· Inspection does not advance the authority generation.']
        elif self.screen=='source':lines=['# Original specification','Imported source · control characters escaped for display.',
                                           'For byte anchors and source identities, use /inspect source.','']+quoted(getattr(self,'source_text',''),len(getattr(self,'source_text','')))
        elif self.screen=='diagnostics':
            d=getattr(self,'operational_record',{});lines=['# Operational diagnostics','Observed facts and reported causes are distinct.','']
            for f in d.get('findings',[]):lines+=['! '+f['code']+' · '+f['certainty'],f['message'],'Next: '+f['next_action'],'']
            if not d.get('findings'):lines+=['No categorized finding in the selected observation scope.','']
            w=d.get('event_window',{});lines+=['Durable event window: '+str(w.get('shown',0))+' of '+str(w.get('total',0)),'Raw agent transcript not retained. Export diagnostic summary for categorical evidence.']
        elif self.screen=='recovery_confirm':
            r=(self.recovery_confirmation or {}).get('plan',{})
            bases={'same_boot_release_not_authorized':'Durable gate: no model release was authorized.','same_boot_scoped_terminal_receipt':'Durable receipt: scoped transport termination observed.','same_boot_scoped_worker_receipts':'Durable worker receipts: scoped termination or unreleased gates observed.','changed_boot_same_machine_observed':'Observed changed boot on the same machine.'}
            lines=['# Confirm abandonment','! Unknown or unresolved effects? Return to review.','']
            for item in r.get('items',[]):
                operation=item.get('operation',{})
                lines += [plain(operation.get('kind','Operation'),80)+' · recorded state '+plain(operation.get('state','unknown'),80),
                          plain(operation.get('id','unknown'),120),bases.get(item.get('assessment'),'Inspect exact recorded recovery basis.'),
                          *recovery_composition_lines(item,exact=True),'']
            lines += ['! Review possible external effects, surviving/restarted services and repository changes before deciding.','If effects are unknown or unresolved, return to review.','This is not verification, a rollback, or proof of containment.','Pending plans to discard: '+str(len(r.get('pending_plans',[]))),'No process signals, Git changes, or automatic execution.','']
            labels=['Return to review','Effects reviewed; none known to block abandonment']
            for i,label in enumerate(labels):lines+=[('› ' if self.selected==i else '  ')+label]
        elif self.screen=='recovery':
            r=(getattr(self,'recovery_record',None) or {}).get('plan',{});lines=['# Recovery review','Read-only ownership and readiness inspection.','']
            for item in r.get('items',[]):
                e=item['operation'];lines+=[e['kind']+' · recorded state '+e['state'],plain(e['id'],120),'  '+item['assessment'].replace('_',' ')]
                lines += [*recovery_composition_lines(item), *recovery_worker_lines(item), *recovery_lifecycle_lines(item), '']
            if not r.get('items'):lines+=['No active or uncertain operation recorded.','']
            lines+=['Pending plans affected by recovery: '+str(len(r.get('pending_plans',[])))]
            if r.get('eligible'):lines+=['✓ Eligible for an explicit local recovery review.','! External effects still require operator assessment.','Enter refreshes the review, then opens a separate recovery decision if unchanged. No automatic clearance.']
            else:lines+=['! '+plain(b,300) for b in r.get('blockers',[])]+['Enter refreshes current recovery observations.']
            lines+=['','No signals sent. No implementation or verification replay.','Production acceptance: NOT EVALUATED.']
        elif self.screen=='provenance':
            d=getattr(self,'provenance_record',{});cfg=d.get('config',{});lines=['# Instruction provenance',d.get('scope',''),'','Config: '+cfg.get('state','unknown'), 'Recognized keys present: '+(', '.join(cfg.get('recognized_keys_present',[])) or 'none observed')]
            for key in ('profiles','mcp_servers','plugins'):
                if key+'_entry_count' in cfg:lines+=[key+' entries: '+str(cfg[key+'_entry_count'])]
            lines+=['','DISCOVERABLE INSTRUCTION FILES']
            for item in d.get('instruction_sources',[]):lines+=[item['location']+' / '+item['filename']+' · '+item['state']]
            lines+=['','! Additional skills, managed policy and effective instructions not resolved. No credentials or raw configuration exported.']
            if self.details:lines+=['',safe(pretty(d))]
        elif self.screen=='details':lines=['# Technical details','Exact records, not a conformance decision.','',safe(pretty({'trial':t,'check':c,'blockers':snap.get('blockers'),'active':p.get('active',[])}))]
        else:lines=['# Not available','This capability is not qualified.']
        if self.projection_stale:lines=['! STALE STATE — read failed. Approvals blocked.','  '+plain(self.read_error,240),'']+lines
        if self.ascii_chrome:
            # Do not rewrite quoted user/source text or full JSON contract bytes.
            markers={'✓ ':'+ ','› ':'> ','• ':'* ','· ':'- '}
            lines=[next((v+line[len(k):] for k,v in markers.items() if line.startswith(k)),line) for line in lines]
        source=safe('\n'.join(lines))
        # Freeze the unwrapped document, not its geometry-specific projection.
        if self.screen=='activity' and not self.follow:
            if self.last_screen=='activity' and source!=self.last_source:
                self.pending_updates=True;self.frozen_transcript=self.last_source;source=self.last_source
            elif self.last_screen!='activity' and self.frozen_transcript is not None:
                self.pending_updates=source!=self.frozen_transcript;source=self.frozen_transcript
        elif self.screen=='activity':self.frozen_transcript=None
        # Avoid writing the final terminal column: some terminals wrap it
        # before the following newline, inserting a blank visual row.
        width=max(8,self.body_width()-1)
        if source!=self.last_source or width!=self.last_layout_width or self.last_screen!=self.screen:
            old=self.reflow.raw(self.body.buffer.cursor_position)
            if self.last_screen!=self.screen:old=self.body_positions.get(self.screen,0)
            if self.screen in ('actions','files','sessions','permissions','confirm','recovery_confirm','advisory_confirm','intent_list','intent_confirm','advice_list','context_actions','navigation_confirm'):
                if self.last_screen==self.screen and source==self.last_source:
                    pos=min(old,len(source))  # Reflow must not interrupt reading.
                elif self.last_screen!=self.screen and self.screen in ('confirm','recovery_confirm','advisory_confirm','intent_confirm','navigation_confirm'):
                    pos=0  # Show the decision context before the default safe choice.
                else:
                    pos=next((sum(len(x)+1 for x in lines[:i]) for i,line in enumerate(lines) if line.startswith(('› ','> '))),0)
            elif self.screen=='activity' and self.follow:pos=len(source)
            else:pos=min(old,len(source))
            layout=reflow(source,width)
            self.last_source=source;self.reflow=layout;self.last_layout_width=width
            self.last_body=layout.text;self.last_line_count=layout.text.count('\n')+1;self.last_screen=self.screen
            self.body.buffer.set_document(Document(layout.text,layout.visual(pos)),bypass_readonly=True)
        self.app.invalidate()
    async def refresh(self):
        while not self.closing:
            try:
                selected=self.run;revision=self.projection_revision;p=await asyncio.to_thread(self.service.projection,selected)
                if selected==self.run and revision==self.projection_revision and not self.closing:
                    self.install_projection(p)
                self.drain_live()
                self.render()
            except Exception as e:
                self.projection_stale=True;self.read_error=plain(e,300);self.render()
            await asyncio.sleep(.65)


def main():
    if sys.argv[1:] == ['--version']:
        print('SEH ' + __version__)
        return 0
    if sys.argv[1:] in (['--help'], ['-h']):
        print('Usage: seh [--help | --version | --diagnostic | --w1-preview]')
        print('Open SEH in a terminal. Type @ and press Enter to select Markdown files.')
        return 0
    if sys.argv[1:]==['--diagnostic']:
        from .shell import main as diagnostic
        return diagnostic()
    if sys.argv[1:]==['--w1-preview']:
        sys.argv=[sys.argv[0]]
        from .tui import main as previous
        return previous()
    if sys.argv[1:]:print('Use seh --help to see the available options.',file=sys.stderr);return 2
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print('Open a terminal and type seh to select Markdown files.',file=sys.stderr);return 2
    try:
        service = Service(state_path())
    except StateSchemaMismatch as error:
        print('\n'.join(schema_mismatch_lines(error.version, SCHEMA_VERSION)), file=sys.stderr)
        return 1
    except StateBindingInvalid:
        print('\n'.join(invalid_state_binding_lines()), file=sys.stderr)
        return 1
    except StateDatabaseInvalid:
        print('SEH could not read the saved state database.', file=sys.stderr)
        print('Preserve the original database for recovery review.', file=sys.stderr)
        print('For a separate session, set SEH_STATE_DIR to a fresh directory.', file=sys.stderr)
        return 1
    except ContractError as error:
        reason = plain(error, 300).replace('\n', r'\n')
        installation_unavailable = isinstance(error, RuntimePayloadUnavailable)
        print('SEH could not verify its installation.' if installation_unavailable else 'SEH could not open the saved state.', file=sys.stderr)
        print(reason, file=sys.stderr)
        if not installation_unavailable:
            print('Reopen the original state with its matching SEH runtime.', file=sys.stderr)
            print('For a separate session, set SEH_STATE_DIR to a fresh directory.', file=sys.stderr)
        return 1
    return WorkspaceUI(service).run_ui()
