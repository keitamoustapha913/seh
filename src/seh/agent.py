"""Unqualified Codex exec transport. Native permissions are never escalated implicitly.

Local executable identity and normalized telemetry are not authenticated authority.
Raw agent text is omitted by default; a separately reviewed disposable trial may retain bounded diagnostic excerpts.
Optional in-memory presentation is untrusted and bounded.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import time
from .contracts import ContractError, digest, encode
from .lifecycle import ChildScope, STOP_SECONDS, DRAIN_SECONDS, group_presence
from .activity import Observer

PROFILES = {'configured': None, 'workspace-write': 'workspace-write',
            'native-full-access': 'danger-full-access', 'advisory-read-only': 'read-only'}
MAX_OUTPUT = 2 * 1024 * 1024
MAX_EVENTS = 5000
MAX_LINE = 256 * 1024
KNOWN = {'thread.started','turn.started','turn.completed','turn.failed','error',
         'item.started','item.updated','item.completed'}


def file_identity(path):
    p=Path(path).resolve(strict=True)
    if not p.is_file(): raise ContractError('Backend is not a regular file')
    with p.open('rb') as stream:
        h=hashlib.file_digest(stream,'sha256').hexdigest()
    return {'path':str(p),'sha256':h}


def config_identity():
    # Selected local config identity only, not complete effective configuration.
    # Never inspect auth.json or persist environment/credential values.
    home=Path(os.environ.get('CODEX_HOME',str(Path.home()/'.codex'))).expanduser().resolve()
    p=home/'config.toml'
    if p.exists():
        if not p.is_file() or p.stat().st_size>2_000_000:
            raise ContractError('Unsupported Codex config file')
        return {'home':str(home),'config_sha256':digest(p.read_bytes())}
    return {'home':str(home),'config_sha256':None}


@dataclass(frozen=True)
class CodexAdapter:
    # Private test-double injection is used only by tests. UI constructs defaults.
    test_executable: str | None = None

    def probe(self, profile='configured', *, structured=False):
        if profile not in PROFILES: raise ContractError('Unknown execution profile')
        if not sys.platform.startswith('linux'):
            raise ContractError('Trial lifecycle qualified only with Linux process groups')
        path=self.test_executable or shutil.which('codex')
        if not path: raise ContractError('Codex executable not found')
        ident=file_identity(path)
        def query(*args):
            try:
                p=subprocess.run([ident['path'],*args],stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,check=False)
            except (OSError, subprocess.TimeoutExpired) as e:
                raise ContractError('Codex capability probe failed') from e
            if len(p.stdout)+len(p.stderr)>MAX_OUTPUT: raise ContractError('Oversized capability response')
            return p
        ver=query('--version'); help_=query('exec','--help'); auth=query('login','status')
        version=ver.stdout.decode('utf-8','replace').strip()
        if ver.returncode or not re.fullmatch(r'codex(?:-cli)? [0-9][0-9A-Za-z.+_-]{0,80}',version):
            raise ContractError('Unsupported Codex version response')
        help_text=help_.stdout+help_.stderr
        if help_.returncode or b'--json' not in help_text:
            raise ContractError('Codex structured exec capability unavailable')
        if structured and (b'--output-schema' not in help_text or b'--output-last-message' not in help_text):
            raise ContractError('Structured semantic output capabilities unavailable')
        if PROFILES[profile] is not None and (b'--sandbox' not in help_text or PROFILES[profile].encode() not in help_text):
            raise ContractError('Requested sandbox setting not advertised')
        if auth.returncode: raise ContractError('Codex login status did not succeed; authenticate separately')
        if ident != file_identity(path): raise ContractError('Backend changed during probe')
        return {'kind':'test-double' if self.test_executable else 'local-codex-executable',
                'executable':ident,'version':version,'help_sha256':digest(help_text),
                'login_status':'exit_zero_not_connectivity_proof','profile':profile,
                'sandbox_argument':PROFILES[profile], 'approval_policy':'inherited',
                'effective_permissions':'not_independently_attested',
                'config':config_identity()}

    def argv(self,cap,prompt):
        # No arbitrary CLI arguments supplied by the agent or imported source.
        args=[cap['executable']['path'],'exec','--json']
        if cap['sandbox_argument'] is not None: args += ['--sandbox',cap['sandbox_argument']]
        return [*args,prompt]


def group_exists(pid):
    # Compatibility for the experimental App Server transport.
    return group_presence(pid)[0]


class Telemetry:
    def __init__(self, event, live=None, *, retain_activity=False):
        self.emit=event; self.live=live; self.activity=Observer(retain_activity); self.buffer=b''; self.count=0; self.malformed=0
        self.thread=0; self.started=0; self.completed=0; self.failed=0
        self.protocol_errors=0; self.unknown=0; self.too_large=False
    def _live(self,value):
        try:self.live(value)
        except Exception:pass
    def feed(self,raw):
        if self.too_large:return
        self.buffer+=raw
        while b'\n' in self.buffer:
            line,self.buffer=self.buffer.split(b'\n',1)
            self.line(line)
            if self.too_large:self.buffer=b'';return
        if len(self.buffer)>MAX_LINE: self.limit(self.buffer); self.buffer=b''
    def limit(self,raw):
        self.too_large=True
        if not self.activity.overflow:
            self.activity.overflow=True
            a,_=self.activity.observe(self.count+1,'activity.overflow',{},raw,issue='event_budget_exceeded')
            self.emit({'type':'activity.overflow','sequence':self.count+1,'authority':'telemetry_only','activity':a})
    def line(self,line):
        if self.too_large or not line.strip(): return
        if len(line)>MAX_LINE or self.count>=MAX_EVENTS:
            self.limit(line); return
        self.count+=1
        try:
            # Strict duplicate-key checks; JSON telemetry is never an action.
            def pairs(items):
                obj={}
                for k,v in items:
                    if k in obj: raise ValueError('duplicate')
                    obj[k]=v
                return obj
            obj=json.loads(line.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('constant')))
            if not isinstance(obj,dict) or not isinstance(obj.get('type'),str): raise ValueError('shape')
        except (UnicodeError,ValueError,RecursionError):
            self.malformed+=1
            a,_=self.activity.observe(self.count,'malformed',{},line,issue='malformed_protocol_record')
            self.emit({'type':'malformed','sequence':self.count,'authority':'telemetry_only','activity':a}); return
        prior_errors=self.protocol_errors
        typ=obj['type']; normalized={'type':typ if typ in KNOWN else 'unknown','sequence':self.count,
                                    'authority':'telemetry_only'}
        if typ=='thread.started':
            if self.thread or self.started: self.protocol_errors+=1
            self.thread+=1
        elif typ=='turn.started':
            if self.thread!=1 or self.started: self.protocol_errors+=1
            self.started+=1
        elif typ=='turn.completed':
            if self.started!=1 or self.completed or self.failed: self.protocol_errors+=1
            self.completed+=1
        elif typ in ('turn.failed','error'): self.failed+=1
        elif typ not in KNOWN: self.unknown+=1
        # Persistent telemetry remains categorical; the local UI may opt into transient text.
        if typ.startswith('item.'):
            item=obj.get('item')
            if isinstance(item,dict) and item.get('type') in ('agent_message','reasoning','command_execution','file_change','mcp_tool_call','web_search','todo_list'):
                normalized['item_type']=item['type']
                if item['type']=='command_execution' and type(item.get('exit_code')) is int:
                    normalized['command_exit_code']=item['exit_code']
                if item['type'] in ('command_execution','file_change','mcp_tool_call'):
                    # Recognize a reported tool failure, not an attested policy.
                    text=' '.join(str(item.get(k,''))[:8192] for k in ('aggregated_output','error','result'))
                    lowered=text.lower()
                    if 'writing is blocked by read-only sandbox' in lowered:
                        normalized['diagnostic']='REPORTED_READ_ONLY_DENIAL'
                    elif any(word in lowered for word in ('permission denied','operation not permitted','access denied')):
                        normalized['diagnostic']='REPORTED_PERMISSION_DENIED'
                    elif item['type']=='command_execution' and type(item.get('exit_code')) is int and item['exit_code']!=0:
                        normalized['diagnostic']='REPORTED_COMMAND_FAILURE'
                if self.live and typ in ('item.updated','item.completed'):
                    if 'diagnostic' in normalized:
                        labels={'REPORTED_READ_ONLY_DENIAL':'Read-only write denial reported',
                                'REPORTED_PERMISSION_DENIED':'Permission denied reported',
                                'REPORTED_COMMAND_FAILURE':'Nonzero command exit reported'}
                        suffix=(' (exit '+str(normalized['command_exit_code'])+')') if 'command_exit_code' in normalized else ''
                        self._live({'kind':'diagnostic','text':labels[normalized['diagnostic']]+suffix})
                    if item['type']=='agent_message' and isinstance(item.get('text'),str):
                        self._live({'kind':'agent_message','text':item['text'][:1600]})
                    elif item['type']=='file_change' and isinstance(item.get('changes'),list):
                        for change in item['changes'][:12]:
                            if isinstance(change,dict) and isinstance(change.get('path'),str):
                                self._live({'kind':'file_change','text':change['path'][:240]})
        a,retained=self.activity.observe(self.count,typ,obj,line,issue='unknown_event_type' if typ not in KNOWN else None)
        if self.protocol_errors>prior_errors:a['issues'].append('protocol_order_error')
        normalized['activity']=a
        if retained:normalized['retained_activity_text']=retained
        self.emit(normalized)
    def finish(self):
        if self.buffer: self.line(self.buffer); self.buffer=b''
        return {'activity':self.activity.summary(),'count':self.count,'malformed':self.malformed,'unknown':self.unknown,
                'protocol_errors':self.protocol_errors,'too_large':self.too_large,
                'thread_started':self.thread,'turn_started':self.started,'turn_completed':self.completed,
                'failed':self.failed,'terminal_success':self.thread==self.started==self.completed==1
                and not(self.failed or self.malformed or self.protocol_errors or self.too_large)}


def supervise(argv, cwd, *, timeout_seconds, cancelled, started, event, env=None, live=None, gate=None, released=lambda:None, retain_activity=False, umask=-1):
    """Bounded cooperative Linux execution; separate lifecycle observations.

    Run and normal settle share the approved deadline. On stop, an explicit
    STOP_SECONDS + DRAIN_SECONDS + 0.25s cleanup allowance applies. No proof
    of escaped descendants or external effect closure; no recovery signals.
    """
    if not 0 < timeout_seconds <= 600: raise ContractError('Invalid process time budget')
    tele=Telemetry(event,live,retain_activity=retain_activity); hashes={k:hashlib.sha256() for k in ('stdout','stderr')}
    counts={'stdout':0,'stderr':0}; reason=None; eof=False
    begin=time.monotonic(); deadline=begin+timeout_seconds; proc=None; scope=None
    try:
        if gate is not None:
            from .ownership import gate_argv
            argv=gate_argv(argv)
        proc=subprocess.Popen(argv,cwd=cwd,stdin=subprocess.PIPE if gate is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,start_new_session=True,shell=False,env=env,umask=umask)
        scope=ChildScope(proc)
        if gate is None:
            started(proc.pid)
        else:
            if scope.identity is None:raise ContractError('Gated child identity unavailable')
            gate(scope.identity)
            # The callback durably commits release authorization. Closing the
            # pipe on any pre-release failure cannot execute the target.
            if cancelled() or time.monotonic()>=deadline:raise ContractError('Gated release cancelled or deadline exceeded')
            if os.write(proc.stdin.fileno(),b'\x01')!=1:raise ContractError('Gated release incomplete')
            proc.stdin.close()
            released()
        with selectors.DefaultSelector() as sel:
            for k in counts: sel.register(getattr(proc,k),selectors.EVENT_READ,k)
            while sel.get_map() or not scope.exited():
                if cancelled(): reason='cancelled'; break
                remaining=deadline-time.monotonic()
                if remaining<=0: reason='timeout'; break
                if not sel.get_map():
                    time.sleep(min(.05,remaining)); continue
                for key,_ in sel.select(min(.1,remaining)):
                    raw=os.read(key.fd,65536)
                    if not raw: sel.unregister(key.fileobj); continue
                    k=key.data; hashes[k].update(raw); counts[k]+=len(raw)
                    if sum(counts.values())>MAX_OUTPUT: reason='output_budget'; break
                    if k=='stdout': tele.feed(raw)
                    if tele.too_large: reason='event_budget'; break
                if reason: break
            if reason:
                stop_end=time.monotonic()+STOP_SECONDS
                scope.stop(stop_end)
                drain_end=stop_end+DRAIN_SECONDS
                drained=0
                while sel.get_map() and time.monotonic()<drain_end and drained<262144:
                    for key,_ in sel.select(min(.05,max(0,drain_end-time.monotonic()))):
                        raw=os.read(key.fd,65536)
                        if not raw: sel.unregister(key.fileobj); continue
                        drained+=len(raw); k=key.data
                        hashes[k].update(raw); counts[k]+=len(raw)
                deadline=drain_end+.25
            eof=not sel.get_map()
        summary=tele.finish()
        collection_reason=reason
        reason,lifecycle=scope.finish(eof=eof,reason=reason,deadline=deadline,cancelled=cancelled)
    except BaseException:
        if proc is not None and proc.stdin is not None: proc.stdin.close()
        if scope is not None: scope.abort()
        raise
    finally:
        if proc is not None:
            if proc.stdin is not None: proc.stdin.close()
            proc.stdout.close(); proc.stderr.close()
    return {'exit_code':proc.returncode,'reason':reason,'observed_pipe_eof':eof,
            'process_group_id':proc.pid,'elapsed_ms':int((time.monotonic()-begin)*1000),
            'output':{k:{'bytes_observed':counts[k],'sha256_observed':hashes[k].hexdigest()} for k in counts},
            'telemetry':summary,'transport':{'collection_reason':collection_reason,'exit_code':proc.returncode,'observed_pipe_eof':eof},**lifecycle,'authority':'execution_observation_only'}
