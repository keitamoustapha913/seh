"""Initialization-only local App Server diagnostic; no model turn, approvals or daemon attachment.

The normal UI deliberately cannot launch this unqualified backend. Only the
owned child of this invocation can be signalled. Observations of EOF and group
absence are not containment, nor proof that detached descendants do not exist.
"""
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from . import __version__
from .agent import file_identity, group_exists
from .contracts import ContractError, LocalBoundary

MAX_FRAME = 256_000
MAX_BYTES = 1_000_000
DRAIN_BYTES = 4_000_000
SHUTDOWN_GRACE = 2.0
SIGNAL_GRACE = 0.8
GROUP_GRACE = 0.5


class ProbeFailure(ContractError):
    """Failure with bounded, non-authoritative diagnostic observations."""
    def __init__(self, message, observation):
        super().__init__(message)
        self.observation = observation


def resolve(boundary, executable, timeout):
    if boundary != LocalBoundary():
        raise ContractError('App Server probe requires explicit local selection')
    if not 0 < timeout <= 15:
        raise ContractError('Invalid App Server probe budget')
    if sys.platform != 'linux' or not hasattr(os, 'waitid') or not Path('/proc').is_dir():
        raise ContractError('App Server ownership diagnostic requires Linux waitid and procfs')
    path = executable or shutil.which('codex')
    if not path:
        raise ContractError('Codex executable not found')
    return file_identity(path)


def process_identity(pid):
    # /proc/pid/stat's command field may contain spaces and parentheses.
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return {'pid':pid, 'process_group_id':int(fields[2]), 'session_id':int(fields[3]),
            'start_ticks':int(fields[19]), 'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}


def leader_exited(proc):
    # Leave the child unreaped during drain/termination. Its PID remains reserved;
    # no group signal is sent after wait() or from a persisted identity.
    result = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    return result is not None and result.si_pid == proc.pid


def parse(line):
    def pairs(items):
        out = {}
        for k,v in items:
            if k in out:
                raise ValueError('duplicate key')
            out[k] = v
        return out
    def invalid_constant(value):
        raise ValueError('non-JSON constant')
    try:
        msg = json.loads(line, object_pairs_hook=pairs, parse_constant=invalid_constant)
        if not isinstance(msg, dict):
            raise ValueError('shape')
        if 'method' in msg and (not isinstance(msg['method'],str) or not msg['method']):
            raise ValueError('method')
        return msg
    except (ValueError, UnicodeError, RecursionError) as e:
        raise ContractError('Malformed App Server response') from e


def probe(boundary, *, executable=None, timeout=8, cancelled=lambda:False,
          started=lambda identity:None, expected_identity=None):
    ident = resolve(boundary, executable, timeout)
    if expected_identity is not None and ident != expected_identity:
        raise ContractError('App Server executable identity changed before launch')
    argv = [ident['path'], 'app-server', '--listen', 'stdio://']
    init = {'id':0,'method':'initialize','params':{'clientInfo':{
        'name':'seh_local','title':'Specification Enforcement Harness','version':__version__}}}
    initialized = b'{"method":"initialized","params":{}}\n'
    observation = {'state':'UNCERTAIN','backend':'app-server','executable':ident,
        'transport':'stdio','initialization_observed':False,'initialized_sent':False,
        'notifications':0,'exit_code':None,'observed_pipe_eof':False,
        'group_absence_observed':False,'escaped_descendants_excluded':False,
        'model_turn_executed':False,'production_acceptance':'NOT_EVALUATED',
        'signal_attempts':[],'errors':[],'stdout_bytes':0,'stderr_bytes':0,'process':None}
    errors = observation['errors']
    def fail(code, detail):
        if len(errors)<16 and not any(e['code']==code for e in errors):
            errors.append({'code':code,'detail':detail})
    if cancelled():
        fail('CANCELLED','App Server probe cancelled before launch')
        observation.update(state='FAILED',launch_skipped=True)
        raise ProbeFailure(errors[0]['detail'],observation)
    proc = None
    begin = time.monotonic()
    response = None
    buf = b''
    validated_bytes = True
    pending = json.dumps(init).encode()+b'\n'
    pending_kind = 'initialize'
    deadline = begin + timeout
    shutdown_deadline = None
    forced_deadline = None
    force_stage = 0
    drain_count = 0
    eof = set()
    leader_seen = False
    identity = None
    reaped = False
    with tempfile.TemporaryDirectory(prefix='seh-app-server-probe-') as cwd:
        try:
            proc = subprocess.Popen(argv,cwd=cwd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                 stderr=subprocess.PIPE,start_new_session=True,shell=False)
            identity = process_identity(proc.pid)
            observation['process'] = identity
            if identity['process_group_id'] != proc.pid or identity['session_id'] != proc.pid:
                raise ContractError('Owned process group identity not established')
            started(identity)
            with selectors.DefaultSelector() as sel:
                for k in ('stdout','stderr','stdin'):
                    stream=getattr(proc,k)
                    os.set_blocking(stream.fileno(),False)
                    sel.register(stream,selectors.EVENT_WRITE if k=='stdin' else selectors.EVENT_READ,k)

                def close_input():
                    nonlocal pending
                    pending=b''
                    if not proc.stdin.closed:
                        try:sel.unregister(proc.stdin)
                        except KeyError:pass
                        proc.stdin.close()

                def write_init_ack():
                    nonlocal pending,pending_kind
                    if proc.stdin.closed:
                        fail('BROKEN_PIPE','App Server closed input before initialized notification')
                    elif pending:
                        fail('PROTOCOL_ORDER','Unexpected initialization response before request delivery')
                    else:
                        pending=initialized;pending_kind='initialized'
                        sel.register(proc.stdin,selectors.EVENT_WRITE,'stdin')

                def signal_owned(sig):
                    # This helper is used only before the Popen leader is reaped.
                    # Never signal a persisted PID, an existing daemon or a foreign group.
                    if reaped or identity is None:
                        fail('OWNERSHIP_UNKNOWN','Cannot signal an unconfirmed owned process group');return
                    try:
                        if process_identity(proc.pid)!=identity:
                            fail('OWNERSHIP_CHANGED','Owned process identity changed');return
                        os.killpg(proc.pid,sig)
                        observation['signal_attempts'].append(signal.Signals(sig).name)
                    except ProcessLookupError:pass
                    except (OSError,ValueError,IndexError):
                        fail('SIGNAL_FAILED','Could not safely signal the owned process group')

                while True:
                    now=time.monotonic()
                    if not leader_seen:
                        leader_seen=leader_exited(proc)
                    if cancelled():fail('CANCELLED','App Server probe cancelled')
                    if leader_seen and eof=={'stdout','stderr'}:
                        # All available frames have been processed. Reap our child,
                        # then observe group disappearance with bounded grace below.
                        break
                    if response is None and now>=deadline:
                        fail('INITIALIZATION_TIMEOUT','App Server handshake timed out')
                    if errors and shutdown_deadline is None:
                        close_input();shutdown_deadline=now+SHUTDOWN_GRACE
                    if shutdown_deadline is not None and now>=shutdown_deadline and force_stage==0:
                        fail('SHUTDOWN_TIMEOUT','App Server shutdown exceeded grace period')
                        close_input();signal_owned(signal.SIGTERM);force_stage=1;forced_deadline=now+SIGNAL_GRACE
                    if force_stage==1 and now>=forced_deadline:
                        signal_owned(signal.SIGKILL);force_stage=2;forced_deadline=now+SIGNAL_GRACE
                    if force_stage==2 and now>=forced_deadline:
                        break
                    if drain_count>DRAIN_BYTES:
                        fail('DRAIN_BUDGET','App Server shutdown drain budget exceeded')
                        if force_stage<2:signal_owned(signal.SIGKILL)
                        break
                    for key,_ in sel.select(.03):
                        k=key.data
                        if k=='stdin':
                            try:
                                n=os.write(key.fd,pending);pending=pending[n:]
                            except BlockingIOError:continue
                            except (BrokenPipeError,OSError):
                                fail('BROKEN_PIPE','App Server closed input during initialization');close_input();continue
                            if not pending:
                                sel.unregister(key.fileobj)
                                if pending_kind=='initialized':
                                    observation['initialized_sent']=True
                                    close_input();shutdown_deadline=time.monotonic()+SHUTDOWN_GRACE
                            continue
                        try:raw=os.read(key.fd,65536)
                        except BlockingIOError:continue
                        if not raw:
                            sel.unregister(key.fileobj);eof.add(k)
                            if k=='stdout' and buf and validated_bytes:
                                fail('MALFORMED_TRAILING','Malformed App Server trailing frame (missing newline)');buf=b''
                            continue
                        observation[k+'_bytes']+=len(raw);drain_count+=len(raw)
                        if observation['stdout_bytes']+observation['stderr_bytes']>MAX_BYTES:
                            fail('OUTPUT_BUDGET','App Server output budget exceeded');validated_bytes=False;buf=b''
                        if k!='stdout' or not validated_bytes:continue
                        buf+=raw
                        while b'\n' in buf:
                            line,buf=buf.split(b'\n',1)
                            if len(line)>MAX_FRAME:
                                fail('FRAME_BUDGET','App Server frame budget exceeded');continue
                            try:msg=parse(line)
                            except ContractError:
                                fail('MALFORMED_FRAME','Malformed App Server response');continue
                            if 'method' in msg:
                                if 'id' in msg:
                                    fail('UNEXPECTED_REQUEST','Unexpected server request during probe; not approved')
                                else:observation['notifications']+=1
                                continue
                            if type(msg.get('id')) is not int or msg['id']!=0 or response is not None:
                                fail('RESPONSE_IDENTITY','Unexpected App Server response identity');continue
                            if 'error' in msg or not isinstance(msg.get('result'),dict):
                                fail('INITIALIZATION_REJECTED','App Server rejected initialization');continue
                            response=msg['result'];observation['initialization_observed']=True
                            if not errors:write_init_ack()
                        if len(buf)>MAX_FRAME:
                            fail('FRAME_BUDGET','App Server frame budget exceeded');validated_bytes=False;buf=b''
                    # If an initialization frame was accepted but the peer is not
                    # reading the ack, the original handshake deadline still applies.
                    if response is not None and not observation['initialized_sent'] and time.monotonic()>=deadline:
                        fail('ACK_TIMEOUT','App Server initialized notification timed out')
                close_input()
        except BaseException as exc:
            # Preserve unknown exceptions as uncertain. Do not leak arbitrary backend data.
            fail('SUPERVISION_ERROR','App Server supervision interrupted: '+type(exc).__name__)
            if not isinstance(exc,Exception):
                observation['interrupted']=True
            # On exceptional path, use the same ownership condition. Even if the
            # leader already exited, it has not been reaped by this supervisor.
            if proc is not None and identity is not None and not reaped:
                try:
                    if process_identity(proc.pid)==identity:
                        os.killpg(proc.pid,signal.SIGTERM)
                        observation['signal_attempts'].append('SIGTERM')
                except (OSError,ValueError,IndexError):pass
        finally:
            if proc is not None:
                # Bounded cleanup, never signal once the leader has been reaped.
                if not reaped:
                    try:
                        if not leader_exited(proc) and identity is not None and process_identity(proc.pid)==identity:
                            os.killpg(proc.pid,signal.SIGKILL);observation['signal_attempts'].append('SIGKILL')
                        proc.wait(timeout=SIGNAL_GRACE);reaped=True
                    except (OSError,subprocess.TimeoutExpired,ValueError,IndexError):
                        fail('REAP_UNKNOWN','App Server leader termination not established')
                for stream in (proc.stdin,proc.stdout,proc.stderr):
                    if not stream.closed:stream.close()
                observation['exit_code']=proc.returncode
                observation['observed_pipe_eof']=eof=={'stdout','stderr'}
                try:
                    until=time.monotonic()+GROUP_GRACE
                    while group_exists(proc.pid) and time.monotonic()<until:time.sleep(.03)
                    observation['group_absence_observed']=not group_exists(proc.pid)
                except OSError:pass
    observation['elapsed_ms']=round((time.monotonic()-begin)*1000)
    if response is None:fail('NO_INITIALIZATION','App Server closed before initialization')
    if not observation['initialized_sent']:fail('NO_ACK','App Server initialized notification not delivered')
    if observation['exit_code'] not in (0,None):fail('NONZERO_EXIT','App Server exited with nonzero exit status')
    if observation['signal_attempts']:fail('FORCED_SHUTDOWN','App Server required forced shutdown')
    if not observation['observed_pipe_eof'] or not observation['group_absence_observed'] or not reaped:
        fail('SHUTDOWN_UNCERTAIN','App Server probe shutdown uncertain; do not retry automatically')
    try:
        if ident != file_identity(ident['path']):fail('EXECUTABLE_CHANGED','App Server executable identity changed')
    except (OSError,ValueError):fail('EXECUTABLE_CHANGED','App Server executable identity unavailable after execution')
    observation['platform_family']=str((response or {}).get('platformFamily','unknown'))[:80]
    observation['platform_os']=str((response or {}).get('platformOs','unknown'))[:80]
    if errors:
        complete = reaped and observation['observed_pipe_eof'] and observation['group_absence_observed']
        observation['state']='FAILED' if complete and not observation.get('interrupted') else 'UNCERTAIN'
        raise ProbeFailure('; '.join(e['detail'] for e in errors),observation)
    observation['state']='HANDSHAKE_OBSERVED'
    return observation
