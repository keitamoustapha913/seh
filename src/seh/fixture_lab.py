"""Restricted developer qualification lab, never live agent or project execution.

All executed programs are built-in fixtures; no imported document or arbitrary
repository code is executed. Native same-user observations, not authenticated.
"""
import ctypes
import os
import platform
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from .contracts import ContractError, data, digest, fixed_contract, encode, decode

MODIFY, ATTRIB, CLOSE_WRITE, MOVED_FROM, MOVED_TO, CREATE, DELETE = 2,4,8,64,128,256,512
CHANGES = MODIFY | ATTRIB | CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE
LOSS = 1024 | 2048 | 16384 | 32768  # watched directory removed/moved, queue overflow, ignored
MODES = ('correct','delete','restore','wrong_output','wrong_exit')
PROGRAM = '''from pathlib import Path
import sys
mode = MODE
assert sys.argv[1:] == ['clean', '--dry-run', 'target.txt']
p = Path('target.txt')
if mode == 'delete':
    p.unlink()
elif mode == 'restore':
    original = p.read_bytes()
    p.write_bytes(b'temporary mutation')
    p.write_bytes(original)
print('incorrect output' if mode == 'wrong_output' else 'Would remove: target.txt')
sys.exit(7 if mode == 'wrong_exit' else 0)
'''

def fixture_code(mode):
    if mode not in MODES: raise ContractError('Unknown built-in fixture')
    return PROGRAM.replace('mode = MODE', 'mode = '+repr(mode)).encode()


def doctor():
    # Presence is NOT proof of capability, login, or authorization.
    return {'python':sys.version.split()[0], 'platform':sys.platform,
            'uv_path':shutil.which('uv'), 'git_path':shutil.which('git'),
            'codex_path':shutil.which('codex'), 'codex_qualified':False,
            'native_dispatch_authorized':False,
            'fixture_lab_available':sys.platform.startswith('linux') and bool(shutil.which('git'))}


class Monitor:
    def __init__(self, directory):
        if not sys.platform.startswith('linux'): raise OSError('Linux inotify required')
        libc=ctypes.CDLL(None,use_errno=True)
        libc.inotify_init1.argtypes=[ctypes.c_int]; libc.inotify_init1.restype=ctypes.c_int
        libc.inotify_add_watch.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32]
        libc.inotify_add_watch.restype=ctypes.c_int
        self.fd=libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd<0: raise OSError(ctypes.get_errno(),'inotify init failed')
        self.libc=libc;self.watches={}
        try:self.add(directory,'')
        except OSError:self.close();raise
    def add(self,directory,prefix):
        wd=self.libc.inotify_add_watch(self.fd,os.fsencode(directory),CHANGES|1024|2048|0x01000000|0x02000000)
        if wd<0:raise OSError(ctypes.get_errno(),'inotify watch failed')
        if wd in self.watches:raise OSError('Duplicate watch identity')
        self.watches[wd]=prefix
    def read(self, *, max_reads=None, max_events=None):
        events=[]; lost=False; reads=0
        while True:
            if max_reads is not None and reads>=max_reads: return events,True
            reads+=1
            try: raw=os.read(self.fd,65536)
            except BlockingIOError: break
            if not raw: lost=True; break
            pos=0
            while pos<len(raw):
                if len(raw)-pos<16: return events,True
                wd,mask,cookie,n=struct.unpack_from('iIII',raw,pos)
                if pos+16+n>len(raw): return events,True
                name=os.fsdecode(raw[pos+16:pos+16+n].split(b'\0',1)[0]);pos+=16+n
                if wd not in self.watches:lost=True
                prefix=self.watches.get(wd,'');name=prefix+'/'+name if prefix and name else prefix or name
                events.append({'name':name,'mask':mask,'cookie':cookie})
                if max_events is not None and len(events)>=max_events: return events,True
                lost=lost or bool(mask&LOSS)
        return events,lost
    def close(self): os.close(self.fd)


def snapshot(path):
    try: s=path.lstat()
    except FileNotFoundError: return {'kind':'absent'}
    if not stat.S_ISREG(s.st_mode): return {'kind':'not_regular'}
    return {'kind':'regular','sha256':digest(path.read_bytes()),'mode':stat.S_IMODE(s.st_mode)}


def observe(mode, code, *, disable_monitor=False):
    if code != fixture_code(mode): raise ContractError('Only exact built-in fixture bytes may execute')
    c=fixed_contract(data('specification.md')); scenario=c['scenario']
    with tempfile.TemporaryDirectory(prefix='seh-fixture-observe-') as td:
        from .monitor_setup import materialize
        root=Path(td); script=root/'tool.py'; target=root/scenario['target']
        materialize(root,{'tool.py':(code,None),scenario['target']:(scenario['initial_content'].encode(),None)})
        before=snapshot(target); mon=None; error=None
        try:
            if disable_monitor: error='disabled for negative control'
            else:
                try: mon=Monitor(root)
                except OSError as e: error=str(e)
            p=subprocess.run([sys.executable,'-I','-S',str(script),*scenario['argv']],
                             cwd=root,stdin=subprocess.DEVNULL,capture_output=True,
                             timeout=scenario['timeout_seconds'],check=False)
            after=snapshot(target)
            events,lost=mon.read() if mon else ([],True)
            return {'stdout_hex':p.stdout.hex(),'stderr_hex':p.stderr.hex(),'exit_code':p.returncode,
                    'before':before,'after':after,'events':events,'monitor_available':mon is not None,
                    'monitor_loss':lost,'monitor_error':error,
                    'quiescence':'known_single_process_fixture_exited'}
        finally:
            if mon: mon.close()


def assess(obs):
    # Only collector-owned, in-process fixture records; no public PASS input.
    # Do not use for arbitrary evidence or untrusted candidate programs.
    c=fixed_contract(data('specification.md')); expected={o['id']:o['expected'] for o in c['oracles']}
    claims={k:'INCONCLUSIVE' for k in ('CLM-01','CLM-02','CLM-03')}
    if isinstance(obs.get('stdout_hex'),str):
        claims['CLM-01']='SUPPORTED' if obs['stdout_hex']==expected['OR-OUTPUT'].encode().hex() else 'CONTRADICTED'
    if type(obs.get('exit_code')) is int:
        claims['CLM-02']='SUPPORTED' if obs['exit_code']==expected['OR-EXIT'] else 'CONTRADICTED'
    before=obs.get('before'); after=obs.get('after'); events=obs.get('events',[])
    if (before is not None and after is not None and before!=after) or any(
        e['name']==c['scenario']['target'] and e['mask']&CHANGES for e in events):
        claims['CLM-03']='CONTRADICTED'
    elif (before is not None and before==after and before.get('kind')=='regular'
          and before.get('sha256')==digest(c['scenario']['initial_content'].encode())
          and obs.get('monitor_available') is True and obs.get('monitor_loss') is False
          and obs.get('monitor_error') is None and isinstance(obs.get('events'),list)
          and not any(e['mask']&LOSS for e in events)
          and obs.get('quiescence')=='known_single_process_fixture_exited'):
        claims['CLM-03']='SUPPORTED'
    return claims


class FixtureRepo:
    """Actual Git operations confined by construction to a generated test repo.
    No production repo API or security sandbox is supplied by this class.
    """
    def __init__(self, root):
        self.root=Path(root); self.repo=self.root/'repo';self.repo.mkdir()
        self.git=shutil.which('git')
        if not self.git: raise ContractError('Git unavailable')
        home=self.root/'home';home.mkdir()
        self.env={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
        self.env.update(HOME=str(home),XDG_CONFIG_HOME=str(home),GIT_CONFIG_NOSYSTEM='1',
                        GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT='0',LC_ALL='C')
        self.run('init','-q','-b','main')
        (self.repo/'README.md').write_text('Disposable SEH lab only.\n')
        self.run('add','--','README.md'); self.run('commit','-qm','Fixture base')
        self.base=self.head('HEAD');self.ref='refs/heads/seh-fixture-accepted'
        self.run('update-ref',self.ref,self.base)
    def run(self,*args,cwd=None,check=True,input_bytes=None):
        input_options={'stdin':subprocess.DEVNULL} if input_bytes is None else {'input':input_bytes}
        return subprocess.run([self.git,'-c','core.hooksPath='+os.devnull,
                               '-c','user.name=SEH fixture','-c','user.email=fixture@invalid',*args],
                              cwd=cwd or self.repo,env=self.env,
                              capture_output=True,timeout=15,check=check,**input_options)
    def head(self, ref): return self.run('rev-parse','--verify',ref).stdout.decode().strip()
    def candidate(self,mode):
        path=self.root/('candidate-'+mode)
        self.run('worktree','add','--quiet','--detach',str(path),self.base)
        code=fixture_code(mode);(path/'tool.py').write_bytes(code)
        self.run('add','--','tool.py',cwd=path);self.run('commit','-qm','Fixture '+mode,cwd=path)
        rev=self.run('rev-parse','HEAD',cwd=path).stdout.decode().strip()
        captured=self.run('show',rev+':tool.py').stdout
        if captured!=code or self.run('status','--porcelain',cwd=path).stdout:
            raise ContractError('Fixture candidate not stable')
        changes=self.run('diff','--name-only',self.base,rev).stdout.decode().splitlines()
        if changes!=['tool.py']: raise ContractError('Unexpected fixture change inventory')
        return {'base':self.base,'commit':rev,'tree':self.head(rev+'^{tree}'),
                'code_sha256':digest(captured),'changed_paths':changes},captured
    def cas(self,old,new):
        return self.run('update-ref',self.ref,new,old,check=False).returncode==0


def campaign(*, record_intent, disable_monitor=False):
    """Run known positive and negative controls, promote only in disposable repo.

    `record_intent` is a controller callback, not approval to change any user repo.
    """
    if not doctor()['fixture_lab_available']: raise ContractError('Fixture lab requires Linux and Git')
    with tempfile.TemporaryDirectory(prefix='seh-fixture-git-') as td:
        repo=FixtureRepo(td); results={}
        for mode in MODES:
            identity,code=repo.candidate(mode)
            obs=observe(mode,code,disable_monitor=disable_monitor)
            results[mode]={'identity':identity,'observation':obs,'observation_sha256':digest(encode(obs)),
                           'claims':assess(obs)}
        bad={'delete':'CLM-03','restore':'CLM-03','wrong_output':'CLM-01','wrong_exit':'CLM-02'}
        adequate=(all(v=='SUPPORTED' for v in results['correct']['claims'].values()) and
                  all(results[m]['claims'][c]=='CONTRADICTED' for m,c in bad.items()))
        promotion={'status':'BLOCKED','base':repo.base,'candidate':results['correct']['identity']['commit']}
        if adequate:
            record_intent(dict(promotion,status='INTENT_RECORDED'))
            ok=repo.cas(repo.base,promotion['candidate'])
            promotion['status']='FIXTURE_REF_ADVANCED' if ok else 'STALE_OR_FAILED'
        promotion['observed_ref']=repo.head(repo.ref)
        if promotion['status']=='FIXTURE_REF_ADVANCED' and promotion['observed_ref']!=promotion['candidate']:
            raise ContractError('Unexpected disposable ref')
        return {'profile':'BUILT_IN_FIXTURE_ONLY','results':results,'adequacy_campaign_pass':adequate,
                'source_sha256':digest(data('specification.md')),
                'contract_sha256':digest(data('fixture-contract.json')),
                'environment':{'python':sys.version.split()[0],'platform':sys.platform,
                               'kernel':platform.release(),'git':repo.run('--version').stdout.decode().strip()},
                'promotion':promotion,'original_head_unchanged':repo.head('HEAD')==repo.base,
                'production_authorized':False,'conformance':'NOT_EVALUATED',
                'limitations':['Fixed, known programs only','Linux inotify, target and parent directory only',
                               'No independent authentication or arbitrary subprocess containment',
                               'Disposable Git history is removed after the experiment; not production recovery']}
