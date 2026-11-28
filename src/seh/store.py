"""Transactional local registry. No process execution, promotion, or acceptance API."""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import os
import fcntl
import sqlite3
import stat
from uuid import uuid4
from .contracts import (ContractError, LocalBoundary, Ref, data, decode, digest,
                        encode, fixed_contract, raw_spans, validate_action)

SCHEMA_VERSION = 15
MAX_SOURCE = 2_000_000
SUPPORTED_ACTIONS = {'request_report', 'submit_review', 'request_approval', 'propose_change'}
POLICY = {'schema_version': 'foundation-0.1', 'trust': 'native-cooperative',
          'live_dispatch': False, 'acceptance': False, 'max_live_workers': 0,
          'target_qualification_workers': 1}

DDL = '''
CREATE TABLE IF NOT EXISTS artifacts (
 id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
 digest TEXT NOT NULL, kind TEXT NOT NULL, raw BLOB NOT NULL,
 PRIMARY KEY(id,revision));
CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY, project_ref TEXT NOT NULL, generation INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state='review_required'),
 baseline_ref BLOB NOT NULL, policy_ref BLOB NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS receipts (
 command_id TEXT PRIMARY KEY, actor TEXT NOT NULL, channel TEXT NOT NULL,
 request_digest TEXT NOT NULL, response BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS events (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs(id),
 generation INTEGER NOT NULL, kind TEXT NOT NULL, payload BLOB NOT NULL, ts TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_by_run_seq ON events(run_id,seq);
CREATE INDEX IF NOT EXISTS events_by_run_kind ON events(run_id,kind);
'''

class RuntimePayloadUnavailable(ContractError):
    """The installed application files could not be fully observed."""


class StateDatabaseInvalid(ContractError):
    """SQLite reports that the saved state is malformed."""


class StateBindingInvalid(ContractError):
    """The saved session has no readable ownership record of the required shape."""


class StateSchemaMismatch(ContractError):
    """The saved database uses a different schema from this runtime."""

    def __init__(self, version, message):
        super().__init__(message)
        self.version = version


def _invalid_database(error):
    code = getattr(error, 'sqlite_errorcode', 0)
    return (code & 0xff) in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB)


def runtime_payload_identity():
    """Cooperative exact source/data identity, not authentication of the host."""
    from . import __version__
    root = Path(__file__).resolve().parent

    def raise_walk_error(error):
        raise error

    files = {}
    try:
        for folder, directories, names in root.walk(on_error=raise_walk_error):
            if '__pycache__' in directories:
                directories.remove('__pycache__')
            for name in names:
                if name == '__pycache__':
                    continue
                path = folder / name
                if stat.S_ISREG(path.stat().st_mode):
                    files[path.relative_to(root).as_posix()] = digest(path.read_bytes())
    except OSError as error:
        raise RuntimePayloadUnavailable('Runtime payload could not be read. Check the SEH installation permissions.') from error
    return {'application': __version__, 'payload_sha256': digest(encode(files))}


def now():
    return datetime.now(timezone.utc).isoformat()

def new_id(prefix):
    return prefix + '-' + uuid4().hex


def _require_unaliased_state(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
        raise ContractError('State must be a regular, non-aliased database file')


class Store:
    def __init__(self, path, *, _publish_to=None):
        self.path = Path(path).absolute()
        self.read_only=False
        self._private_publication_path = None
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # New-version clients serialize initialization; old clients do not honor
        # this lock. Never upgrade a legacy database in place.
        lock=os.open(str(self.path)+'.init.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX)
            runtime = None if self.path.exists() else runtime_payload_identity()
            created=False
            try:
                fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                os.close(fd);created=True
            except FileExistsError:
                if _publish_to is not None:
                    raise ContractError('Publication requires a new private database')
            _require_unaliased_state(self.path)
            self.db=sqlite3.connect(self.path,timeout=15,isolation_level=None)
            self.db.row_factory=sqlite3.Row
            try:
                version=self.db.execute('PRAGMA user_version').fetchone()[0]
                if version!=SCHEMA_VERSION and not (created and version==0):
                    raise StateSchemaMismatch(version, 'Unsupported database version; explicit stopped-client staged migration required; no in-place upgrade')
                if created:
                    self._configure()
                    if _publish_to is not None:
                        self._private_publication_path = str(Path(_publish_to).resolve())
                    self._initialize(mode='ACTIVE', runtime=runtime, publication_path=self._private_publication_path)
                self._load_authority()
                # Validate origin/runtime before configuring an existing store.
                if not created:self._configure()
                if self.mode=='STAGED':self.db.execute('PRAGMA query_only=ON')
            except BaseException as error:
                self.db.close()
                if _invalid_database(error):
                    raise StateDatabaseInvalid('Saved state database is invalid or damaged') from error
                raise
        finally:
            os.close(lock)

    def _configure(self):
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA busy_timeout=15000')
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')

    def _initialize(self, *, mode, migration=None, runtime=None, publication_path=None):
        # Private initializer: used only for new files or a distinct staged copy.
        if runtime is None:
            runtime = runtime_payload_identity()
        self.db.executescript(DDL)
        for table in ('artifacts', 'receipts', 'events'):
            for op in ('UPDATE', 'DELETE'):
                self.db.execute(f'''CREATE TRIGGER IF NOT EXISTS immutable_{table}_{op.lower()}
                    BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'immutable record'); END''')
        from .trial import init_trials
        init_trials(self)
        from .candidate_verification import init_checks
        init_checks(self)
        from .general_compilation import init
        init(self)
        from .semantic_analysis import init as init_semantic
        init_semantic(self)
        from .execution_plan import init as init_plan
        from .parallel_lab import init as init_parallel
        init_plan(self)
        init_parallel(self)
        from .general_verification import init as init_general_checks
        init_general_checks(self)
        from .implementation_batch import init as init_batches
        init_batches(self)
        from .runtime_journal import init as init_runtime_probes
        init_runtime_probes(self)
        from .write_probe import init as init_write_probes
        init_write_probes(self)
        from .advisory import init as init_advisory
        init_advisory(self)
        from .recovery import init as init_recovery
        init_recovery(self)
        self.db.execute("CREATE TABLE authority_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('ACTIVE','STAGED')), migration BLOB)")
        epoch=new_id('EPOCH')
        self.db.execute('INSERT INTO authority_meta VALUES(1,?,?,?)',(epoch,mode,encode(migration) if migration else None))
        self.db.execute('CREATE TABLE runtime_binding (singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding BLOB NOT NULL)')
        st=self.path.stat()
        binding={'runtime':runtime,'epoch':epoch,'mode':mode,'uid':os.geteuid(),'file_key':[st.st_dev,st.st_ino]}
        if publication_path is not None:
            binding['publication_path'] = publication_path
        self.db.execute('INSERT INTO runtime_binding VALUES(1,?)',(encode(binding),))
        for op in ('UPDATE','DELETE'):
            self.db.execute(f"CREATE TRIGGER immutable_runtime_binding_{op.lower()} BEFORE {op} ON runtime_binding BEGIN SELECT RAISE(ABORT,'immutable runtime binding'); END")
        self.db.execute(f'PRAGMA user_version={SCHEMA_VERSION}')

    def _load_authority(self):
        if self.db.execute('PRAGMA user_version').fetchone()[0]!=SCHEMA_VERSION:
            raise ContractError('State schema changed; client fenced')
        row=self.db.execute('SELECT epoch,mode FROM authority_meta WHERE singleton=1').fetchone()
        if not row or not row['epoch'] or row['mode'] not in ('ACTIVE','STAGED'):
            raise ContractError('State authority identity unavailable')
        self.epoch=row['epoch'];self.mode=row['mode']
        st=self.path.stat();self.file_key=(st.st_dev,st.st_ino)
        self._runtime_binding=self._check_runtime_binding(read_only=self.read_only)

    def _check_runtime_binding(self, *, read_only=False):
        try:
            row=self.db.execute('SELECT binding FROM runtime_binding WHERE singleton=1').fetchone()
            record=decode(row['binding']) if row else None
        except (sqlite3.Error,ValueError,TypeError,KeyError) as exc:
            raise StateBindingInvalid('Runtime/store binding unavailable; client fenced') from exc
        fields = {'runtime', 'epoch', 'mode', 'uid', 'file_key'}
        if not isinstance(record, dict) or set(record) not in (fields, fields | {'publication_path'}):
            raise StateBindingInvalid('Runtime/store binding mismatch; client fenced')
        if 'publication_path' in record and (
            not isinstance(record['publication_path'], str) or not Path(record['publication_path']).is_absolute()
        ):
            raise ContractError('Runtime/store publication path invalid; client fenced')
        if record['runtime']!=runtime_payload_identity() or record['epoch']!=self.epoch or record['mode']!=self.mode:
            raise ContractError('Runtime/store binding mismatch; client fenced')
        if not read_only and not self._matches_origin(record):
            raise ContractError('Authoritative database origin mismatch; copied or foreign store fenced')
        return record

    def _matches_origin(self, binding):
        if binding['uid'] != os.geteuid() or binding['file_key'] != list(self.file_key):
            return False
        publication_path = binding.get('publication_path')
        return publication_path is None or publication_path in (
            str(self.path.absolute()), getattr(self, '_private_publication_path', None),
        )

    @classmethod
    def ensure_initialized(cls, path):
        """Initialize new state or validate the existing authority without a writable open."""
        path = Path(path)
        if not path.exists():
            with cls(path):
                return
        try:
            lock = os.open(str(path)+'.init.lock', os.O_RDONLY|os.O_NOFOLLOW)
        except FileNotFoundError:
            lock = None
        try:
            if lock is not None:
                # Wait for any creator that has made the database file visible.
                fcntl.flock(lock, fcntl.LOCK_SH)
            _require_unaliased_state(path)
            with cls.open_readonly(path) as store:
                if not store.is_bound_origin:
                    raise ContractError('Authoritative database origin mismatch; copied or foreign store fenced')
        finally:
            if lock is not None:
                os.close(lock)

    @property
    def is_bound_origin(self):
        """Whether this connection opened the file and owner bound by the store."""
        return self._matches_origin(self._runtime_binding)

    def assert_writable(self):
        # Recheck at each transaction/dispatch, not merely at connection opening.
        if self.db.execute('PRAGMA user_version').fetchone()[0]!=SCHEMA_VERSION:
            raise ContractError('State schema changed; client fenced')
        try:st=self.path.stat()
        except OSError as exc:raise ContractError('State file unavailable; client fenced') from exc
        if self.path.is_symlink() or st.st_nlink!=1 or (st.st_dev,st.st_ino)!=self.file_key:
            raise ContractError('State file identity changed; client fenced')
        row=self.db.execute('SELECT epoch,mode FROM authority_meta WHERE singleton=1').fetchone()
        if not row or row['epoch']!=self.epoch or row['mode']!=self.mode:
            raise ContractError('State authority epoch changed; client fenced')
        if self._check_runtime_binding(read_only=self.read_only)!=self._runtime_binding:
            raise ContractError('Runtime/store binding changed; client fenced')
        if self.mode!='ACTIVE':raise ContractError('Staged historical copy is inspection-only; activation not qualified')
        if self.read_only:raise ContractError('Read-only projection cannot authorize execution')

    @classmethod
    def open_readonly(cls,path):
        """Projection connection; no migration, write lock or journal mutation."""
        self=cls.__new__(cls);self.path=Path(path);self.read_only=True
        self.db=sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2,isolation_level=None)
        self.db.row_factory=sqlite3.Row
        try:
            self.db.execute('PRAGMA query_only=ON')
            self.db.execute('PRAGMA busy_timeout=2000')
            version=self.db.execute('PRAGMA user_version').fetchone()[0]
            if version!=SCHEMA_VERSION:
                raise StateSchemaMismatch(version, 'State migration required before reading projection')
            self._load_authority()
        except BaseException as error:
            self.db.close()
            if _invalid_database(error):
                raise StateDatabaseInvalid('Saved state database is invalid or damaged') from error
            raise
        return self

    def close(self): self.db.close()
    def __enter__(self): return self
    def __exit__(self, *args): self.close()

    @contextmanager
    def tx(self):
        self.assert_writable()
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.assert_writable()
            yield
            self.assert_writable()
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise

    def _put(self, kind, raw):
        ref = Ref(new_id('ART'), 1, digest(raw))
        self.db.execute('INSERT INTO artifacts VALUES(?,?,?,?,?)',
                        (ref.id, ref.revision, ref.sha256, kind, raw))
        return ref.json()

    def artifact(self, ref, kind=None):
        if not isinstance(ref, dict) or set(ref) != {'id','revision','sha256'}:
            raise ContractError('Exact artifact reference required')
        row = self.db.execute('SELECT * FROM artifacts WHERE id=? AND revision=?',
                              (ref['id'],ref['revision'])).fetchone()
        if row is None or row['digest'] != ref['sha256'] or digest(row['raw']) != ref['sha256']:
            raise ContractError('Artifact missing or identity mismatch')
        if kind is not None and row['kind'] != kind:
            raise ContractError('Artifact type mismatch')
        return row['raw']

    def _replay(self, command_id, boundary, h):
        row = self.db.execute('SELECT * FROM receipts WHERE command_id=?',(command_id,)).fetchone()
        if row is None: return None
        if (row['actor'], row['channel'], row['request_digest']) != (boundary.actor,boundary.channel,h):
            raise ContractError('Conflicting command replay')
        return decode(row['response'])

    def _receipt(self, command_id, boundary, h, response):
        self.db.execute('INSERT INTO receipts VALUES(?,?,?,?,?)',
                        (command_id,boundary.actor,boundary.channel,h,encode(response)))
        return response

    def _event(self, run, gen, kind, payload):
        self.db.execute('INSERT INTO events(run_id,generation,kind,payload,ts) VALUES(?,?,?,?,?)',
                        (run,gen,kind,encode(payload),now()))

    def import_source(self, raw, *, expected_sha256, command_id, boundary):
        """Caller supplies the explicitly selected file bytes; no path traversal or shell."""
        if not isinstance(raw, bytes) or digest(raw) != expected_sha256:
            raise ContractError('Source digest does not match selected bytes')
        if not isinstance(boundary, LocalBoundary) or boundary.channel not in ('selected_action','natural_language_proposal','automation_client'):
            raise ContractError('Unsupported interaction boundary')
        if not isinstance(command_id,str) or not 1 <= len(command_id) <= 128:
            raise ContractError('Invalid command identity')
        spans = raw_spans(raw)
        contract = fixed_contract(raw)
        h = digest(encode({'operation':'import_source','source_sha256':expected_sha256}))
        with self.tx():
            prev = self._replay(command_id,boundary,h)
            if prev is not None: return prev
            source = self._put('source',raw)
            span_ref = self._put('source_inventory',encode(contract['spans'] if contract else spans))
            contract_ref = self._put('fixture_contract',data('fixture-contract.json')) if contract else None
            baseline = self._put('baseline',encode({'schema_version':'foundation-0.1',
                'source_ref':source,'span_ref':span_ref,'contract_ref':contract_ref,
                'semantic_status':'candidate_pending_review' if contract else 'unreviewed',
                'approved':False}))
            policy = self._put('policy',encode(POLICY))
            run = new_id('RUN'); project = new_id('PRJ')
            self.db.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',
                            (run,project,0,'review_required',encode(baseline),encode(policy),now()))
            self._event(run,0,'source_imported',{'baseline_ref':baseline,'source_ref':source})
            return self._receipt(command_id,boundary,h,{'run_ref':run,'project_ref':project,
                                 'generation':0,'status':'review_required','baseline_ref':baseline})

    def snapshot(self, run_id):
        row = self.db.execute('SELECT * FROM runs WHERE id=?',(run_id,)).fetchone()
        if row is None: raise ContractError('Unknown run')
        b, p = decode(row['baseline_ref']), decode(row['policy_ref'])
        baseline = decode(self.artifact(b,'baseline'))
        policy = decode(self.artifact(p,'policy'))
        if policy != POLICY: raise ContractError('Unexpected policy revision')
        raw = self.artifact(baseline['source_ref'],'source')
        spans = decode(self.artifact(baseline['span_ref'],'source_inventory'))
        pos = 0
        for s in spans:
            if s['start'] != pos or s['end'] <= pos or raw[pos:s['end']] != s['quote'].encode('utf-8'):
                raise ContractError('Source inventory inconsistent')
            pos = s['end']
        if pos != len(raw): raise ContractError('Source inventory incomplete')
        contract = None
        if baseline['contract_ref'] is not None:
            candidate = self.artifact(baseline['contract_ref'],'fixture_contract')
            contract = fixed_contract(raw)
            if contract is None or candidate != data('fixture-contract.json') or spans != contract['spans']:
                raise ContractError('Fixed fixture contract does not match stored source')
        result = {'run_ref':row['id'],'project_ref':row['project_ref'],'generation':row['generation'],
                'state':row['state'],'baseline_ref':b,'policy_ref':p,'source_ref':baseline['source_ref'],
                'source_bytes':len(raw),'spans':spans,'contract':contract,
                'semantic_status':baseline['semantic_status'], 'approved':False,
                'blockers':['Semantic and oracle approval pending',
                    'Production dispatch disabled; separate disposable Codex trial remains unqualified',
                    'Only bounded disposable qualification verification is available; production acceptance disabled'],
                'acceptance':'NOT_EVALUATED'}
        from .general_compilation import summary
        general=summary(self,run_id)
        if general is not None:
            from .semantic_analysis import summary as semantic_summary
            general['semantic_analysis']=semantic_summary(self,run_id)
            from .execution_plan import latest as latest_plan
            plan=latest_plan(self,run_id)
            if plan:general['execution_plan']={'id':plan['id'],'plan_ref':plan['plan_ref'],'current':plan['current'],'unit_count':len(plan['plan']['units']),'dispatch_authorized':False}
            from .general_verification import latest as latest_check
            check=latest_check(self,run_id)
            if check:general['cli_diagnostic']={'id':check['id'],'state':check['state'],'plan_ref':check['plan_ref'],'result_ref':check['result_ref'],'current_review':check['current_review'],'scope':'standalone_cli_finite_scenarios','production_acceptance':'NOT_EVALUATED'}
            from .implementation_batch import latest as latest_batch
            batch=latest_batch(self,run_id)
            if batch:general['implementation_batch']={'id':batch['id'],'state':batch['state'],'result_ref':batch['result_ref'],'production_acceptance':'NOT_EVALUATED'}
            result['general']=general
            result['source_bytes']=general['source_bytes']
            result['semantic_status']='general_unreviewed' if general['review'] is None else ('general_acknowledged_not_approved' if general['review']['acknowledgement_ref'] else 'general_candidate_pending_review')
            result['blockers']=['Independent semantic review and baseline approval pending', 'General production verification and acceptance unqualified; separate reviewed CLI diagnostics are finite only', 'Production dispatch and acceptance disabled']
            if general['excluded_non_markdown']: result['blockers'].append('Excluded non-Markdown assets require applicability review')
            if general['unreviewed_reference_count']:result['blockers'].append(f"Unreviewed Markdown link/image references: {general['unreviewed_reference_count']}")
            if general['review']:
                a=general['review']['assessment']
                for key in ('unreviewed_spans','obligations_without_claims','open_issues'):
                    if a[key]:result['blockers'].append(f'{key}: {len(a[key])}')
        from .parallel_lab import latest as latest_parallel
        lab=latest_parallel(self,run_id)
        if lab:result['parallel_diagnostic']={'id':lab['id'],'state':lab['state'],'result_ref':lab['result_ref'],'authority':'built_in_fixture_only'}
        return result

    def runs(self):
        return [dict(r) for r in self.db.execute('SELECT id,project_ref,generation,state,created FROM runs ORDER BY created DESC')]

    def events(self, run_id, after=0, limit=100):
        if not isinstance(after,int) or after<0 or not isinstance(limit,int) or not 1<=limit<=1000:
            raise ContractError('Invalid event cursor')
        self.snapshot(run_id)
        return [{**dict(r),'payload':decode(r['payload'])} for r in self.db.execute(
            'SELECT * FROM events WHERE run_id=? AND seq>? ORDER BY seq LIMIT ?', (run_id,after,limit))]

    def _report(self,s):
        report = {'schema_version':'foundation-0.1','run_ref':s['run_ref'],
                'subject':s['baseline_ref'],'policy_ref':s['policy_ref'],
                'observed_generation':s['generation'],'outcome':'INCOMPLETE',
                'acceptance':'NOT_EVALUATED','semantic_status':s['semantic_status'],
                'obligation_inventory':None if s['contract'] is None else [
                    {'id':o['id'],'verification':'NOT_EVALUATED'} for o in s['contract']['obligations']],
                'source_bytes':s['source_bytes'],'span_count':len(s['spans']),
                'blockers':s['blockers'],'trust':'cooperative; not tamper-resistant'}
        if 'general' in s:
            g=s['general']; report['general']=g; report['span_count']=g['span_count']
            report['obligation_inventory']=None if g['review'] is None else [{'id':oid,'verification':'NOT_EVALUATED'} for oid in g['review']['obligation_ids']]
        if 'parallel_diagnostic' in s:report['parallel_diagnostic']=s['parallel_diagnostic']
        return report

    def proposal(self, run_id, action, parameters, boundary):
        s=self.snapshot(run_id)
        return {'schema_version':'0.2','command_id':new_id('CMD'),'actor_ref':boundary.actor,
                'project_ref':s['project_ref'],'run_ref':run_id,'expected_generation':s['generation'],
                'baseline_ref':s['baseline_ref'],'policy_ref':s['policy_ref'],
                'input_origin':boundary.channel,'action':action,'parameters':parameters}

    def submit(self, command, boundary):
        """Shared gateway. Accepted means a proposal was recorded, never a run accepted."""
        validate_action(command)
        if not isinstance(boundary,LocalBoundary) or (command['actor_ref'],command['input_origin']) != (boundary.actor,boundary.channel):
            raise ContractError('Actor/channel not bound to interaction boundary')
        h=digest(encode(command)); cid=command['command_id']
        with self.tx():
            replay=self._replay(cid,boundary,h)
            if replay is not None: return replay
            s=self.snapshot(command['run_ref'])
            if command['project_ref'] != s['project_ref'] or command['baseline_ref'] != s['baseline_ref'] or command['policy_ref'] != s['policy_ref']:
                raise ContractError('Wrong command subject or revision')
            if command['expected_generation'] != s['generation']:
                raise ContractError('Stale command generation')
            action=command['action']; params=command['parameters']
            if action!='request_report' and self.db.execute("SELECT 1 FROM implementation_batches WHERE run_id=? AND state IN ('RUNNING','UNCERTAIN')",(s['run_ref'],)).fetchone():
                raise ContractError('Mutating proposal blocked during active or uncertain implementation batch')
            if self.db.execute("SELECT 1 FROM semantic_jobs WHERE run_id=? AND state IN ('RUNNING','UNCERTAIN')",(s['run_ref'],)).fetchone():
                raise ContractError('Mutating proposal blocked during active or uncertain semantic analysis')
            if self.db.execute("SELECT 1 FROM candidate_checks WHERE run_id=? AND state IN ('RUNNING','PROMOTION_INTENT','UNCERTAIN')",(s['run_ref'],)).fetchone():
                raise ContractError('Mutating proposal blocked during active or uncertain candidate verification')
            if self.db.execute("SELECT 1 FROM trials WHERE run_id=? AND state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN')",(s['run_ref'],)).fetchone():
                raise ContractError('Mutating proposal blocked during active or uncertain trial; use read-only inspection')
            if action not in SUPPORTED_ACTIONS:
                response={'status':'BLOCKED','action':action,'generation':s['generation'],
                          'reason':'No live dispatch, recovery, verification, or acceptance in this foundation'}
                self._event(s['run_ref'],s['generation'],'action_blocked',{'command_id':cid,'action':action})
                return self._receipt(cid,boundary,h,response)
            if params.get('subject_ref') != s['baseline_ref']:
                raise ContractError('Proposal must address current baseline')
            if action=='request_approval' and params['scope_ref'] != s['policy_ref']:
                raise ContractError('Approval request has incorrect scope')
            gen=s['generation']+1
            if action=='request_report':
                record=self._put('incomplete_report',encode(self._report(s)))
            else:
                record=self._put('review_proposal',encode({'action':action,'parameters':params,
                                 'actor':boundary.actor,'authority':'proposal_only'}))
            self.db.execute('UPDATE runs SET generation=? WHERE id=? AND generation=?',(gen,s['run_ref'],s['generation']))
            self._event(s['run_ref'],gen,'proposal_recorded',{'command_id':cid,'action':action,'record_ref':record})
            return self._receipt(cid,boundary,h,{'status':'RECORDED_NOT_AUTHORIZED','action':action,
                                 'record_ref':record,'generation':gen})
