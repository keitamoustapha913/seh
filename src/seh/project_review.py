"""W6.2 reviewed flat-project profile. Cooperative diagnostics, not containment.

The existing controller remains the sole execution authority. A project review
pins a separately selected reference, per-worker write scope and finite oracle.
No source comparison proves semantics; legacy diagnostics remain nonqualifying.
"""
from pathlib import Path
import os
import stat
from .contracts import ContractError, decode, digest, encode
from . import general_compilation as gc, execution_plan as ep

EVENT = 'reviewed_project_profile_v1'
PROFILE = 'reviewed_flat_python_v1'
NESTED_PROFILE = 'reviewed_nested_stdlib_python_v1'
MAX_REVIEWS = 12
MAX_MUTANTS = 6
MAX_PACKET = 4_000_000


def binding(store):
    return {'epoch': store.epoch, 'file_key': list(store.file_key)}


def latest_ref(store, run):
    row = store.db.execute('SELECT payload FROM events WHERE run_id=? AND kind=? ORDER BY seq DESC LIMIT 1', (run, EVENT)).fetchone()
    return decode(row['payload'])['review_ref'] if row else None


def checked_snapshot(files, *, nested=False):
    from .implementation_batch import snapshot
    from .candidate_verification import CODE_LIMIT
    records=snapshot(files,nested=nested)
    if any(b'\x00' in raw or len(raw)>CODE_LIMIT for raw in files.values()):raise ContractError('Reviewed profile requires bounded nonbinary UTF-8 files')
    if len({name.casefold() for name in files})!=len(files):raise ContractError('Ambiguous case-folded file inventory')
    return records


def _canonical_scope(seed, units, allowed, protected, *, nested=False):
    from .implementation_batch import snapshot
    if type(allowed) is not dict or set(allowed) != set(units) or type(protected) is not list:
        raise ContractError('Exact per-unit scope and protected inventory required')
    if any(type(x) is not str for x in protected) or len(set(protected)) != len(protected) or not set(protected) <= set(seed):
        raise ContractError('Protected files must name distinct seed files')
    seen = set()
    for uid, rules in allowed.items():
        if type(rules) is not dict or set(rules) != {'create','modify','delete'}:
            raise ContractError('Explicit create/modify/delete scope required')
        for op, names in rules.items():
            if type(names) is not list or any(type(n) is not str for n in names) or len(names) != len(set(names)):
                raise ContractError('Invalid scope path inventory')
            for n in names:
                snapshot({n:b''},nested=nested)
                if n in seen or n in protected or ((op == 'create') == (n in seed)):
                    raise ContractError('Overlapping, protected or inconsistent scope: '+n)
                seen.add(n)
    return {uid:{op:sorted(names) for op,names in sorted(rules.items())} for uid,rules in sorted(allowed.items())}, sorted(protected)


def _packet(store, run, reference, seed, allowed, protected, entrypoint, contract, mutants, inspection_claims, profile=PROFILE, predecessor=None):
    from . import implementation_batch as ib, general_verification as gv, oracle_v2 as ov
    from .semantic_analysis import compare
    from .trial import runtime_identity
    if profile not in (PROFILE,NESTED_PROFILE):raise ContractError('Unknown project profile')
    nested=profile==NESTED_PROFILE
    review = gc.latest(store,run); plan=ep.latest(store,run)
    if not review or not review['acknowledgement_ref'] or not plan or not plan['current'] or plan['plan']['review_ref']!=review['package_ref']:
        raise ContractError('Current acknowledged source review and execution plan required')
    ep.reconcile_initial_schedule(plan['plan'])
    assessment=gc.validate_review(store,run,reference)
    for a in (assessment,review['assessment']):
        if not a['obligation_count'] or any(a[k] for k in ('unreviewed_spans','obligations_without_claims','open_issues','excluded_non_markdown','unreviewed_reference_count')):
            raise ContractError('Unresolved source or semantic review inventory')
    if compare(reference,review['package'])['differences']:
        raise ContractError('Reference discrepancies must be resolved by a fresh exact review; no waiver in this profile')
    if plan['plan']['blockers'] or any(u['blockers'] for u in plan['plan']['units']):
        raise ContractError('Unresolved execution plan blockers')
    seed=checked_snapshot(ib.unpack(seed),nested=nested);units=[u['id'] for u in plan['plan']['units']]
    allowed,protected=_canonical_scope(seed,units,allowed,protected,nested=nested)
    if type(entrypoint) is not str or not entrypoint.endswith('.py'):raise ContractError('Exact flat Python entrypoint required')
    ib.snapshot({entrypoint:b''},nested=nested)
    possible=set(seed)|{n for rules in allowed.values() for n in rules['create']}
    if len({n.casefold() for n in possible})!=len(possible):raise ContractError('Ambiguous case-folded project paths')
    ib.snapshot({n:b'' for n in possible},nested=nested)
    if entrypoint not in possible or entrypoint in {n for rules in allowed.values() for n in rules['delete']}:
        raise ContractError('Entrypoint missing or scheduled for deletion')
    continuation=None
    if predecessor is not None:
        if not nested:raise ContractError('Continuation requires nested reviewed profile')
        from .verified_checkpoint import predecessor_profile
        continuation=predecessor_profile(store,run,review,plan['plan'],seed,allowed,protected,predecessor)
    coverage=gv.validate(contract,review)
    v2=contract['schema_version']==ov.PROFILE
    if continuation and continuation['predecessor']['contract']['schema_version']!=contract['schema_version']:raise ContractError('Mixed continuation oracle versions')
    claims={c['id']:c for c in review['package']['claims']}
    if type(inspection_claims) is not dict:raise ContractError('Invalid inspection mapping')
    for c,p in inspection_claims.items():
        if c not in claims or claims[c]['method']!='inspection':raise ContractError('Invalid inspection claim')
        if type(p) is str and p in protected:continue
        if nested:
            if isinstance(p,dict) and p.get('kind')=='verified_order' and continuation:
                from .verified_checkpoint import validate_order_rule
                validate_order_rule(p,plan['plan'],continuation['first_units'],continuation['second_units']);continue
            from .nested_project import validate_inspection
            validate_inspection(p,possible);continue
        raise ContractError('Inspection mapping limited to reviewed protected-file byte preservation')
    missing=set(claims)-set(coverage['mapped_claim_ids'])-set(inspection_claims)
    if missing:raise ContractError('Mandatory claim coverage missing: '+','.join(sorted(missing)))
    if type(mutants) is not list or not 1<=len(mutants)<=MAX_MUTANTS:raise ContractError('Separately selected finite semantic mutant inventory required')
    seen=set();covered=set();out=[]
    for m in mutants:
        if type(m) is not dict or set(m)!={'id','files','contradicts','rationale'} or type(m['id']) is not str or not gv.ID.fullmatch(m['id']) or m['id'] in seen:
            raise ContractError('Invalid mutant identity')
        files=checked_snapshot(ib.unpack(m['files']),nested=nested)
        if entrypoint not in files or not files or not set(files)<=possible:
            raise ContractError('Mutant must use reviewed project file inventory')
        # Keep protected source/assets identical; the independent test is not a scope bypass.
        if any(files.get(p)!=seed[p] for p in protected):raise ContractError('Mutant changes protected file')
        targets=m['contradicts']
        if type(targets) is not list or (not targets and not v2) or any(type(c) is not str for c in targets) or len(set(targets))!=len(targets) or not set(targets)<=set(coverage['mapped_claim_ids']):
            raise ContractError('Invalid mutant claim targets')
        if type(m['rationale']) is not str or not m['rationale'].strip() or len(m['rationale'].encode())>2048:raise ContractError('Independent mutant rationale required')
        seen.add(m['id']);covered.update(targets);out.append({**m,'files':files,'contradicts':sorted(targets)})
    if v2:ov.validate_variants(contract,out)
    if covered!=set(coverage['mapped_claim_ids']):raise ContractError('Every dynamic claim requires a reviewed distinguishing mutant target')
    if any(c['target'].casefold() in {n.split('/')[0].casefold() for n in possible} for c in contract['cases']):raise ContractError('Verification target collides with reviewed project inventory')
    p={'version':1,'profile':profile,'store':binding(store),'run_id':run,'manifest_ref':review['package']['manifest_ref'],
       'review_ref':review['package_ref'],'acknowledgement_ref':review['acknowledgement_ref'],'execution_plan_ref':plan['plan_ref'],
       'runtime':runtime_identity(),'reference':reference,'seed':seed,'allowed':allowed,'protected':protected,'entrypoint':entrypoint,
       'contract':contract,'mutants':sorted(out,key=lambda m:m['id']),'inspection_claims':inspection_claims,
       'reference_origin':'operator_selected_not_authenticated','effects':'cooperative_local_read_only_runtime_no_containment',
       'semantic_completeness':'UNKNOWN','production_acceptance':'NOT_EVALUATED'}
    if nested:p['dependency_policy']='stdlib_only_no_dependency_installation'
    if continuation:p['continuation']=continuation
    if len(encode(p))>MAX_PACKET:raise ContractError('Project review exceeds bounded packet budget')
    return p


def prepare(store,run,reference,files,allowed,protected,entrypoint,contract,mutants,inspection_claims=None,*,profile=PROFILE,predecessor=None):
    from .implementation_batch import snapshot
    p=_packet(store,run,reference,snapshot(files,nested=profile==NESTED_PROFILE),allowed,protected,entrypoint,contract,mutants,inspection_claims or {},profile,predecessor)
    return {'plan':p,'sha256':digest(encode(p))}


def _rebuild(store,p):
    return _packet(store,p['run_id'],p['reference'],p['seed'],p['allowed'],p['protected'],p['entrypoint'],p['contract'],p['mutants'],p['inspection_claims'],p['profile'],p.get('continuation',{}).get('predecessor'))


def challenge(review):return 'REVIEW PROJECT '+review['sha256']


def authorize(store,review,boundary,*,confirmation):
    from .admission import assert_idle
    gc._local(boundary);p=review['plan']
    with store.tx():
        assert_idle(store)
        if review['sha256']!=digest(encode(p)) or confirmation!=challenge(review) or _rebuild(store,p)!=p:raise ContractError('Exact fresh project review required')
        if store.db.execute('SELECT count(*) FROM events WHERE run_id=? AND kind=?',(p['run_id'],EVENT)).fetchone()[0]>=MAX_REVIEWS:raise ContractError('Project review budget exhausted')
        ref=store._put('reviewed_project_profile_v1',encode({'review':review,'actor':boundary.actor,'channel':boundary.channel}))
        gen=store.db.execute('SELECT generation FROM runs WHERE id=?',(p['run_id'],)).fetchone()[0]
        store._event(p['run_id'],gen,EVENT,{'review_ref':ref})
    return ref


def current(store,run,ref):
    if ref is None or latest_ref(store,run)!=ref:raise ContractError('Current exact project review required')
    rec=decode(store.artifact(ref,'reviewed_project_profile_v1'));r=rec['review'];p=r['plan']
    if rec['actor']!='local-operator' or rec['channel']!='selected_action' or p['run_id']!=run or r['sha256']!=digest(encode(p)) or p['store']!=binding(store) or _rebuild(store,p)!=p:
        raise ContractError('Stale or mismatched project review')
    return p


def check_scope(seed,files,rules):
    from .implementation_batch import unpack
    base=unpack(seed);candidate=unpack(files)
    changes={'create':sorted(set(candidate)-set(base)),'delete':sorted(set(base)-set(candidate)),
             'modify':sorted(n for n in set(base)&set(candidate) if base[n]!=candidate[n])}
    if any(not set(names)<=set(rules[op]) for op,names in changes.items()):raise ContractError('Captured change outside reviewed worker scope')
    return changes


def capture_flat(root,*,git=False):
    """Bounded no-follow capture; same-user races and transient effects not excluded."""
    from .implementation_batch import snapshot, MAX_BYTES, MAX_FILES
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise ContractError('Flat capture root unavailable')
    files={};modes={};total=0
    for path in sorted(root.iterdir()):
        if git and path.name=='.git':
            if path.is_symlink() or not path.is_dir():raise ContractError('Git directory changed type')
            continue
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or stat.S_IMODE(st.st_mode) not in (0o600,0o644) or st.st_size>MAX_BYTES-total or len(files)>=MAX_FILES:
            raise ContractError('Unsupported file type, mode, link or size: '+path.name)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno());raw=f.read(MAX_BYTES-total+1);b=os.fstat(f.fileno())
        def identity(x):return (x.st_dev,x.st_ino,x.st_size,x.st_mode,x.st_nlink,x.st_mtime_ns,x.st_ctime_ns)
        if identity(st)!=identity(a) or identity(a)!=identity(b) or identity(b)!=identity(path.lstat()) or len(raw)!=a.st_size:
            raise ContractError('File changed during scoped capture')
        files[path.name]=raw;modes[path.name]=stat.S_IMODE(a.st_mode);total+=len(raw)
    return checked_snapshot(files),modes


def reconcile_scope(p,uid,item):
    if not p.get('project_review_ref'):return
    files=item['files'];scope=item.get('scope_observation',{})
    changes=check_scope(p['seed'],files,p['project_scope'][uid])
    before=scope.get('before_modes',{});after=scope.get('after_modes',{})
    if scope.get('changes')!=changes or set(before)!=set(p['seed']) or set(after)!=set(files) or any(type(v) is not int or v not in (0o600,0o644) for v in [*before.values(),*after.values()]) or any(before[n]!=after[n] for n in set(before)&set(after)):
        raise ContractError('Scoped capture mode or change receipt mismatch')


def capture_nested(root, *, git=False, ignored=()):
    from .nested_project import capture
    return capture(root,git=git,ignored=ignored)
