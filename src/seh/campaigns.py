"""Bounded verification registry. Only explicitly pinned fixture profiles are authorized.

The adapter key is a capability identifier, never a shell command or import path.
New profiles require independently reviewed source mapping and an adapter implementation.
"""
import re
from .contracts import ContractError, data, decode, digest, encode, FIXTURE_SOURCE
from .fixture_lab import MODES, PROGRAM

LEGACY='single-v1'
MULTI='dryrun-multi-v1'
CLAIMS=('CLM-01','CLM-02','CLM-03')
FAULTS={'delete':'CLM-03','restore':'CLM-03','wrong_output':'CLM-01','wrong_exit':'CLM-02'}
ADAPTER='python-cli-target-inotify-v1'
LIMITATIONS=['Finite regular-file scenarios only; no universal filesystem or input guarantee.',
             'Native cooperative observations; no containment or authenticated evidence.',
             'Exact output and argument conventions are proposed operationalizations requiring operator review.']


def _object(obj,keys):
    if type(obj) is not dict or set(obj)!=set(keys.split()):raise ContractError('Unexpected verification contract fields')


def validate(profile):
    _object(profile,'id source_sha256 adapter composition claims cases limitations')
    if profile['id']!=MULTI or profile['source_sha256']!=FIXTURE_SOURCE:raise ContractError('Unsupported source/profile identity')
    if type(profile['adapter']) is not str or profile['adapter'] not in ADAPTERS:raise ContractError('Unsupported verification adapter')
    if profile['composition']!='all_of' or profile['claims']!=list(CLAIMS) or profile['limitations']!=LIMITATIONS:
        raise ContractError('Missing mandatory claims, limitations or composition')
    cases=profile['cases']
    if type(cases) is not list or not 2<=len(cases)<=8:raise ContractError('Unsupported scenario count')
    seen=set();targets=set()
    for case in cases:
        _object(case,'scenario oracles')
        s=case['scenario'];_object(s,'id argv target initial_content timeout_seconds required_faults limitations')
        name=s['target'];sid=s['id']
        if not isinstance(sid,str) or not re.fullmatch(r'SCN-[A-Z0-9-]{1,48}',sid) or sid in seen:
            raise ContractError('Invalid or duplicate scenario identity')
        if (not isinstance(name,str) or not name or len(name.encode())>160 or name in {'.','..','tool.py','home','tmp'}
            or name.startswith('-') or any(ch in name for ch in '/\\\0\r\n') or name in targets):
            raise ContractError('Unsupported or duplicate target filename')
        seen.add(sid);targets.add(name)
        if s['argv']!=['clean','--dry-run',name] or type(s['initial_content']) is not str or len(s['initial_content'].encode())>4096 or type(s['timeout_seconds']) is not int or not 1<=s['timeout_seconds']<=5:
            raise ContractError('Unsupported scenario invocation or fixture budget')
        if s['required_faults']!=list(FAULTS) or s['limitations']!=LIMITATIONS:raise ContractError('Mandatory fault controls missing')
        if case['oracles']!=oracles_for(name):raise ContractError('Oracle is not the pinned source-specific operationalization')
    return profile


def oracles_for(target):
    return [{'id':'OR-OUTPUT','type':'exact_stdout_utf8','expected':f'Would remove: {target}\n'},
            {'id':'OR-EXIT','type':'exit_code','expected':0},
            {'id':'OR-NOWRITE','type':'no_target_mutation','expected':True}]


def control_code(mode,scenario):
    if mode not in MODES:raise ContractError('Unknown fault control')
    # Exact known implementation, parameterized solely by a validated regular basename.
    return (PROGRAM.replace('mode = MODE','mode = '+repr(mode))
            .replace("['clean', '--dry-run', 'target.txt']",repr(scenario['argv']))
            .replace("Path('target.txt')",'Path('+repr(scenario['target'])+')')
            .replace("'Would remove: target.txt'",repr('Would remove: '+scenario['target']))).encode()


def observe_adapter(*args,**kwargs):
    from .candidate_verification import observe
    return observe(*args,**kwargs)


ADAPTERS={ADAPTER:observe_adapter}


def load(profile_id):
    if profile_id!=MULTI:raise ContractError('Unknown multi-scenario profile')
    raw=data('dryrun-campaign.json')
    if digest(raw)!=PINNED:raise ContractError('Bundled verification campaign changed')
    return validate(decode(raw))


def aggregate(results,profile):
    """All cases required; a missing scenario/claim is never a successful result."""
    required={c['scenario']['id'] for c in profile['cases']}
    if set(results)-required:raise ContractError('Unexpected scenario evidence')
    out={}
    for claim in CLAIMS:
        outcomes=[results.get(sid,{}).get('claims',{}).get(claim,'INCONCLUSIVE') for sid in required]
        out[claim]='CONTRADICTED' if 'CONTRADICTED' in outcomes else 'SUPPORTED' if all(v=='SUPPORTED' for v in outcomes) else 'INCONCLUSIVE'
    return out


def supported_evidence(e,profile,*,code_sha256,assess):
    """Reconcile every observation/claim on promotion and recovery; not authenticity."""
    required={c['scenario']['id']:c for c in profile['cases']}
    if not e or e.get('profile_sha256')!=digest(encode(profile)) or e.get('adequate') is not True:return False
    if set(e.get('controls',{}))!=set(required) or not e.get('candidate'):return False
    results=e['candidate'].get('scenarios',{})
    if set(results)!=set(required):return False
    for sid,c in required.items():
        controls=e['controls'][sid]
        if not controls_adequate(controls,c,assess):return False
        item=results[sid];obs=item['observation']
        if obs.get('code_sha256')!=code_sha256 or item['claims']!=assess(obs,c['scenario'],c['oracles']) or set(item['claims'])!=set(CLAIMS) or not all(v=='SUPPORTED' for v in item['claims'].values()):return False
    return e['candidate']['claims']==aggregate(results,profile) and all(v=='SUPPORTED' for v in e['candidate']['claims'].values())


def controls_adequate(records,case,assess):
    if set(records)!=set(MODES):return False
    for mode,record in records.items():
        obs=record['observation'];claims=record['claims']
        if obs.get('code_sha256')!=digest(control_code(mode,case['scenario'])) or claims!=assess(obs,case['scenario'],case['oracles']) or obs.get('reason') is not None or obs.get('quiescence')!='observed_group_absent':return False
        expected={k:'SUPPORTED' for k in CLAIMS}
        if mode!='correct':expected[FAULTS[mode]]='CONTRADICTED'
        if claims!=expected:return False
    return True

PINNED='e05340c0e1bb05b553ba628251ec02f643bea69ced33ca7f8965ac65cebb9fdb'
