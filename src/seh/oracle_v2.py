"""Experimental finite observation profile. No semantic or execution authority.

The profile is explicit in the contract and each case so worker code identities
and historical interpretations remain reproducible. Only reviewed projects may
use it. Native diagnostics are not containment.
"""
import json
import re
from .contracts import ContractError
from .candidate_verification import OUTPUT_LIMIT

PROFILE = 'cli-observations-0.2'
KINDS = {'stdout_integer_value':'cli', 'stdout_integer_lf':'cli', 'stdout_json_string':'cli'}
CATEGORIES = {'SUPPORTED','CONTRADICTED','INCONCLUSIVE'}
INTEGER = re.compile(r'[+-]?[0-9]+\Z', re.ASCII)
MAX_EXPECTED = 10**100
MAX_CAPTURE = min(128_000, OUTPUT_LIMIT)


def enabled(case):
    return case.get('oracle_profile') == PROFILE


def validate_expected(kind, value):
    if kind == 'stdout_integer_value' and (type(value) is not int or abs(value)>MAX_EXPECTED):
        raise ContractError('Bounded integer expectation required')
    if kind == 'stdout_integer_lf' and value is not True:
        raise ContractError('Positive integer LF expectation required')
    if kind == 'stdout_json_string':
        if type(value) is not str:
            raise ContractError('JSON string expectation required')
        try:
            if len(value.encode('utf-8')) > 16_000:raise ContractError('JSON string expectation exceeds budget')
        except UnicodeEncodeError as exc:raise ContractError('Invalid Unicode expectation') from exc


def validate_case(case):
    kinds={c['kind'] for c in case['checks']}
    stdout={k for k in kinds if k.startswith('stdout_')}
    # Only the two orthogonal integer predicates may coexist. Other logical
    # overlaps require a separately designed control generator.
    if len(stdout)>1 and stdout!={'stdout_integer_value','stdout_integer_lf'}:
        raise ContractError('Unsupported overlapping stdout predicates')


def validate_globals(contract, review):
    claims=review['package']['claims']
    globals_={o['id'] for o in review['package']['obligations'] if o['scope']=='global'}
    required={c['id'] for c in claims if c['method']=='filesystem' and set(c['obligation_ids'])&globals_}
    declared=contract['global_target_claims']
    if type(declared) is not list or any(type(c) is not str for c in declared) or len(declared)!=len(set(declared)) or set(declared)!=required:
        raise ContractError('Exact global filesystem claim declaration required')
    for case in contract['cases']:
        actual={c['claim_id'] for c in case['checks'] if c['kind']=='target_unchanged' and c['expected'] is True}
        if not required<=actual:raise ContractError('Missing global target assertion in '+case['id'])


def validate_variants(contract, variants):
    """Complete finite control matrix, including at least one valid alternative.
    The authored categories are reviewed expectations, not observed facts.
    """
    matrix=contract['variant_expectations']
    if type(matrix) is not dict or set(matrix)!={m['id'] for m in variants}:
        raise ContractError('Exact variant matrix inventory required')
    positive=0
    for m in variants:
        cells=matrix[m['id']]
        if type(cells) is not dict or set(cells)!={c['id'] for c in contract['cases']}:
            raise ContractError('Exact variant case matrix required')
        contradicted=set()
        for case in contract['cases']:
            row=cells[case['id']]
            if type(row) is not dict or set(row)!={c['claim_id'] for c in case['checks']} or any(type(v) is not str or v not in ('SUPPORTED','CONTRADICTED') for v in row.values()):
                raise ContractError('Exact determinate variant claim matrix required')
            contradicted.update(k for k,v in row.items() if v=='CONTRADICTED')
        if contradicted!=set(m['contradicts']):raise ContractError('Variant targets differ from expected matrix')
        if not contradicted:positive+=1
    if not positive:raise ContractError('At least one reviewed valid alternative required')


def capture_valid(obs):
    # New profile requires explicit completion, never default missing fields to
    # success. Filesystem observations still use the existing monitor contract.
    return (type(obs) is dict and obs.get('reason','MISSING') is None and
            obs.get('launched') is True and type(obs.get('transport')) is dict and
            obs['transport'].get('observed_pipe_eof') is True and
            obs.get('quiescence')=='observed_group_absent' and
            obs.get('script_stable') is True and obs.get('monitor_available') is True and
            obs.get('monitor_loss') is False and type(obs.get('events')) is list and
            all(type(e) is dict and type(e.get('name')) is str and type(e.get('mask')) is int for e in obs['events']) and
            type(obs.get('before')) is dict and type(obs.get('after')) is dict)


def captured_hex(obs, field):
    hx=obs.get(field)
    return type(hx) is str and len(hx)<=2*MAX_CAPTURE and len(hx)%2==0 and re.fullmatch(r'[0-9a-fA-F]*',hx) is not None


def assess_output(obs, kind, expected):
    if not capture_valid(obs) or not captured_hex(obs,'stdout_hex'):return 'INCONCLUSIVE'
    try:text=bytes.fromhex(obs['stdout_hex']).decode('utf-8')
    except UnicodeDecodeError:return 'CONTRADICTED'
    if kind=='stdout_integer_lf':
        match=text.endswith('\n') and INTEGER.fullmatch(text[:-1]) is not None
    elif kind=='stdout_integer_value':
        v=text.strip(' \t\r\n')
        if INTEGER.fullmatch(v) is None:return 'CONTRADICTED'
        digits=v.lstrip('+-').lstrip('0') or '0'
        match=(('-' if v.startswith('-') and digits!='0' else '')+digits)==str(expected)
    elif kind=='stdout_json_string':
        try:val=json.loads(text)
        except (ValueError,RecursionError):return 'CONTRADICTED'
        match=type(val) is str and val==expected
    else:raise ContractError('Unknown output predicate')
    return 'SUPPORTED' if match else 'CONTRADICTED'


def stdout_control(expected,fault):
    if 'stdout_integer_value' in expected or 'stdout_integer_lf' in expected:
        val=expected.get('stdout_integer_value',0)
        if fault=='stdout_integer_value':val=val+1 if val<MAX_EXPECTED else val-1
        return str(val)+('' if fault=='stdout_integer_lf' else '\n')
    if 'stdout_json_string' in expected:
        val=expected['stdout_json_string']
        if fault=='stdout_json_string':val+='__seh_fault__'
        return json.dumps(val,ensure_ascii=False)+'\n'
    return None


def case_categories(contract, result):
    """Categorical projection only; receipt reconciliation is a separate step."""
    rows=[];cases=result['cases']
    for case in contract['cases']:
        cid=case['id'];ids={c['claim_id'] for c in case['checks']}
        item=cases.get(cid);raw=(item.get('candidate') or {}).get('claims') if type(item) is dict else None
        eligible=(type(item) is dict and item.get('case_id')==cid and item.get('adequate') is True and item.get('reason','MISSING') is None and item.get('uncertain') is False and type(raw) is dict and set(raw)==ids and all(type(v) is str and v in CATEGORIES for v in raw.values()))
        rows.append({'case_id':cid,'record_status':'RECORDED' if eligible else 'MISSING_OR_INCOMPLETE','reported_claims':raw if eligible else None})
    return rows
