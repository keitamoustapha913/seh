"""Candidate W1 boundary: strict JSON and versioned byte identities."""
from dataclasses import dataclass
from hashlib import sha256
from importlib.resources import files
import json
from jsonschema import Draft202012Validator

class ContractError(ValueError):
    pass

def digest(raw: bytes) -> str:
    return sha256(raw).hexdigest()

def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ContractError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out

def _reject_constant(value):
    raise ContractError(f"Unsupported number: {value}")

def decode(raw: bytes):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                      parse_constant=_reject_constant, parse_float=_reject_constant)

def _check_json(value):
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is list:
        for v in value: _check_json(v)
        return
    if type(value) is dict and all(type(k) is str for k in value):
        for v in value.values(): _check_json(v)
        return
    raise ContractError('Only integer-valued, string-keyed JSON records are supported')

def encode(value) -> bytes:
    _check_json(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')

def data(name: str) -> bytes:
    return files('seh').joinpath('data', name).read_bytes()

def validate_action(value):
    _check_json(value)
    Draft202012Validator(decode(data('action-request.schema.json'))).validate(value)

@dataclass(frozen=True)
class Ref:
    id: str
    revision: int
    sha256: str

    def json(self):
        return {'id':self.id, 'revision':self.revision, 'sha256':self.sha256}

@dataclass(frozen=True)
class LocalBoundary:
    """Set by the actual UI boundary, never derived from request fields.

    Cooperative same-process authority, not a credential or security boundary.
    """
    actor: str = 'local-operator'
    channel: str = 'selected_action'

# Raw bytes are authoritative; this checks only a pre-established fixed fixture.
FIXTURE_SOURCE = '98cae60281e6d539dd525d0ba31ffb2722884161174d3eed9a815e9472b077a8'
FIXTURE_CONTRACT = '50877f80a6e7d43d0390eb6cce97937d40296bbac0fe73d369fb68cae3c879ea'

def fixed_contract(raw: bytes):
    if digest(raw) != FIXTURE_SOURCE:
        return None
    contract = data('fixture-contract.json')
    if digest(contract) != FIXTURE_CONTRACT:
        raise ContractError('Bundled candidate contract changed')
    c = decode(contract)
    Draft202012Validator(decode(data('fixture-contract.schema.json'))).validate(c)
    pos = 0
    for span in c['spans']:
        if span['start'] != pos or span['end'] <= pos or raw[pos:span['end']] != span['quote'].encode():
            raise ContractError('Fixture source span mismatch')
        pos = span['end']
    if pos != len(raw): raise ContractError('Incomplete fixture source')
    return c

def raw_spans(raw: bytes):
    # This is a lossless line inventory, NOT a Markdown parser or semantic classification.
    raw.decode('utf-8', errors='strict')
    if not raw or len(raw) > 2_000_000:
        raise ContractError('Source must contain 1–2,000,000 bytes of UTF-8')
    result=[]; pos=0
    for i, line in enumerate(raw.splitlines(keepends=True), 1):
        result.append({'id':f'SPAN-{i:06}', 'start':pos, 'end':pos+len(line),
                       'quote':line.decode('utf-8'), 'disposition':'unreviewed'})
        pos += len(line)
    if pos != len(raw): raise ContractError('Source inventory incomplete')
    return result
