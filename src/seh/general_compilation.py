"""Candidate multi-document SIR/VIR import. Never authorizes dispatch or verification.

Exact source accounting is mechanical; semantic review is cooperative and manual.
Markdown parser maps are structural hints, not a semantic requirement extractor.
"""
from pathlib import Path, PurePosixPath
import os
import re
import stat
from markdown_it import MarkdownIt
from jsonschema import Draft202012Validator, ValidationError
from .contracts import ContractError, LocalBoundary, data, decode, digest, encode

MAX_DOCS=64
MAX_TOTAL=2_000_000
MAX_ENTRIES=4096
MAX_SPANS=20_000
MAX_BLOCKS=40_000
MAX_REVIEW=8_000_000
DIALECT='commonmark+table-v1'
DDL='''
CREATE TABLE IF NOT EXISTS general_collections (
 run_id TEXT PRIMARY KEY REFERENCES runs(id), manifest_ref BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS general_reviews (
 run_id TEXT NOT NULL REFERENCES general_collections(run_id), revision INTEGER NOT NULL,
 package_ref BLOB NOT NULL, created TEXT NOT NULL, PRIMARY KEY(run_id,revision));
CREATE TABLE IF NOT EXISTS general_acknowledgements (
 run_id TEXT NOT NULL, revision INTEGER NOT NULL, record_ref BLOB NOT NULL,
 PRIMARY KEY(run_id,revision), FOREIGN KEY(run_id,revision) REFERENCES general_reviews(run_id,revision));
'''

def init(store):
    store.db.executescript(DDL)
    for table in ('general_collections','general_reviews','general_acknowledgements'):
        for op in ('UPDATE','DELETE'):
            store.db.execute(f"CREATE TRIGGER IF NOT EXISTS immutable_{table}_{op.lower()} BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'immutable record'); END")

def _local(boundary, *, import_only=False):
    allowed=('selected_action','natural_language_proposal') if import_only else ('selected_action',)
    if not isinstance(boundary,LocalBoundary) or boundary.actor!='local-operator' or boundary.channel not in allowed:
        raise ContractError('Explicit local operator action required')

def _command_id(cid):
    if not isinstance(cid,str) or not 1<=len(cid)<=128: raise ContractError('Invalid command identity')

def _path(name):
    if not isinstance(name,str) or not name or '\\' in name or any(ord(c)<32 for c in name): raise ContractError('Invalid document path')
    p=PurePosixPath(name)
    if p.is_absolute() or str(p)!=name or any(x in ('.','..') for x in p.parts) or name=='.' or ':' in name:
        raise ContractError('Document path must be a canonical relative name')
    return name

def _markdown(name): return PurePosixPath(name).suffix.lower() in ('.md','.markdown')

def _selection_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def _read_regular(path,limit):
    # Explicit selected local read; best-effort race detection, not an OS security boundary.
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode): raise ContractError('Only regular files supported: '+str(path))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        opened=os.fstat(f.fileno())
        if _selection_identity(before)!=_selection_identity(opened): raise ContractError('Selected file changed during open')
        raw=f.read(limit+1)
        after=os.fstat(f.fileno())
    if (_selection_identity(opened)!=_selection_identity(after)
            or _selection_identity(after)!=_selection_identity(path.lstat())
            or len(raw)!=after.st_size):
        raise ContractError('Selected file changed or exceeds byte budget')
    if len(raw)>limit: raise ContractError('Source exceeds byte budget')
    return raw

def read_selection(path):
    """Explicit .md file or directory. Non-Markdown files are listed, never interpreted."""
    path=Path(path).expanduser()
    if path.is_symlink(): raise ContractError('Symlink selection unsupported')
    if path.is_file():
        name=_path(path.name)
        if not _markdown(name): raise ContractError('Only Markdown source files supported')
        return {name:_read_regular(path,MAX_TOTAL)},[]
    try:
        root_stat=path.lstat()
    except FileNotFoundError as exc:
        raise ContractError('Select a Markdown file or directory') from exc
    if not stat.S_ISDIR(root_stat.st_mode): raise ContractError('Select a Markdown file or directory')
    docs={}; excluded=[]; total=0; count=0
    # Check the observed inventory again before handing bytes to the registry.
    # This is a consistency check for local edits, not an atomic filesystem snapshot.
    observed={path:_selection_identity(root_stat)}
    def err(e): raise ContractError('Directory traversal incomplete: '+str(e))
    for root,dirs,files in os.walk(path,followlinks=False,onerror=err):
        dirs.sort(); files.sort(); count+=len(dirs)+len(files)
        if count>MAX_ENTRIES: raise ContractError('Directory inventory exceeds entry budget')
        for d in dirs:
            directory=Path(root)/d
            info=directory.lstat()
            if stat.S_ISLNK(info.st_mode): raise ContractError('Symlink directory unsupported: '+d)
            if not stat.S_ISDIR(info.st_mode): raise ContractError('Source collection changed during import')
            observed[directory]=_selection_identity(info)
        for f in files:
            item=Path(root)/f; name=_path(item.relative_to(path).as_posix())
            info=item.lstat()
            if not stat.S_ISREG(info.st_mode): raise ContractError('Nonregular directory entry: '+name)
            if not _markdown(name): excluded.append(name); continue
            observed[item]=_selection_identity(info)
            if len(docs)>=MAX_DOCS: raise ContractError('Document count exceeds budget')
            raw=_read_regular(item,MAX_TOTAL-total); total+=len(raw); docs[name]=raw
    try:
        for item,identity in observed.items():
            if _selection_identity(item.lstat())!=identity:
                raise ContractError('Source collection changed during import; reopen the selection')
    except OSError as exc:
        raise ContractError('Source collection changed during import; reopen the selection') from exc
    if not docs: raise ContractError('No Markdown documents selected')
    return docs,sorted(excluded)

def structure(raw,doc_id):
    try: text=raw.decode('utf-8',errors='strict')
    except UnicodeDecodeError as e: raise ContractError('Source must be UTF-8') from e
    if not raw or len(raw)>MAX_TOTAL or '\x00' in text: raise ContractError('Empty, oversized or NUL-containing Markdown unsupported')
    # Markdown parser normalizes LF/CRLF/CR. Keep the original bytes separately.
    lines=[m.group() for m in re.finditer(rb'[^\r\n]*(?:\r\n|\r|\n|$)',raw) if m.group()]
    if len(lines)>MAX_SPANS:raise ContractError('Source span count exceeds review budget')
    spans=[]; offset=0
    for i,line in enumerate(lines,1):
        spans.append({'id':f'{doc_id}:L{i:06d}','line':i,'start':offset,'end':offset+len(line),'quote':line.decode('utf-8')})
        offset+=len(line)
    if b''.join(lines)!=raw: raise ContractError('Source reconstruction failed')
    parser=MarkdownIt('commonmark').enable('table')
    blocks=[]; stack=[]; references=[]; env={}
    # Only structural opening/standalone tokens with source maps. Nested ranges may overlap.
    for t in parser.parse(text,env):
        if t.nesting==-1:
            if stack: stack.pop()
            continue
        if t.type=='inline':
            if t.map:
                a,b=t.map
                for child in t.children or []:
                    if child.type in ('link_open','image'):
                        references.append({'kind':child.type,'target':child.attrGet('href' if child.type=='link_open' else 'src'),
                            'span_ids':[x['id'] for x in spans[a:b]],'resolution':'UNREVIEWED_NOT_FETCHED'})
            continue
        bid=None
        if t.map is not None:
            a,b=t.map
            if not 0<=a<b<=len(spans): raise ContractError('Unsupported Markdown source map')
            if len(blocks)>=MAX_BLOCKS:raise ContractError('Markdown block count exceeds budget')
            bid=f'{doc_id}:B{len(blocks)+1:06d}'
            blocks.append({'id':bid,'type':t.type,'first_line':a+1,'last_line':b,
                'parent':next((x for x in reversed(stack) if x is not None),None),
                'span_ids':[s['id'] for s in spans[a:b]]})
        if t.nesting==1: stack.append(bid)
    for key,definition in sorted(env.get('references',{}).items()):
        a,b=definition['map'];references.append({'kind':'reference_definition','label':key,'target':definition['href'],
            'span_ids':[x['id'] for x in spans[a:b]],'resolution':'UNREVIEWED_NOT_FETCHED'})
    covered={s for b in blocks for s in b['span_ids']}
    return {'spans':spans,'blocks':blocks,'references':references,'unmapped_span_ids':[s['id'] for s in spans if s['id'] not in covered]}

def _validate_documents(documents,excluded):
    if not isinstance(documents,dict) or not 1<=len(documents)<=MAX_DOCS: raise ContractError('Invalid document count')
    if not isinstance(excluded,list) or len(excluded)>MAX_ENTRIES or len(set(excluded))!=len(excluded): raise ContractError('Invalid excluded inventory')
    for n in excluded:
        _path(n)
        if _markdown(n) or n in documents: raise ContractError('Markdown cannot be silently excluded')
    result=[]; total=0; span_count=0; block_count=0
    for i,(name,raw) in enumerate(sorted(documents.items()),1):
        _path(name)
        if not _markdown(name) or not isinstance(raw,bytes): raise ContractError('Invalid Markdown source')
        total+=len(raw)
        if total>MAX_TOTAL: raise ContractError('Collection exceeds byte budget')
        did=f'DOC-{i:04d}';struct=structure(raw,did)
        span_count+=len(struct['spans']);block_count+=len(struct['blocks'])
        if span_count>MAX_SPANS or block_count>MAX_BLOCKS:raise ContractError('Collection structure exceeds review budget')
        result.append((did,name,raw,struct))
    return result

def import_documents(store,documents,*,excluded=None,command_id,boundary):
    from .store import new_id,now,POLICY
    _local(boundary,import_only=True);_command_id(command_id)
    excluded=[] if excluded is None else excluded
    items=_validate_documents(documents,excluded)
    h=digest(encode({'operation':'import_documents','documents':[[name,digest(raw)] for _,name,raw,_ in items],'excluded':sorted(excluded)}))
    with store.tx():
        old=store._replay(command_id,boundary,h)
        if old is not None:return old
        records=[]
        for did,name,raw,struct in items:
            ref=store._put('source',raw)
            records.append({'id':did,'path':name,'source_ref':ref,'size_bytes':len(raw),**struct})
        manifest={'schema_version':'general-source-0.1','dialect':DIALECT,'documents':records,'excluded_non_markdown':sorted(excluded)}
        mref=store._put('general_manifest',encode(manifest))
        # The legacy baseline is just a primary-source anchor, never a fixture contract.
        from .contracts import raw_spans
        primary=records[0]['source_ref']; sp=store._put('source_inventory',encode(raw_spans(items[0][2])))
        baseline=store._put('baseline',encode({'schema_version':'foundation-0.1','source_ref':primary,'span_ref':sp,'contract_ref':None,'semantic_status':'unreviewed','approved':False}))
        policy=store._put('policy',encode(POLICY));run=new_id('RUN');project=new_id('PRJ')
        store.db.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(run,project,0,'review_required',encode(baseline),encode(policy),now()))
        store.db.execute('INSERT INTO general_collections VALUES(?,?)',(run,encode(mref)))
        store._event(run,0,'general_collection_imported',{'manifest_ref':mref,'baseline_ref':baseline,'document_count':len(records)})
        return store._receipt(command_id,boundary,h,{'run_ref':run,'project_ref':project,'generation':0,'status':'review_required','manifest_ref':mref,'baseline_ref':baseline})

def manifest(store,run_id):
    row=store.db.execute('SELECT manifest_ref FROM general_collections WHERE run_id=?',(run_id,)).fetchone()
    if row is None: raise ContractError('No general specification collection; import with /spec-set')
    ref=decode(row['manifest_ref']);m=decode(store.artifact(ref,'general_manifest'))
    if m.get('schema_version')!='general-source-0.1' or m.get('dialect')!=DIALECT: raise ContractError('Unsupported source manifest')
    docs={d['path']:store.artifact(d['source_ref'],'source') for d in m['documents']}
    items=_validate_documents(docs,m['excluded_non_markdown'])
    if len(items)!=len(m['documents']):raise ContractError('Duplicate source paths')
    expected=[{'id':did,'path':name,'source_ref':d['source_ref'],'size_bytes':len(raw),**struct}
              for (did,name,raw,struct),d in zip(items,m['documents'])]
    if expected!=m['documents']:raise ContractError('Source manifest inconsistent with exact bytes and structural inventory')
    return ref,m

def draft(store,run_id):
    ref,m=manifest(store,run_id)
    return {'schema_version':'general-review-0.1','manifest_ref':ref,
        'dispositions':[{'span_id':s['id'],'kind':'unreviewed','reason':''} for d in m['documents'] for s in d['spans']],
        'obligations':[],'relationships':[],'claims':[],'issues':[]}

def _unique(items,key,label):
    result={i[key]:i for i in items}
    if len(result)!=len(items):raise ContractError('Duplicate '+label)
    return result

def validate_review(store,run_id,pkg):
    try:
        if len(encode(pkg))>MAX_REVIEW:raise ContractError('Review exceeds byte budget')
        Draft202012Validator(decode(data('general-review.schema.json'))).validate(pkg)
    except ValidationError as e:raise ContractError('Review schema: '+e.message[:500]) from e
    ref,m=manifest(store,run_id)
    if pkg['manifest_ref']!=ref:raise ContractError('Wrong source manifest revision')
    spans={s['id']:s for d in m['documents'] for s in d['spans']}
    disp=_unique(pkg['dispositions'],'span_id','disposition')
    if set(disp)!=set(spans):raise ContractError('Disposition inventory must equal exact source span inventory')
    obs=_unique(pkg['obligations'],'id','obligation');rels=_unique(pkg['relationships'],'id','relationship')
    claims=_unique(pkg['claims'],'id','claim');issues=_unique(pkg['issues'],'id','issue')
    def check_anchors(anchors):
        for a in anchors:
            s=spans.get(a['span_id'])
            if s is None:raise ContractError('Unknown source anchor')
            raw=s['quote'].encode('utf-8'); start,end=a['start'],a['end']
            if not 0<=start<end<=len(raw) or raw[start:end]!=a['quote'].encode('utf-8') or not a['quote'].strip():
                raise ContractError('Source anchor must reproduce exact nonblank clause bytes')
    mapped=set();issue_spans=set()
    for o in obs.values():
        check_anchors(o['anchors']); mapped.update(a['span_id'] for a in o['anchors'])
        if not o['statement'].strip():raise ContractError('Blank obligation statement')
    for i in issues.values():
        check_anchors(i['anchors']);issue_spans.update(a['span_id'] for a in i['anchors'])
    for sid,d in disp.items():
        if d['kind']!='unreviewed' and not d['reason'].strip():raise ContractError('Reviewed disposition requires justification')
        if (d['kind']=='obligation')!=(sid in mapped) and d['kind']!='unreviewed':
            raise ContractError('Obligation disposition and anchors disagree')
        if d['kind']=='ambiguity' and sid not in issue_spans:raise ContractError('Ambiguity disposition lacks issue')
        if d['kind']=='structural' and spans[sid]['quote'].strip() and not d['reason'].strip():raise ContractError('Structural classification requires review')
    # All relationships are explicitly reviewed candidates; only ordering edges must be acyclic.
    order={oid:[] for oid in obs}
    for r in rels.values():
        if r['from'] not in obs or r['to'] not in obs or r['from']==r['to']:raise ContractError('Invalid relationship endpoint')
        check_anchors(r['anchors'])
        if r['type']=='requires_before':order[r['from']].append(r['to'])
    # Kahn traversal, no recursion limit for long chains.
    indegree={k:0 for k in order}
    for targets in order.values():
        for t in targets:indegree[t]+=1
    ready=[k for k,v in indegree.items() if v==0];visited=0
    while ready:
        k=ready.pop();visited+=1
        for t in order[k]:
            indegree[t]-=1
            if not indegree[t]:ready.append(t)
    if visited!=len(order):raise ContractError('Hard implementation ordering cycle')
    claimed=set()
    for c in claims.values():
        if not set(c['obligation_ids'])<=set(obs):raise ContractError('Unknown claim obligation')
        check_anchors(c['oracle']['anchors']); claimed.update(c['obligation_ids'])
        if not c['expected'].strip() or not c['oracle']['rationale'].strip():raise ContractError('Claim requires explicit expectation and oracle rationale')
        # At least one oracle anchor must relate to a claimed obligation; more can carry cross-cutting context.
        sources={a['span_id'] for oid in c['obligation_ids'] for a in obs[oid]['anchors']}
        if not sources.intersection(a['span_id'] for a in c['oracle']['anchors']):raise ContractError('Oracle lacks source connection to claimed obligations')
    unreviewed=sorted(sid for sid,d in disp.items() if d['kind']=='unreviewed')
    missing=sorted(set(obs)-claimed)
    return {'document_count':len(m['documents']),'source_spans':len(spans),'unreviewed_spans':unreviewed,
        'obligation_count':len(obs),'claim_count':len(claims),'obligations_without_claims':missing,'open_issues':sorted(issues),
        'excluded_non_markdown':m['excluded_non_markdown'],'unreviewed_reference_count':sum(len(d['references']) for d in m['documents']), 'mechanical_inventory_complete':not unreviewed,
        'semantic_completeness':'UNKNOWN','independent_semantic_review':'NOT_PERFORMED',
        'verification_capabilities':'UNQUALIFIED_GENERAL_CONTRACT','dispatch_authorized':False}

def latest(store,run_id):
    row=store.db.execute('SELECT * FROM general_reviews WHERE run_id=? ORDER BY revision DESC LIMIT 1',(run_id,)).fetchone()
    if row is None:return None
    ref=decode(row['package_ref']);p=decode(store.artifact(ref,'general_review'));assessment=validate_review(store,run_id,p)
    ack=store.db.execute('SELECT record_ref FROM general_acknowledgements WHERE run_id=? AND revision=?',(run_id,row['revision'])).fetchone()
    ar=None
    if ack:
        ar=decode(ack['record_ref']);a=decode(store.artifact(ar,'general_review_acknowledgement'))
        if a['package_ref']!=ref or a['manifest_ref']!=p['manifest_ref'] or a['run_ref']!=run_id or a['revision']!=row['revision'] or a['authority']!='cooperative_operator_acknowledgement_only':raise ContractError('Review acknowledgement identity mismatch')
    return {'revision':row['revision'],'package_ref':ref,'package':p,'assessment':assessment,'acknowledgement_ref':ar}

def _guard(store,run_id,expected):
    from .parallel_lab import assert_idle
    assert_idle(store)
    if store.db.execute("SELECT 1 FROM semantic_jobs WHERE run_id=? AND state IN ('RUNNING','UNCERTAIN')",(run_id,)).fetchone():raise ContractError("Active or uncertain semantic analysis blocks review changes")
    row=store.db.execute('SELECT generation FROM runs WHERE id=?',(run_id,)).fetchone()
    if row is None or type(expected) is not int or row['generation']!=expected:raise ContractError('Stale review generation')
    if store.db.execute("SELECT 1 FROM trials WHERE run_id=? AND state IN ('LAUNCH_INTENT','RUNNING','UNCERTAIN')",(run_id,)).fetchone() or store.db.execute("SELECT 1 FROM candidate_checks WHERE run_id=? AND state IN ('RUNNING','PROMOTION_INTENT','UNCERTAIN')",(run_id,)).fetchone():raise ContractError('Active or uncertain execution blocks review changes')

def submit_review(store,run_id,pkg,*,expected_generation,command_id,boundary):
    from .store import now
    _local(boundary);_command_id(command_id)
    h=digest(encode({'operation':'general_review','run_ref':run_id,'package':pkg,'generation':expected_generation}))
    with store.tx():
        old=store._replay(command_id,boundary,h)
        if old is not None:return old
        return _submit_review_locked(store,run_id,pkg,expected_generation,command_id,boundary,h)

def _submit_review_locked(store,run_id,pkg,expected_generation,command_id,boundary,h,provenance=None):
    from .store import now
    if not store.db.in_transaction:raise ContractError("Review write requires transaction")
    _guard(store,run_id,expected_generation);assessment=validate_review(store,run_id,pkg)
    rev=store.db.execute('SELECT coalesce(max(revision),0)+1 FROM general_reviews WHERE run_id=?',(run_id,)).fetchone()[0]
    ref=store._put('general_review',encode(pkg));gen=expected_generation+1
    store.db.execute('INSERT INTO general_reviews VALUES(?,?,?,?)',(run_id,rev,encode(ref),now()))
    store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run_id))
    store._event(run_id,gen,'general_review_recorded',{'revision':rev,'package_ref':ref,'assessment':assessment,'provenance':provenance})
    return store._receipt(command_id,boundary,h,{'status':'CANDIDATE_RECORDED','revision':rev,'package_ref':ref,'generation':gen,'assessment':assessment})

def challenge(record):return 'REVIEW '+record['package_ref']['sha256']

def acknowledge(store,run_id,*,package_ref,expected_generation,confirmation,command_id,boundary):
    from .store import now
    _local(boundary);_command_id(command_id)
    h=digest(encode({'operation':'general_acknowledge','run_ref':run_id,'package_ref':package_ref,'generation':expected_generation,'confirmation':confirmation}))
    with store.tx():
        old=store._replay(command_id,boundary,h)
        if old is not None:return old
        _guard(store,run_id,expected_generation);r=latest(store,run_id)
        if r is None or r['package_ref']!=package_ref or confirmation!=challenge(r):raise ContractError('Exact current reviewed package confirmation required')
        if r['acknowledgement_ref']:raise ContractError('Review already acknowledged')
        a=r['assessment']
        if a['unreviewed_spans'] or a['obligations_without_claims'] or not a['obligation_count']:
            raise ContractError('Cannot acknowledge incomplete or empty obligation/claim inventory')
        # Open issues and excluded assets remain visible. Acknowledgement is NOT gate 1 approval.
        record={'run_ref':run_id,'revision':r['revision'],'package_ref':package_ref,'manifest_ref':r['package']['manifest_ref'],
                'authority':'cooperative_operator_acknowledgement_only','actor':boundary.actor,'time':now(),'dispatch_authorized':False}
        ref=store._put('general_review_acknowledgement',encode(record));gen=expected_generation+1
        store.db.execute('INSERT INTO general_acknowledgements VALUES(?,?,?)',(run_id,r['revision'],encode(ref)))
        store.db.execute('UPDATE runs SET generation=? WHERE id=?',(gen,run_id));store._event(run_id,gen,'general_review_acknowledged',{'record_ref':ref,'revision':r['revision']})
        return store._receipt(command_id,boundary,h,{'status':'ACKNOWLEDGED_NOT_APPROVED','record_ref':ref,'generation':gen})

def summary(store,run_id):
    if store.db.execute('SELECT 1 FROM general_collections WHERE run_id=?',(run_id,)).fetchone() is None:return None
    ref,m=manifest(store,run_id);r=latest(store,run_id)
    return {'manifest_ref':ref,'document_count':len(m['documents']),'source_bytes':sum(d['size_bytes'] for d in m['documents']),
            'span_count':sum(len(d['spans']) for d in m['documents']),'excluded_non_markdown':m['excluded_non_markdown'],
            'unreviewed_reference_count':sum(len(d['references']) for d in m['documents']),
            'review':None if r is None else {'revision':r['revision'],'package_ref':r['package_ref'],'assessment':r['assessment'],
                'acknowledgement_ref':r['acknowledgement_ref'],'obligation_ids':[o['id'] for o in r['package']['obligations']]},
            'acceptance':'NOT_EVALUATED'}

def context_preview(store,run_id,seeds=None,budget_bytes=100_000):
    if type(budget_bytes) is not int or budget_bytes<=0:raise ContractError('Positive byte budget required')
    ref,m=manifest(store,run_id);r=latest(store,run_id)
    return _build_context(store, run_id, seeds, budget_bytes, ref, m, r)


def _context_with_review(store, run_id, seeds, budget_bytes, review):
    """Build context from a review already validated in the current transaction."""
    if not store.db.in_transaction:
        raise ContractError('Current review snapshot required')
    if type(budget_bytes) is not int or budget_bytes <= 0:
        raise ContractError('Positive byte budget required')
    ref, manifest_record = manifest(store, run_id)
    if review['package']['manifest_ref'] != ref:
        raise ContractError('Review does not belong to the current manifest')
    return _build_context(store, run_id, seeds, budget_bytes, ref, manifest_record, review)


def _build_context(store, run_id, seeds, budget_bytes, ref, m, r):
    if r is None:raise ContractError('No reviewed candidate inventory')
    pkg=r['package'];obs={o['id']:o for o in pkg['obligations']}
    if not obs:raise ContractError('Empty candidate obligation inventory')
    if seeds is None:seeds=sorted(obs)
    if not isinstance(seeds,list) or not seeds or len(set(seeds))!=len(seeds) or not set(seeds)<=set(obs):raise ContractError('Unknown or empty seed inventory')
    # Conservative closure: include all global rules and all connected obligation
    # relationships (both directions), regardless of runtime conditions. No dropping.
    closure=set(seeds)|{o['id'] for o in obs.values() if o['scope']=='global'}
    edges={k:set() for k in obs}
    for e in pkg['relationships']:
        edges[e['from']].add(e['to']);edges[e['to']].add(e['from'])
    pending=list(closure)
    while pending:
        for x in edges[pending.pop()]-closure:closure.add(x);pending.append(x)
    row=store.db.execute('SELECT generation,baseline_ref,policy_ref FROM runs WHERE id=?',(run_id,)).fetchone()
    payload={'schema_version':'general-context-0.1','run_ref':run_id,'generation':row['generation'],'baseline_ref':decode(row['baseline_ref']),'policy_ref':decode(row['policy_ref']),
             'manifest_ref':ref,'review_ref':r['package_ref'],'review_acknowledgement_ref':r['acknowledgement_ref'],'seed_ids':sorted(seeds),
             'closure_ids':sorted(closure),'mandatory_inventory':sorted(obs),'review_package':pkg,'assessment':r['assessment'],
             'exact_sources':[{'id':d['id'],'path':d['path'],'source_ref':d['source_ref'],'text':store.artifact(d['source_ref'],'source').decode('utf-8')} for d in m['documents']],
             'dispatch_authorized':False,'limitations':['All source and candidate obligations included conservatively; closure is advisory, not proof of applicability.','Independent semantic review and general verification not qualified.']}
    raw=encode(payload)
    if len(raw)>budget_bytes:raise ContractError('Mandatory context exceeds byte budget; no truncation')
    return {'payload':payload,'sha256':digest(raw),'size_bytes':len(raw)}

def validate_context(store,run_id,packet,seeds=None,budget_bytes=100_000):
    if encode(packet)!=encode(context_preview(store,run_id,seeds,budget_bytes)):raise ContractError('Context differs from current exact source and review revisions')
    return True


def compare_reviews(store,run_id):
    """Conservative candidate comparison, not independent-review certification."""
    rows=store.db.execute('SELECT revision,package_ref FROM general_reviews WHERE run_id=? ORDER BY revision DESC LIMIT 2',(run_id,)).fetchall()
    if len(rows)!=2:raise ContractError('Load two candidate review versions for comparison')
    new,old=rows; nref,oref=decode(new['package_ref']),decode(old['package_ref'])
    a,b=decode(store.artifact(oref,'general_review')),decode(store.artifact(nref,'general_review'))
    validate_review(store,run_id,a);validate_review(store,run_id,b)
    changes=[]
    for kind,key in (('dispositions','span_id'),('obligations','id'),('relationships','id'),('claims','id'),('issues','id')):
        x={v[key]:v for v in a[kind]};y={v[key]:v for v in b[kind]}
        for k in sorted(x.keys()|y.keys()):
            if x.get(k)!=y.get(k):changes.append({'kind':kind,'id':k,'change':'added' if k not in x else 'removed' if k not in y else 'changed','before':x.get(k),'after':y.get(k)})
    return {'older_revision':old['revision'],'newer_revision':new['revision'],'older_ref':oref,'newer_ref':nref,
        'changes':changes,'independent_review':'NOT_ESTABLISHED','semantic_equivalence':'UNKNOWN','dispatch_authorized':False}
