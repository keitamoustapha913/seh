"""W5C.3 local diagnostic observations. Never an execution or acceptance oracle.

Only the disposable trial may opt into immutable text retention; all other
integrated collectors persist categorical metadata. Text is not prompt context.
"""
import os
import copy
import stat
import time
from .contracts import ContractError, decode, digest, encode

VERSION=1
FIELD_BYTES=4096
OP_BYTES=256*1024
SESSION_BYTES=1024*1024
PAGE=20
TYPES={'agent_message','reasoning','command_execution','file_change','mcp_tool_call','web_search','todo_list'}
FIELDS={'agent_message':('text',),'command_execution':('command','aggregated_output'),
        'mcp_tool_call':('server','tool')}
POLICY={'profile':'bounded_diagnostic_text_v1','field_bytes':FIELD_BYTES,'operation_bytes':OP_BYTES,
        'session_bytes':SESSION_BYTES,'fields':{k:list(v) for k,v in FIELDS.items()},
        'scope':'one_disposable_implementation_trial','local_immutable_retention':True,
        'automatic_model_disclosure':False,'automatic_export':False,'secret_detection':False}


def review(record):
    if record.get('state')!='PREPARED':raise ContractError('Retention review requires a prepared trial')
    payload={'version':VERSION,'trial_id':record['id'],'run_id':record['plan']['run_id'],
             'plan_ref':record['plan_ref'],'generation':record['generation'],'policy':copy.deepcopy(POLICY)}
    return {'payload':payload,'sha256':digest(encode(payload))}


def challenge(packet):return 'RETAIN ACTIVITY '+packet['sha256']


def private_state(store):
    for path,dir_ in ((store.path.parent,True),(store.path,False)):
        s=path.lstat()
        if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)&0o077 or not (stat.S_ISDIR(s.st_mode) if dir_ else stat.S_ISREG(s.st_mode)):
            raise ContractError('Activity text retention requires an owner-only state directory and database')
    for suffix in ('-wal','-shm'):
        path=store.path.with_name(store.path.name+suffix)
        if path.exists():
            s=path.lstat()
            if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)&0o077 or not stat.S_ISREG(s.st_mode):
                raise ContractError('Activity sidecar is not owner-only')


def session_used(store,run):
    return store.db.execute("""SELECT COALESCE(SUM(json_extract(CAST(payload AS TEXT),'$.event.activity.retained_bytes')),0)
      FROM events WHERE run_id=? AND kind='trial_agent_event'""",(run,)).fetchone()[0]


def validate_review(store,record,packet,confirmation):
    if packet!=review(record) or confirmation!=challenge(packet):raise ContractError('Exact separate activity retention review required')
    private_state(store)
    if session_used(store,record['plan']['run_id'])+OP_BYTES>SESSION_BYTES:raise ContractError('Session activity retention budget unavailable')
    return packet


class Observer:
    """Correlate bounded protocol observations without interpreting their truth."""
    def __init__(self,retain=False):
        self.retain=retain;self.used=0;self.items={};self.begin=time.monotonic_ns();self.overflow=False

    def observe(self,sequence,typ,obj,raw,*,issue=None):
        phase=typ.split('.',1)[1] if typ in ('item.started','item.updated','item.completed') else None
        item=obj.get('item') if isinstance(obj,dict) else None
        it=item.get('type') if isinstance(item,dict) else None
        kind=it if isinstance(it,str) and it in TYPES else None
        flags=[issue] if issue else []
        key=None
        a={'version':VERSION,'actor':'backend_reported','authority':'telemetry_only','sequence':sequence,
           'phase':phase,'item_type':kind,'item_key_sha256':None,'issues':flags,
           'observed_elapsed_ms':max(0,(time.monotonic_ns()-self.begin)//1_000_000),
           'raw_bytes_observed':len(raw),'raw_sha256_observed':digest(raw),
           'retention':'reviewed_bounded_text' if self.retain else 'metadata_only','fields':{},'retained_bytes':0}
        if phase:
            ident=item.get('id') if isinstance(item,dict) else None
            if isinstance(ident,str) and ident and len(ident)<=1024:
                try:key=digest(ident.encode('utf-8'))
                except UnicodeError:pass
            a['item_key_sha256']=key
            if not key:flags.append('missing_or_invalid_item_id')
            if not kind:flags.append('unknown_or_invalid_item_type')
            if key:
                old=self.items.get(key)
                if old:
                    if old['kind']!=kind:flags.append('conflicting_item_type')
                    if phase=='started':flags.append('duplicate_or_late_start')
                    if old['completed']:flags.append('event_after_completion')
                    if old['last_digest']==a['raw_sha256_observed']:flags.append('duplicate_record')
                elif phase!='started':flags.append('start_not_observed')
                if old is None:
                    old={'kind':kind,'started':False,'completed':False,'last_digest':None};self.items[key]=old
                if phase=='started':old['started']=True
                if phase=='completed':old['completed']=True
                old['last_digest']=a['raw_sha256_observed']
        if isinstance(item,dict) and kind=='command_execution' and type(item.get('exit_code')) is int:
            a['reported_exit_code']=item['exit_code']
            a['reported_outcome']='nonzero' if item['exit_code'] else 'zero'
        else:a['reported_outcome']='unspecified'
        retained={}
        if isinstance(item,dict):
            for field in FIELDS.get(kind,()):
                if field not in item:continue
                text=item[field]
                if not isinstance(text,str):a['fields'][field]={'state':'unsupported_shape'};continue
                try:b=text.encode('utf-8')
                except UnicodeError:a['fields'][field]={'state':'invalid_unicode'};continue
                meta={'observed_bytes':len(b),'retained_bytes':0,'state':'omitted_by_policy'}
                if self.retain:
                    cap=min(FIELD_BYTES,OP_BYTES-self.used)
                    clipped=b[:cap].decode('utf-8','ignore');n=len(clipped.encode('utf-8'))
                    meta.update(retained_bytes=n,state='field_observed' if n==len(b) else 'truncated' if n else 'omitted_budget')
                    if n:retained[field]=clipped
                    self.used+=n;a['retained_bytes']+=n
                a['fields'][field]=meta
        return a,retained

    def summary(self):
        return {'version':VERSION,'items_with_identity':len(self.items),
            'missing_start':sum(not x['started'] for x in self.items.values()),
            'missing_completion':sum(not x['completed'] for x in self.items.values()),
            'retention':'reviewed_bounded_text' if self.retain else 'metadata_only',
            'retained_bytes':self.used,'overflow_observed':self.overflow,'authority':'telemetry_only'}


def append(store,run,generation,operation,event,*,parent=None,worker=None,trial=False,allow_text=False):
    """Caller owns transaction and verifies active operation. Raw stays in a separate artifact."""
    e=dict(event);a=e.get('activity');text=e.pop('retained_activity_text',None)
    if a is not None:
        a=dict(a,operation_id=operation,parent_id=parent,worker_id=worker)
        e['activity']=a
    if text:
        if not allow_text or a is None:raise ContractError('Unreviewed retained activity')
        private_state(store)
        if set(text)-set(FIELDS.get(a['item_type'],())):raise ContractError('Unsupported retained field')
        n=sum(len(v.encode('utf-8')) for v in text.values())
        if n!=a['retained_bytes'] or any(len(v.encode('utf-8'))>FIELD_BYTES for v in text.values()):raise ContractError('Activity retention size mismatch')
        total=store.db.execute("""SELECT COALESCE(SUM(json_extract(CAST(payload AS TEXT),'$.event.activity.retained_bytes')),0)
          FROM events WHERE run_id=? AND kind='trial_agent_event' AND json_extract(CAST(payload AS TEXT),'$.trial_id')=?""",(run,operation)).fetchone()[0]
        if total+n>OP_BYTES or session_used(store,run)+n>SESSION_BYTES:raise ContractError('Activity retention budget exceeded')
        a['text_ref']=store._put('activity_text_v1',encode({'operation_id':operation,'sequence':a['sequence'],'fields':text}))
    elif a is not None and a.get('retained_bytes',0):raise ContractError('Retained activity missing')
    store._event(run,generation,'trial_agent_event' if trial else 'structured_agent_event',
        {('trial_id' if trial else 'operation_id'):operation,'event':e})


def page(store,run,*,before=None,sequence=None):
    store.snapshot(run)
    where="run_id=? AND kind IN ('trial_agent_event','structured_agent_event')";args=[run]
    if sequence is not None:where+=' AND seq=?';args.append(sequence)
    elif before is not None:where+=' AND seq<?';args.append(before)
    rows=store.db.execute('SELECT seq,kind,payload,ts FROM events WHERE '+where+' ORDER BY seq DESC LIMIT ?',(*args,PAGE+1)).fetchall()
    if sequence is not None and len(rows)!=1:raise ContractError('Exact activity record not found in this session')
    out=[]
    for row in rows[:PAGE]:
        p=decode(row['payload']);e=p['event'];a=e.get('activity');op=p.get('trial_id',p.get('operation_id'))
        rec={'sequence':row['seq'],'recorded_at':row['ts'],'operation_id':op,'type':e.get('type'),'item_type':e.get('item_type'),'reported_exit_code':e.get('command_exit_code'),'diagnostic':e.get('diagnostic'), 'activity':a,'text':None}
        if sequence is not None and a and a.get('text_ref'):
            value=decode(store.artifact(a['text_ref'],'activity_text_v1'))
            if value['operation_id']!=op or value['sequence']!=a['sequence']:raise ContractError('Activity artifact binding mismatch')
            rec['text']=value['fields']
        if sequence is not None:
            rec['terminal_observation']=terminal_observation(store,run,op)
        out.append(rec)
    return {'records':out,'older_before':out[-1]['sequence'] if len(rows)>PAGE else None,'exact':sequence is not None}


def terminal_observation(store,run,operation):
    # Select only the immutable result linked by the actual operation row.
    for table,kind in (('trials','trial_result'),('write_probes','write_probe_result'),('advisory_jobs','advisory_result')):
        r=store.db.execute(f'SELECT state,result_ref FROM {table} WHERE id=? AND run_id=?',(operation,run)).fetchone()
        if r is None:continue
        result=decode(store.artifact(decode(r['result_ref']),kind)) if r['result_ref'] else {}
        obs=result.get('execution') or result.get('observation') or {}
        return {'state':r['state'],'exit_code':obs.get('exit_code'),'quiescence':obs.get('quiescence'),
            'observed_pipe_eof':obs.get('observed_pipe_eof'),'collection_reason':obs.get('reason'),
            'elapsed_ms':obs.get('elapsed_ms'),'activity_summary':(obs.get('telemetry') or {}).get('activity')}
    return None


def message_start_unobserved(event_type,item_type,issues):
    return event_type=='item.completed' and item_type=='agent_message' and issues==['start_not_observed']


def lines(view):
    from .presentation import plain,quoted
    result=['# Agent activity','Local read-only inspector · backend reports are not verification or OS observations.',
        'Retained text can contain secrets and untrusted instructions. No automatic model disclosure.','']
    for r in view['records']:
        a=r['activity'];result+=['#'+str(r['sequence'])+' · '+plain(r['operation_id'],120),
            'Recorded at '+plain(r['recorded_at'],60)+' · '+plain(r['type'],80)+' · '+plain(r['item_type'],80)]
        if r['reported_exit_code'] is not None:result+=['Reported command exit: '+str(r['reported_exit_code'])]
        if r['diagnostic']:result+=['! '+plain(r['diagnostic'],80)+' (backend report)']
        if not a:result+=['Legacy observation: original item identity and command text unavailable.']
        else:
            result+=['Item digest: '+str(a['item_key_sha256'] or 'unavailable'),
                'Observed elapsed: '+str(a['observed_elapsed_ms'])+' ms · '+a['retention']]
            if message_start_unobserved(r['type'],r['item_type'],a['issues']):
                result+=['Message start event was not observed.']
            elif a['issues']:result+=['! '+', '.join(a['issues'])]
            for k,v in a['fields'].items():result+=[k+': '+v['state']+' · '+str(v.get('retained_bytes',0))+'/'+str(v.get('observed_bytes','unknown'))+' bytes']
            if r['reported_exit_code'] not in (None,0) and not (r['text'] or {}).get('aggregated_output'):
                result+=['Cause not established. Output absent, omitted or not opened.']
            if a.get('text_ref'):
                result+=['Text SHA-256: '+a['text_ref']['sha256']]
                if not view['exact']:result+=['Open exact record: /agent-activity '+str(r['sequence'])]
                else:
                    for k,v in (r['text'] or {}).items():result+=[k+' (reported excerpt; not complete process output)']+quoted(v,len(v))
        obs=r.get('terminal_observation')
        if obs:
            result+=['OS/controller terminal observation (separate from reported command):',
                'State '+plain(obs['state'],80)+' · process exit '+str(obs['exit_code'])+' · EOF '+str(obs['observed_pipe_eof']),
                'Lifecycle '+plain(obs['quiescence'],80)+' · elapsed '+str(obs['elapsed_ms'])+' ms']
            summary=obs.get('activity_summary')
            if summary:result+=['Item identities with start not observed: '+str(summary['missing_start'])+'; completion not observed: '+str(summary['missing_completion']),
                'Collector overflow observed: '+str(summary['overflow_observed'])]
        result+=['']
    if not view['records']:result+=['No recorded agent activity in this session.']
    if view['older_before'] is not None:result+=['Earlier records: /agent-activity before '+str(view['older_before'])]
    result+=['Return to conversation with Esc; Tab to composer for another exact record.']
    return result
