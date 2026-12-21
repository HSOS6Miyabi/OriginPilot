"""Synthetic exact released retention A/B. Not application code or TTL migration.
Isolated CI database only. The candidate calls the documented Timescale
whole-chunk API before the existing strict timestamp row-deletion loop.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib, json, math, os, threading, time
from pathlib import Path
from urllib.parse import urlsplit
import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

ROOT=Path(__file__).resolve().parents[1]
BASE=1_728_000_000
ORIGINS=('@public','origin-a','origin-b','origin-c')
DSN=os.environ['OP_RETENTION_FIXTURE_DSN']
assert os.environ.get('OP_RETENTION_FIXTURE')=='isolated-ci'
parsed=urlsplit(DSN)
assert parsed.hostname=='127.0.0.1' and parsed.path=='/postgres' and int(parsed.port)>1024
assert conninfo_to_dict(DSN).get('user')=='postgres'
CHECK_DELETE='DELETE FROM op_checks WHERE ts < %s AND (site_id,origin_id,ts) IN (SELECT site_id,origin_id,ts FROM op_checks WHERE ts < %s ORDER BY ts LIMIT %s)'
EVENT_DELETE='DELETE FROM op_events WHERE ctid = ANY(ARRAY(SELECT ctid FROM op_events WHERE ts < %s ORDER BY ts LIMIT %s))'
INSERT='INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES '+','.join(['('+','.join(['%s']*8)+')']*100)+' ON CONFLICT(site_id,origin_id,ts) DO NOTHING'


def connect(db,app='op_ret_admin'):
    c=psycopg.connect(make_conninfo(DSN,dbname=db,application_name=app),autocommit=True)
    c.execute("SET statement_timeout='120s'")
    return c


def value(c,q,args=()):return c.execute(q,args).fetchone()[0]
def emit(**record):print(json.dumps(record,default=float,sort_keys=True),flush=True)
def p95(ms):return round(sorted(ms)[math.ceil(.95*len(ms))-1],4) if ms else None


def sizes(c):
    row=c.execute("SELECT sum(table_bytes),sum(index_bytes),sum(toast_bytes),sum(total_bytes) FROM hypertable_detailed_size('op_checks')").fetchone()
    return {**{k:int(v) for k,v in zip(('checks_table','checks_index','checks_toast','checks_total'),row)},'events_total':int(value(c,"SELECT pg_total_relation_size('op_events')")),'chunks':int(value(c,"SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_name='op_checks'"))}


def seed(db,full):
    cutoff=BASE+full*86400+43200;days=full+3
    with connect(db) as c:
        c.execute('CREATE EXTENSION IF NOT EXISTS timescaledb')
        c.execute('CREATE EXTENSION IF NOT EXISTS pg_stat_statements')
        assert value(c,"SELECT extversion FROM pg_extension WHERE extname='timescaledb'")=='2.32.3'
        for path in ('src/schema.sql','src/migrations/002_report_index.sql','src/migrations/003_notifications.sql','src/migrations/004_public_metrics_index.sql','src/migrations/005_public_metrics_covering_index.sql','src/migrations/006_site_owners.sql','ops/postgres/timescale-op-checks.sql'):
            c.execute((ROOT/path).read_text(encoding='utf-8'))
        c.execute("INSERT INTO op_sites SELECT 'site-'||s,'fixture-'||s,'{}','{}','{}',%s FROM generate_series(0,3) s",(BASE,))
        c.execute("INSERT INTO op_site_owners SELECT id,'synthetic-owner' FROM op_sites")
        c.execute("""INSERT INTO op_checks SELECT 'site-'||s,(ARRAY['@public','origin-a','origin-b','origin-c'])[o+1],%s+n*60,
             CASE WHEN (n+s+o)%%100=0 THEN 0 ELSE 1 END,1,15+(n+o)%%37,200,''
             FROM generate_series(0,3) s CROSS JOIN generate_series(0,3) o CROSS JOIN generate_series(0,%s) n""",(BASE,days*1440-1))
        c.execute("INSERT INTO op_events SELECT 'event-'||s||'-'||n,'site-'||s,%s+n*600,'synthetic','fixture','','','' FROM generate_series(0,3) s CROSS JOIN generate_series(0,%s) n",(BASE,days*144-1))
        for label,ts in (('before',cutoff-1),('boundary',cutoff),('after',cutoff+1),('future',cutoff+2*86400+123)):
            c.execute('INSERT INTO op_checks VALUES (%s,%s,%s,1,1,20,200,%s)',('site-0','edge-'+label,ts,'fixture'))
            c.execute('INSERT INTO op_events VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',('edge-'+label,'site-0',ts,'synthetic','fixture','','',''))
        c.execute("INSERT INTO op_notification_outbox VALUES('synthetic-outbox',%s,'fixture','{}')",(BASE,))
        c.execute('VACUUM (ANALYZE) op_checks,op_events,op_notification_outbox')
        assert value(c,"SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_name='op_checks' AND range_end_integer <= %s",(cutoff,))==full
        return cutoff,days,sizes(c)


def prune_rows(c,q,params):
    total=batches=0
    while True:
        n=c.execute(q,params+(1000,)).rowcount;total+=n;batches+=1
        if n<1000:return total,batches
        time.sleep(.010) # shipped application bounded deletion cadence


def prune(c,cutoff,lane):
    t=time.perf_counter_ns();dropped=0;drop_ms=0
    if lane=='new':
        td=time.perf_counter_ns()
        # Official whole-chunk API, explicit BIGINT integer-time cutoff. The
        # unchanged outer row predicate below handles the boundary and late rows.
        dropped=int(value(c,"SELECT count(*) FROM drop_chunks('op_checks'::regclass,older_than=>%s::bigint)",(cutoff,)))
        drop_ms=(time.perf_counter_ns()-td)/1e6
    checks,batches=prune_rows(c,CHECK_DELETE,(cutoff,cutoff))
    events,event_batches=prune_rows(c,EVENT_DELETE,(cutoff,))
    c.execute('VACUUM (ANALYZE, SKIP_LOCKED) op_checks, op_events, op_notification_outbox')
    return dict(dropped_chunks=dropped,drop_ms=round(drop_ms,3),checks_deleted=checks,check_batches=batches,events_deleted=events,event_batches=event_batches,wall_ms=round((time.perf_counter_ns()-t)/1e6,3))


def writer(db,wid,cutoff,barrier,old_ready,active):
    ms=[];overlap=[]
    with connect(db,f'op_ret_writer_{wid}') as c:
        barrier.wait(timeout=30)
        for batch in range(40):
            params=[]
            for i in range(100):
                n=batch*100+i;ts=cutoff+n*10+wid
                if wid==0 and n==0:ts=BASE+1 # one legitimate late but expired arrival in a normal mixed batch
                params.extend((f'site-{wid}',f'writer-{wid}',ts,1,1,18+n%20,200,''))
            was_active=active.is_set();t=time.perf_counter_ns()
            with c.transaction():
                assert c.execute(INSERT,params).rowcount==100
                c.execute('UPDATE op_sites SET runtime=%s WHERE id=%s',('{}',f'site-{wid}'))
                if wid==0 and batch==0:
                    old_ready.set()
                    # Same fixed modest commit delay in both arms, a normal late
                    # row transaction overlaps maintenance, not an indefinite lock.
                    time.sleep(.120)
            duration=(time.perf_counter_ns()-t)/1e6;ms.append(duration)
            if was_active or active.is_set():overlap.append(duration)
    return ms,overlap


def sample_locks(db,done,ready):
    counts=Counter();per_writer_current=Counter();per_writer_max=Counter();samples=0
    with connect(db,'op_ret_sampler') as c:
        ready.set()
        while not done.is_set():
            rows=c.execute("SELECT application_name,wait_event FROM pg_stat_activity WHERE datname=current_database() AND application_name LIKE 'op_ret_%%' AND wait_event_type='Lock'").fetchall()
            waiting=set()
            for name,event in rows:
                counts[f'{name}:{event}']+=1;waiting.add(name);per_writer_current[name]+=1
                per_writer_max[name]=max(per_writer_max[name],per_writer_current[name])
            for name in set(per_writer_current)-waiting:per_writer_current[name]=0
            samples+=1;done.wait(.020)
    return dict(samples=samples,lock_wait_samples=dict(counts),max_contiguous_sample_count=dict(per_writer_max),interval_ms=20)


def maintenance(db,cutoff,lane,barrier,old_ready,active):
    with connect(db,'op_ret_maintenance') as c:
        barrier.wait(timeout=30);assert old_ready.wait(20),'late writer did not start ordinary transaction'
        active.set()
        try:return prune(c,cutoff,lane)
        finally:active.clear()


def digest(c,table,order):
    h=hashlib.sha256()
    query=sql.SQL('COPY (SELECT * FROM {} ORDER BY {}) TO STDOUT').format(sql.Identifier(table),sql.SQL(order))
    with c.cursor().copy(query) as copy:
        for data in copy:h.update(data)
    return h.hexdigest()


def snapshot(c):
    return {t:{'count':value(c,sql.SQL('SELECT count(*) FROM {}').format(sql.Identifier(t))),'sha256':digest(c,t,key)} for t,key in [('op_checks','site_id,origin_id,ts'),('op_events','id'),('op_sites','id'),('op_site_owners','site_id'),('op_settings','id'),('op_notification_outbox','event_id')]}


def pgstats(c):
    result={}
    patterns={'check_delete':'DELETE FROM op_checks%','event_delete':'DELETE FROM op_events%','chunk_drop':'SELECT count(*) FROM drop_chunks%','write_insert':'INSERT INTO op_checks%','runtime_update':'UPDATE op_sites SET runtime%'}
    for key,pattern in patterns.items():
        row=c.execute('SELECT coalesce(sum(calls),0),coalesce(sum(total_exec_time),0),coalesce(sum(shared_blks_hit),0),coalesce(sum(shared_blks_read),0),coalesce(sum(wal_bytes),0) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND query LIKE %s',(pattern,)).fetchone()
        result[key]=dict(calls=int(row[0]),exec_ms=round(float(row[1]),3),shared_hit=int(row[2]),shared_read=int(row[3]),wal_bytes=int(row[4]))
    return result


def late_and_repeat(c,cutoff,lane,days,full):
    # New committed late arrival after first retention can recreate an old chunk.
    # Preserve valid boundary/future rows, then re-run identical cutoff twice.
    for label,ts in (('older',BASE+3),('edge',cutoff),('future',cutoff+3*86400+333)):
        row=('site-1','late-'+label,ts,1,1,20,200,'fixture')
        assert c.execute('INSERT INTO op_checks VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(site_id,origin_id,ts) DO NOTHING',row).rowcount==1
        assert c.execute('INSERT INTO op_checks VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(site_id,origin_id,ts) DO NOTHING',row).rowcount==0
        c.execute('INSERT INTO op_events VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',('late-'+label,'site-1',ts,'synthetic','fixture','','',''))
    second=prune(c,cutoff,lane);third=prune(c,cutoff,lane)
    assert third['checks_deleted']==third['events_deleted']==third['dropped_chunks']==0
    assert value(c,'SELECT count(*) FROM op_checks WHERE ts<%s',(cutoff,))==0
    assert value(c,'SELECT count(*) FROM op_events WHERE ts<%s',(cutoff,))==0
    expected=(days*1440-(full*1440+720))*16+3+15999+2
    expected_events=(days*144-(full*144+72))*4+3+2
    assert value(c,'SELECT count(*) FROM op_checks')==expected
    assert value(c,'SELECT count(*) FROM op_events')==expected_events
    assert value(c,"SELECT count(*) FROM op_checks WHERE origin_id IN ('edge-boundary','edge-after','edge-future','late-edge','late-future')")==5
    assert value(c,"SELECT count(*) FROM op_events WHERE id IN ('edge-boundary','edge-after','edge-future','late-edge','late-future')")==5
    assert value(c,"SELECT count(*) FROM op_checks WHERE origin_id LIKE %s",('writer-%',))==15999
    assert value(c,'SELECT count(*) FROM op_sites')==4 and value(c,'SELECT count(*) FROM op_site_owners')==4
    assert value(c,'SELECT count(*) FROM op_notification_outbox')==1
    kept=snapshot(c)
    # Existing normal site cleanup is still possible with the original FK schema.
    with c.transaction():
        c.execute("DELETE FROM op_checks WHERE site_id='site-3'")
        c.execute("DELETE FROM op_events WHERE site_id='site-3'")
        c.execute("DELETE FROM op_site_owners WHERE site_id='site-3'")
        assert c.execute("DELETE FROM op_sites WHERE id='site-3'").rowcount==1
    assert value(c,'SELECT count(*) FROM op_sites')==3 and value(c,'SELECT count(*) FROM op_site_owners')==3
    assert value(c,"SELECT count(*) FROM op_checks WHERE site_id='site-3'")==0
    assert value(c,"SELECT count(*) FROM op_events WHERE site_id='site-3'")==0
    return kept,snapshot(c),second,third


def lane(full,lane,block):
    db=f'op_ret_{full}_{block}'
    with connect('postgres') as admin:
        assert not value(admin,'SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=%s)',(db,))
        admin.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(db)))
    try:
        cutoff,days,before_size=seed(db,full)
        with connect(db) as c:
            value(c,'SELECT pg_stat_statements_reset()');before_lsn=str(value(c,'SELECT pg_current_wal_insert_lsn()'))
        barrier=threading.Barrier(5);old_ready=threading.Event();active=threading.Event();done=threading.Event();ready=threading.Event()
        with ThreadPoolExecutor(max_workers=6) as w:
            sampler=w.submit(sample_locks,db,done,ready);assert ready.wait(10)
            try:
                writers=[w.submit(writer,db,i,cutoff,barrier,old_ready,active) for i in range(4)]
                task=w.submit(maintenance,db,cutoff,lane,barrier,old_ready,active)
                measured=task.result();values=[f.result() for f in writers]
            finally:done.set()
            locks=sampler.result()
        writes=[v for group,_ in values for v in group];overlap=[v for _,group in values for v in group]
        assert len(writes)==160 and (lane!='new' or measured['dropped_chunks']==full)
        with connect(db) as c:
            after_lsn=str(value(c,'SELECT pg_current_wal_insert_lsn()'))
            wal=int(value(c,'SELECT pg_wal_lsn_diff(%s::pg_lsn,%s::pg_lsn)',(after_lsn,before_lsn)))
            stat=pgstats(c);after_size=sizes(c)
            assert stat['write_insert']['calls']==160 and stat['runtime_update']['calls']==160
            kept,after_delete,second,third=late_and_repeat(c,cutoff,lane,days,full)
            final_size=sizes(c)
        row=dict(full_old_chunks=full,lane=lane,block=block,cutoff=cutoff,seed_size=before_size,first_size=after_size,final_size=final_size,first=measured,late_repeat=second,idempotent_repeat=third,write_p95_ms=p95(writes),write_max_ms=round(max(writes),4),write_overlap_count=len(overlap),write_overlap_p95_ms=p95(overlap),write_transactions=len(writes),locks=locks,pgstat=stat,total_lsn_wal_bytes=wal)
        emit(kind='arm',**row)
        return row,kept,after_delete
    finally:
        with connect('postgres') as admin:admin.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(db)))


if __name__=='__main__':
    with connect('postgres') as c:assert value(c,"SELECT current_setting('server_version_num')::int")>=180000
    for full in (0,1,7):
        arms=[];reference=None;delete_reference=None
        for block,mode in enumerate(('old','new','new','old')):
            row,kept,after_delete=lane(full,mode,block);arms.append(row)
            if reference is None:reference=kept;delete_reference=after_delete
            else:assert kept==reference and after_delete==delete_reference,(full,block)
        def agg(mode):
            a=[r for r in arms if r['lane']==mode]
            return dict(wall_ms=sum(r['first']['wall_ms'] for r in a),worst_write_p95_ms=max(r['write_p95_ms'] for r in a),worst_write_max_ms=max(r['write_max_ms'] for r in a),wal_bytes=sum(r['total_lsn_wal_bytes'] for r in a),write_pgstat_exec_ms=sum(r['pgstat']['write_insert']['exec_ms'] for r in a),write_statement_wal=sum(r['pgstat']['write_insert']['wal_bytes'] for r in a),final_checks_total_bytes=sum(r['final_size']['checks_total'] for r in a),check_batches=sum(r['first']['check_batches'] for r in a),lock_samples=sum(sum(r['locks']['lock_wait_samples'].values()) for r in a))
        a,b=agg('old'),agg('new');delta={k:round((b[k]-a[k])/a[k]*100,3) for k in a if a[k]>0}
        emit(kind='comparison',full_old_chunks=full,old=a,new=b,delta_percent=delta,exact_retained_snapshot=reference,exact_after_site_delete=delete_reference)
    emit(kind='complete',adoption='HOLD until independent equivalence, latency/locks and WAL/space review; not product DDL or TTL',scope='synthetic current checks/events retention plus ordinary batch write')
