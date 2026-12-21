"""Exact native scheduler and separate transaction writer on disposable profiled Timescale."""
import http.server
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import ExitStack

import psycopg
from timescale_fixture import timescale_database

PASSWORD='only-isolated-scheduler-test-password'
UPDATE=r'''
import os,sys
import psycopg
with psycopg.connect(os.environ['ORIGINPILOT_WRITER_DSN']) as c:
  row=c.execute("UPDATE op_sites SET config=jsonb_set(config::jsonb,'{enabled}',%s::jsonb)::text,updated_at=extract(epoch from now())::bigint WHERE id=%s RETURNING id",(sys.argv[2],sys.argv[1])).fetchone()
  assert row and row[0]==sys.argv[1]
  c.execute("SELECT pg_notify('originpilot_schedule_change','')")
'''


def wait(fn,seconds=12):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        item=fn()
        if item:
            return item
        time.sleep(.07)
    raise AssertionError('isolated scheduler condition not observed')


def run(binary,dsn):
    with tempfile.TemporaryDirectory(prefix='op-schedule-native-') as temp, ExitStack() as stack:
        root=pathlib.Path(temp)
        hits=[]
        hits_lock=threading.Lock()

        class Mock(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with hits_lock:hits.append(time.monotonic())
                self.send_response(200);self.end_headers();self.wfile.write(b'synthetic')
            def log_message(self,*_):pass

        servers=[]
        for address in ('127.0.0.1','127.0.0.2'):
            server=http.server.ThreadingHTTPServer((address,0),Mock)
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            servers.append(server)
        def hit_count():
            with hits_lock:return len(hits)

        with socket.socket() as s:
            s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        env={k:v for k,v in os.environ.items() if not k.startswith('ORIGINPILOT_')}
        env.update(ORIGINPILOT_DATA=str(root),ORIGINPILOT_DATABASE_URL=dsn,
                   ORIGINPILOT_LISTEN=f'127.0.0.1:{port}',ORIGINPILOT_ADMIN_PASSWORD=PASSWORD)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        cookie=None
        def api(path,method='GET',data=None):
            headers={'content-type':'application/json','x-originpilot-request':'1'}
            if cookie:headers['cookie']=cookie
            request=urllib.request.Request(f'http://127.0.0.1:{port}/api{path}',
               data=json.dumps(data).encode() if data is not None else None,headers=headers,method=method)
            try:
                with opener.open(request,timeout=8) as response:return json.load(response),response.headers
            except urllib.error.HTTPError as response:
                raise AssertionError((path.partition('?')[0],response.code,response.read(512).decode(errors='replace'))) from None
        output=stack.enter_context(open(root/'app.log','w+'))
        process=subprocess.Popen([binary],env=env,stdout=output,stderr=output)
        def stop():
            if process.poll() is None:
                process.terminate()
                try:process.wait(timeout=8)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=4)
        stack.callback(stop)
        def started():
            assert process.poll() is None,'app exited'
            try:return api('/status')[0]['initialized']
            except OSError:return False
        wait(started,25)
        _,heads=api('/login','POST',{'username':'admin','password':PASSWORD})
        cookie=heads['Set-Cookie'].split(';',1)[0]
        api('/accounts','POST',{'username':'schedule-member','password':'isolated-only-member-password'})
        cfg={'name':'schedule test','website':'Fixture','domain':'edge.example.invalid','provider':'edgeone','mode':'simulation',
             'enabled':False,'zone_id':'zone-schedule-native','region':'cn-hangzhou','interval':5,'timeout':2,
             'failure_count':1,'recovery_count':1,'dwell_seconds':0,'recovery_seconds':0,'retry_seconds':10,'confirm_seconds':30,
             'public_url':'','origins':[]}
        for n,server in enumerate(servers):
            cfg['origins'].append({'id':str(uuid.uuid4()),'name':f'P{n+1}','target':f'127.0.0.{n+1}',
               'health_url':f'http://www.example.invalid:{server.server_port}/health','connect_mode':'direct',
               'status_min':200,'status_max':299,'failure_conditions':[{'kind':'unavailable'}]})
        site=api('/sites','POST',cfg)[0]['id']
        with psycopg.connect(dsn,autocommit=True) as observer:
            assert observer.execute("SELECT extversion FROM pg_extension WHERE extname='pg_stat_statements'").fetchone()[0]=='1.12'
            def listener():
                rows=observer.execute("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND application_name='originpilot-schedule-listener'").fetchall()
                assert len(rows)<=1
                return rows[0][0] if rows else None
            pid=wait(listener,8)
            def stats():
                return observer.execute("SELECT COALESCE(SUM(calls) FILTER(WHERE query LIKE 'SELECT s.id,s.updated_at,s.config,s.runtime,o.username%'),0), COALESCE(SUM(calls) FILTER(WHERE query LIKE 'SELECT username FROM op_auth_accounts WHERE enabled IS TRUE%'),0) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())").fetchone()
            before_ready=stats()[0]
            with observer.transaction():
                observer.execute("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) SELECT 'idle-member-site','idle-member-fixture',config,'','{}',0 FROM op_sites WHERE id=%s",(site,))
                observer.execute("INSERT INTO op_site_owners VALUES('idle-member-site','schedule-member')")
                observer.execute("SELECT pg_notify('originpilot_schedule_change','')")
            wait(lambda: stats()[0]>before_ready,8)
            time.sleep(.4)
            before=stats()
            assert before[0]>=1 and before[1]==0
            hits_idle=hit_count()
            time.sleep(63)
            after=stats()
            assert (after[0]-before[0],after[1]-before[1],hit_count()-hits_idle)==(0,0,0), (before,after)
            writer_env={k:v for k,v in os.environ.items() if not k.startswith('ORIGINPILOT_')}
            writer_env['ORIGINPILOT_WRITER_DSN']=dsn
            def mutate(enabled, target=site):
                subprocess.run([sys.executable,'-c',UPDATE,target,'true' if enabled else 'false'],
                               env=writer_env,check=True,timeout=6)
            mutate(True)
            wait(lambda:hit_count()>hits_idle,5)
            api('/sites/'+site+'/enable','PUT',{'enabled':False})
            quiet=hit_count()
            time.sleep(5.5)
            assert hit_count()==quiet,'site continued probing after app confirmed disable'
            assert observer.execute('SELECT pg_terminate_backend(%s)',(pid,)).fetchone()[0]
            mutate(True)
            wait(lambda:listener() not in (None,pid),12)
            wait(lambda:hit_count()>quiet,8)
            api('/sites/'+site+'/enable','PUT',{'enabled':False})
            # Members cannot reach loopback or nonstandard ports. Validate the real
            # scheduled and durable denied probe instead of weakening destination policy.
            def member_samples():
                return observer.execute("SELECT count(*),count(*) FILTER(WHERE status_code<>0) FROM op_checks WHERE site_id='idle-member-site'").fetchone()
            assert member_samples()==(0,0)
            after_admin=hit_count()
            mutate(True,'idle-member-site')
            wait(lambda:member_samples()[0]>=2,8)
            assert member_samples()[1]==0 and hit_count()==after_admin
            api('/accounts/schedule-member','PUT',{'enabled':False})
            after_member=member_samples()
            time.sleep(5.5)
            assert member_samples()==after_member and hit_count()==after_admin, 'member site continued probing after confirmed owner disable'
            # Deliberately break only snapshot reads on this disposable DB, while
            # keeping the LISTEN connection alive. Restore without another NOTIFY:
            # the previous two-failure permanent block could not recover here.
            before_error=(root/'app.log').read_text(errors='replace').count('cannot read sites')
            healthy_listener=listener()
            before_retry=hit_count()
            try:
                with observer.transaction():
                    observer.execute("UPDATE op_sites SET config=jsonb_set(config::jsonb,'{enabled}','true'::jsonb)::text WHERE id=%s",(site,))
                    observer.execute("ALTER TABLE op_site_owners RENAME TO op_site_owners_fixture_unavailable")
                    observer.execute("SELECT pg_notify('originpilot_schedule_change','')")
                wait(lambda: (root/'app.log').read_text(errors='replace').count('cannot read sites')>=before_error+2,12)
                assert listener()==healthy_listener and hit_count()==before_retry
            finally:
                observer.execute("ALTER TABLE IF EXISTS op_site_owners_fixture_unavailable RENAME TO op_site_owners")
            wait(lambda:hit_count()>before_retry,22)
            assert listener()==healthy_listener
            api('/sites/'+site+'/enable','PUT',{'enabled':False})
            print('scheduler transient snapshot failure: at least two failed loads, recovered after restoration without new NOTIFY or listener reconnect',flush=True)
            print(f'scheduler native: 63s idle schedule scans=0, account scans=0, probes=0; committed independent writer enabled actual probe; listener PID changed and fresh snapshot resumed; confirmed site and owner disable quiet. writes via separate process, one scheduler.',flush=True)


if __name__=='__main__':
    assert os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('ORIGINPILOT_DISPOSABLE_CI')=='1'
    with timescale_database(os.environ['TEST_POSTGRES_URL'],'scheduler') as dsn:
        with psycopg.connect(dsn,autocommit=True) as p:
            p.execute('CREATE EXTENSION pg_stat_statements')
            assert p.execute("SELECT current_setting('shared_preload_libraries')").fetchone()[0].replace(' ','').split(',').count('pg_stat_statements')==1
        run(str(pathlib.Path(sys.argv[1]).resolve(strict=True)),dsn)
