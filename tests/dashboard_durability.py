"""Two real OriginPilot processes, one disposable TimescaleDB, no real accounts."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.client
import json
import os
import pathlib
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import psycopg
from timescale_fixture import timescale_database

PASSWORD='isolated-two-process-dashboard-password'
HEAD={'Content-Type':'application/json','X-OriginPilot-Request':'1'}


def run(binary, dsn):
    with tempfile.TemporaryDirectory(prefix='op-two-gateways-') as folder, ExitStack() as stack:
        root=pathlib.Path(folder)
        environment={k:v for k,v in os.environ.items() if not k.startswith('ORIGINPILOT_')}
        client=urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def api(port,path,method='GET',body=None,cookie=None):
            headers=dict(HEAD)
            if cookie:headers['Cookie']=cookie
            request=urllib.request.Request(f'http://127.0.0.1:{port}/api{path}',
                data=json.dumps(body).encode() if body is not None else None,headers=headers,method=method)
            with client.open(request,timeout=5) as response:
                return json.load(response),response.headers

        def start(name):
            p=root/name
            p.mkdir()
            if name!='a':
                shutil.copyfile(root/'a'/'master.key',p/'master.key')
                os.chmod(p/'master.key',0o600)
            with socket.socket() as s:
                s.bind(('127.0.0.1',0))
                port=s.getsockname()[1]
            env=dict(environment,ORIGINPILOT_DATA=str(p),ORIGINPILOT_DATABASE_URL=dsn,
                     ORIGINPILOT_LISTEN=f'127.0.0.1:{port}',ORIGINPILOT_ADMIN_PASSWORD=PASSWORD)
            log=stack.enter_context(open(p/'server.log','w+'))
            child=subprocess.Popen([binary],env=env,stdout=log,stderr=log)
            def stop():
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=8)
                    except subprocess.TimeoutExpired:child.kill();child.wait(timeout=4)
            stack.callback(stop)
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                assert child.poll() is None, f'{name} exited before ready'
                try:
                    assert api(port,'/status')[0]['initialized']
                    return port
                except OSError: time.sleep(.1)
            raise AssertionError('isolated app did not start')

        def subscribe(port,cookie):
            stop=time.monotonic()+8
            while time.monotonic()<stop:
                c=http.client.HTTPConnection('127.0.0.1',port,timeout=8)
                c.request('GET','/api/overview/updates',headers={**HEAD,'Cookie':cookie})
                r=c.getresponse()
                if r.status==200:
                    stack.callback(c.close)
                    return c,r
                assert r.status==503
                c.close();time.sleep(.1)
            raise AssertionError('listener not ready')

        def next_event(pair):
            _,response=pair
            for _ in range(32):
                line=response.readline(1024)
                if not line:return None
                if not line.strip():continue
                if not line.startswith(b'event:'):continue
                event=line.split(b':',1)[1].strip()
                line=response.readline(1024)
                while line.strip():line=response.readline(1024)
                return event
            raise AssertionError('invalid SSE control frame')

        def quiet(pairs,seconds):
            sockets=[pair[0].sock for pair in pairs]
            assert all(sock is not None for sock in sockets)
            readable,_,_=select.select(sockets,[],[],seconds)
            assert not readable,'quiet probes or an aborted transaction must not wake the stream'

        a=start('a');b=start('b')
        _,heads=api(a,'/login','POST',{'username':'admin','password':PASSWORD})
        cookie=heads['Set-Cookie'].split(';',1)[0]
        with psycopg.connect(dsn) as setup:
            setup.execute("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES('test-scope','test-resource','{\"enabled\":false,\"mode\":\"monitor\",\"interval\":30}','','{}',0)")
            setup.execute("INSERT INTO op_site_owners VALUES('test-scope','admin')")
        first,second=subscribe(a,cookie),subscribe(b,cookie)
        pairs=[first,second]
        for pair in pairs:assert next_event(pair)==b'invalidate'
        n=int(time.time())-5
        with psycopg.connect(dsn) as writer:
            writer.execute("INSERT INTO op_checks VALUES('test-scope','@public',%s,1,0,12,200,'synthetic')",(n,))
            writer.execute("UPDATE op_sites SET runtime=%s WHERE id='test-scope'",(json.dumps({'last_cycle':n}),))
        quiet(pairs,5.6)
        def insert(conn,name):
            conn.execute("INSERT INTO op_events VALUES(%s,'test-scope',%s,'public_down','synthetic','','','')",(name,n))
        with psycopg.connect(dsn) as rolled:
            insert(rolled,'rolled-back')
            rolled.rollback()
        quiet(pairs,.35)
        with psycopg.connect(dsn,autocommit=True) as actor, psycopg.connect(dsn,autocommit=True) as observer:
            actor.execute("BEGIN")
            insert(actor,'committed-then-canceled')
            with ThreadPoolExecutor(max_workers=1) as worker:
                pending=worker.submit(actor.execute,"COMMIT; SELECT pg_sleep(20)")
                deadline=time.monotonic()+5
                while time.monotonic()<deadline:
                    if observer.execute("SELECT EXISTS(SELECT FROM op_events WHERE id='committed-then-canceled')").fetchone()[0]:
                        break
                    if pending.done():pending.result()
                    time.sleep(.02)
                else:raise AssertionError("fixture commit never visible")
                actor.cancel()
                try:pending.result(timeout=5)
                except psycopg.errors.QueryCanceled:pass
                else:raise AssertionError("caller was not canceled after commit")
        for pair in pairs:assert next_event(pair)==b'invalidate'
        second[0].close()
        with psycopg.connect(dsn) as later:insert(later,'while-disconnected')
        second=subscribe(b,cookie)
        assert next_event(second)==b'invalidate'
        args=urllib.parse.urlencode({'from':n-1,'until':n+1})
        page,_=api(b,'/history/events?'+args,cookie=cookie)
        assert {row['id'] for row in page['rows']}=={'committed-then-canceled','while-disconnected'}
        api(a,'/logout','POST',{},cookie)
        assert next_event(second)==b'session-ended'
        print('dashboard two native processes: quiet raw probes, rollback, post-commit cancellation, durable reload, logout revocation passed',flush=True)


if __name__=='__main__':
    with timescale_database(os.environ['TEST_POSTGRES_URL'],'dashdurability') as url:
        run(str(pathlib.Path(sys.argv[1]).resolve(strict=True)),url)
