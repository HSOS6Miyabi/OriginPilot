#!/usr/bin/env python3
"""Real application restarts against fresh auth volumes, with no cloud calls."""
import argparse
import hashlib
import http.cookiejar
import http.client
from concurrent.futures import ThreadPoolExecutor
import json
import os
import pathlib
import socket
import psycopg
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ADMIN = 'test-admin-password-1'
ADMIN_NEW = 'test-admin-password-2'
USER = 'test-member-password-1'
USER_NEW = 'test-member-password-2'


def test(binary,kind,postgres_url):
    with tempfile.TemporaryDirectory(prefix='originpilot-session-test-') as work, socket.socket() as port_socket:
        port_socket.bind(('127.0.0.1', 0))
        port = port_socket.getsockname()[1]
        port_socket.close()
        root = pathlib.Path(work)
        url = f'http://127.0.0.1:{port}'
        env = {k: v for k, v in os.environ.items() if not k.startswith('ORIGINPILOT_')}
        env.update(ORIGINPILOT_DATA=str(root), ORIGINPILOT_DATABASE_URL=postgres_url, ORIGINPILOT_LISTEN=f'127.0.0.1:{port}', RUST_LOG='error')
        unset = object()

        def client(jar=None):
            if jar is None:
                jar = http.cookiejar.CookieJar()
            return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                               urllib.request.HTTPCookieProcessor(jar))

        anonymous = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        process = None
        with (root / 'run.log').open('w+') as log:
            def api(path, method='GET', data=None, *_, browser=None, expected=200,
                    cookie=unset, csrf=True):
                headers = {'Content-Type': 'application/json'}
                if csrf:
                    headers['X-OriginPilot-Request'] = '1'
                if cookie is not unset:
                    headers['Cookie'] = 'op_session=' + cookie
                req = urllib.request.Request(
                    url + '/api' + path, method=method, headers=headers,
                    data=json.dumps(data).encode() if data is not None else None)
                try:
                    response = (browser or anonymous).open(req, timeout=8)
                except urllib.error.HTTPError as error:
                    response = error
                with response as result:
                    payload = json.load(result)
                    assert result.code == expected, (kind, path, result.code, expected)
                    return payload, result.headers

            def start(secure=False, executable=binary):
                nonlocal process
                server_env = env | ({'ORIGINPILOT_SECURE_COOKIE': '1'} if secure else {})
                process = subprocess.Popen([executable], env=server_env, stdout=log, stderr=log)
                until = time.monotonic() + 20
                while time.monotonic() < until:
                    if process.poll() is not None:
                        raise AssertionError(f'{kind}: application exited ({process.returncode})')
                    try:
                        return api('/status')[0]
                    except (OSError, urllib.error.URLError):
                        time.sleep(.1)
                raise AssertionError(f'{kind}: app startup deadline hit')

            def stop(force=False):
                nonlocal process
                if process is not None and process.poll() is None:
                    if force:
                        process.kill()
                    else:
                        process.terminate()
                    process.wait(timeout=8)
                process = None

            def login(user, password, remember=unset, **kwargs):
                data = {'username': user, 'password': password}
                if remember is not unset:
                    data['remember'] = remember
                payload, headers = api('/login', 'POST', data, **kwargs)
                if 'Set-Cookie' not in headers:
                    return payload
                header = headers['Set-Cookie']
                return header.split(';', 1)[0].split('=', 1)[1], header

            def active(raw, user=None):
                value, _ = api('/status', cookie=raw)
                assert value['authenticated'] == (user is not None), (kind, value)
                assert value.get('username') == user, (kind, value)

            def database():
                return psycopg.connect(postgres_url,connect_timeout=5)

            def dashboard_stream(raw, timeout=5):
                until = time.monotonic()+timeout
                while True:
                    connection = http.client.HTTPConnection('127.0.0.1',port,timeout=8)
                    connection.request('GET','/api/overview/updates',headers={
                        'Cookie':'op_session='+raw,'X-OriginPilot-Request':'1',
                        'Accept':'text/event-stream',
                    })
                    response = connection.getresponse()
                    if response.status != 503 or time.monotonic() >= until:
                        assert response.status == 200 and response.getheader('Content-Type').startswith('text/event-stream'), response.status
                        assert response.getheader('X-Accel-Buffering') == 'no'
                        return connection,response
                    connection.close()
                    time.sleep(.1)

            def next_sse(response):
                for _ in range(12):
                    line=response.readline(512)
                    if not line:return None
                    if line.startswith(b'event:'):
                        return line.split(b':',1)[1].strip()
                raise AssertionError('SSE expected an event')

            def live_dashboard(raw, unrelated):
                c,response=dashboard_stream(raw)
                try:
                    assert next_sse(response)==b'invalidate'
                    # Foreign data updates and rolled back own updates share the same connection.
                    with database() as d:
                        d.execute("SELECT pg_notify('originpilot_dashboard_update','other-actor')")
                    with database() as d:
                        d.execute("SELECT pg_notify('originpilot_dashboard_update','admin')")
                        d.rollback()
                    # Only app-backed committed change is allowed to invalidate.
                    api('/retention','PUT',{'days':89},cookie=raw)
                    assert next_sse(response)==b'invalidate'
                    # Lease deletion for another session belonging to this account is not public data.
                    api('/logout','POST',{},cookie=unrelated)
                    api('/retention','PUT',{'days':90},cookie=raw)
                    assert next_sse(response)==b'invalidate'
                    api('/logout','POST',{},cookie=raw)
                    assert next_sse(response)==b'session-ended'
                    assert next_sse(response) is None
                finally:
                    c.close()
                # Fresh stream sees full initial invalidation after a reconnect.
                fresh,_=login('admin',ADMIN_NEW)
                c,response=dashboard_stream(fresh)
                try:
                    assert next_sse(response)==b'invalidate'
                    with database() as d:
                        d.execute('UPDATE op_auth_sessions SET expires_at=extract(epoch from now())::bigint-1 WHERE username=%s',('admin',))
                    assert next_sse(response)==b'session-ended'
                finally:
                    c.close()
                print('postgresql: dashboard stream commit/rollback, scope, logout and expiry passed',flush=True)

            def busy_dashboard(admin_cookie):
                api('/accounts','POST',{'username':'other-owner','password':USER},cookie=admin_cookie)
                other,_=login('other-owner',USER)
                connections=[dashboard_stream(admin_cookie) for _ in range(4)]
                foreign=dashboard_stream(other)
                try:
                    for _,response in connections+[foreign]:
                        assert next_sse(response)==b'invalidate'
                    with database() as d:
                        for _ in range(32):
                            d.execute("SELECT pg_notify('originpilot_dashboard_update','admin')")
                            d.commit()
                    with ThreadPoolExecutor(max_workers=4) as workers:
                        results=list(workers.map(lambda pair: next_sse(pair[1]),connections))
                    assert results==[b'invalidate']*4
                    for c,response in connections+[foreign]:
                        c.sock.settimeout(.35)
                        try: unexpected=next_sse(response)
                        except TimeoutError: pass
                        else: raise AssertionError(('unexpected repeated or foreign invalidation',unexpected))
                finally:
                    for c,_ in connections+[foreign]: c.close()
                print('postgresql: 32 committed changes coalesced for four real scoped HTTP streams; foreign stayed silent',flush=True)

            def stored(raw):
                with database() as db:
                    return db.execute('SELECT expires_at FROM op_auth_sessions WHERE token_digest=%s',
                                      (hashlib.sha256(raw.encode()).digest(),)).fetchone()

            def cookie_attributes(header, age=None, secure=False):
                attributes = {v.strip().lower() for v in header.split(';')[1:]}
                assert {'path=/', 'httponly', 'samesite=strict'} <= attributes, attributes
                assert ('secure' in attributes) == secure
                if age is None:
                    assert not any(v.startswith(('max-age=', 'expires=')) for v in attributes)
                else:
                    assert f'max-age={age}' in attributes

            try:
                assert not start()['initialized']
                setup_jar = http.cookiejar.CookieJar()
                setup = client(setup_jar)
                token = (root / 'setup-token').read_text()
                _, setup_headers = api('/setup', 'POST', {
                    'token': token, 'password': ADMIN,
                }, browser=setup)
                cookie_attributes(setup_headers['Set-Cookie'])
                ordinary_jar = http.cookiejar.MozillaCookieJar(str(root / 'ordinary.cookies'))
                remembered_jar = http.cookiejar.MozillaCookieJar(str(root / 'remembered.cookies'))
                ordinary = client(ordinary_jar)
                remembered = client(remembered_jar)
                before = int(time.time())
                regular, regular_header = login('admin', ADMIN, browser=ordinary)
                long, long_header = login('admin', ADMIN, True, browser=remembered)
                cookie_attributes(regular_header)
                cookie_attributes(long_header, age=2592000)
                assert before + 86400 <= stored(regular)[0] <= int(time.time()) + 86400
                assert before + 2592000 <= stored(long)[0] <= int(time.time()) + 2592000
                assert len(regular) == len(long) == 64 and regular != long
                with database() as db:
                    for digest, in db.execute('SELECT token_digest FROM op_auth_sessions'):
                        assert isinstance(digest, bytes) and len(digest) == 32

                # Abrupt process replacement, same persisted data and address.
                old_pid = process.pid
                before_restart_expiry = (stored(regular)[0], stored(long)[0])
                stop(force=True)
                time.sleep(1.05)  # cross a whole-second expiry clock tick
                assert start()['initialized'] and process.pid != old_pid
                assert api('/overview', browser=ordinary)[0]['database'] =='postgresql'
                assert api('/overview', browser=remembered)[0]['database'] =='postgresql'
                active(regular, 'admin')
                active(long, 'admin')
                assert before_restart_expiry == (stored(regular)[0], stored(long)[0])
                ordinary_jar.save()
                remembered_jar.save()
                reopened_ordinary = http.cookiejar.MozillaCookieJar(str(root/'ordinary.cookies'))
                reopened_remembered = http.cookiejar.MozillaCookieJar(str(root/'remembered.cookies'))
                reopened_ordinary.load()
                reopened_remembered.load()
                assert not api('/status', browser=client(reopened_ordinary))[0]['authenticated']
                reopened = client(reopened_remembered)
                assert api('/status', browser=reopened)[0]['authenticated']

                # A failed CSRF check cannot revoke an authenticated cookie.
                api('/logout', 'POST', {}, cookie=long, csrf=False, expected=403)
                active(long, 'admin')
                _, cleared = api('/logout', 'POST', {}, browser=reopened)
                cookie_attributes(cleared['Set-Cookie'], age=0)
                active(long)
                active(regular, 'admin')

                api('/accounts', 'POST', {'username':'member','password':USER}, cookie=regular)
                member, _ = login('member', USER, True)
                api('/accounts/member', 'PUT', {'enabled':False}, cookie=regular)
                active(member)
                api('/accounts/member', 'PUT', {'enabled':True}, cookie=regular)
                active(member)
                new_member, _ = login('member', USER, True)
                api('/features','PUT',{'disabled':['accounts']},cookie=regular)
                active(new_member)
                api('/features','PUT',{'disabled':[]},cookie=regular)
                active(new_member)
                again, _ = login('member', USER, True)
                api('/accounts/member/password','PUT',{'new_password':USER_NEW},cookie=regular)
                active(again)
                deleted, _ = login('member', USER_NEW, True)
                api('/accounts/member','DELETE',cookie=regular)
                active(deleted)

                alpha, _ = login('admin', ADMIN, True)
                fresh, _ = login('admin', ADMIN, False, cookie=alpha)
                active(alpha)
                active(fresh, 'admin')
                api('/password','PUT',{'current_password':ADMIN,'new_password':ADMIN_NEW},cookie=fresh)
                active(fresh)
                active(regular)
                login('admin', ADMIN, expected=401)
                privileged, _ = login('admin', ADMIN_NEW, True)
                with database() as db:
                    db.execute('UPDATE op_auth_sessions SET expires_at=%s WHERE token_digest=%s',
                               (int(time.time())-1,hashlib.sha256(privileged.encode()).digest()))
                active(privileged)
                latest, _ = login('admin', ADMIN_NEW)
                assert stored(privileged) is None
                active(latest, 'admin')

                # Count/ordering cap across fixed and browser-session cookie modes.
                issued = [login('admin', ADMIN_NEW, i%2==0)[0] for i in range(17)]
                with database() as db:
                    assert db.execute('SELECT count(*) FROM op_auth_sessions WHERE username=%s',
                                      ('admin',)).fetchone()[0] == 16
                active(latest)
                active(issued[0])
                active(issued[-1], 'admin')

                stop()
                assert start(secure=True)['initialized']
                # On HTTPS deployment the configured Secure attribute is set.
                # The fixture uses loopback HTTP, so exact header values and
                # server revocation are verified without disabling that flag.
                secure, secure_header = login('admin', ADMIN_NEW, True)
                cookie_attributes(secure_header, age=2592000, secure=True)
                _, clear_secure = api('/logout','POST',{},cookie=secure)
                cookie_attributes(clear_secure['Set-Cookie'], age=0, secure=True)
                active(secure)
                active(issued[-1], 'admin')
                stream_raw,_=login('admin',ADMIN_NEW)
                unrelated,_=login('admin',ADMIN_NEW)
                busy_dashboard(stream_raw)
                live_dashboard(stream_raw,unrelated)
                # Restore valid session after the synthetic expiry test.
                last_valid,_=login('admin',ADMIN_NEW)
                # Database failure is a service error, never "not signed in".
                with database() as db:
                    db.execute('DROP TABLE op_auth_sessions')
                api('/status',cookie=last_valid,expected=500)
                print(f'{kind}: real process replacement, cookie policy, expiry, cap and revocations passed', flush=True)
            finally:
                stop()

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=lambda p: str(pathlib.Path(p).resolve(strict=True)))
    args=parser.parse_args()
    from timescale_fixture import timescale_database
    with timescale_database(os.environ["TEST_POSTGRES_URL"],"sessions") as url:
        test(args.binary,"postgresql",url)
