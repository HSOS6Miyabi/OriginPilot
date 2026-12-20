#!/usr/bin/env python3
"""Real authenticated network namespace listing. No cloud calls or system reconfiguration."""
import ctypes
import errno
import http.cookiejar
import ipaddress
import json
import os
import pathlib
import shutil
import socket
import psycopg
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

def linux_enumeration_denied():
    if not sys.platform.startswith('linux'):return False
    # Do not turn unexpected server failures into skips: independently check
    # whether the actual libc interface syscall is denied in this namespace.
    libc=ctypes.CDLL(None,use_errno=True)
    ptr=ctypes.c_void_p()
    if libc.getifaddrs(ctypes.byref(ptr))==0:
        libc.freeifaddrs(ptr)
        return False
    return ctypes.get_errno() in (errno.EPERM,errno.EACCES)

def test(binary,db_url):
    password = 'isolated-ddns-test-password'
    with tempfile.TemporaryDirectory() as root:
        root = pathlib.Path(root)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        extra = {'ORIGINPILOT_DATABASE_URL':db_url,'ORIGINPILOT_DATA': str(root), 'ORIGINPILOT_LISTEN': f'127.0.0.1:{port}'}
        env = {k:v for k,v in os.environ.items() if not k.startswith('ORIGINPILOT_')}
        with (root/'isolated.log').open('w+') as log:
            proc = subprocess.Popen([str(pathlib.Path(binary).resolve())], env={**env, **extra}, stdout=log,stderr=log)
            def client():
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
                def request(path, method='GET', body=None, expected=200):
                    request = urllib.request.Request(f'http://127.0.0.1:{port}'+path,
                        None if body is None else json.dumps(body).encode(),
                        {'Content-Type':'application/json','X-OriginPilot-Request':'1'}, method=method)
                    try: raw = opener.open(request, timeout=6)
                    except urllib.error.HTTPError as err: raw = err
                    with raw:
                        assert raw.status == expected, (path, raw.status, expected)
                        return json.load(raw), raw.headers
                return request
            admin,member,anonymous = client(),client(),client()
            endpoint='/api/ddns/interfaces'
            try:
                for _ in range(90):
                    try:
                        admin('/api/status')
                        break
                    except (OSError, urllib.error.URLError):
                        assert proc.poll() is None
                        time.sleep(.1)
                assert set(anonymous(endpoint, expected=401)[0])=={'error'}
                admin('/api/setup','POST',{'token':(root/'setup-token').read_text(),'password':password})
                denied=linux_enumeration_denied()
                http_status=503 if denied else 200
                registry,headers=admin(endpoint,expected=http_status)
                if denied:
                    assert set(registry)=={'error'}
                    print('DDNS namespace IP comparison unavailable: local libc proves kernel permission denied; verified sanitized HTTP 503',flush=True)
                else:
                    assert registry['scope']=='process' and 'no-store' in headers.get('Cache-Control','')
                    actual={row['name']:{str(ipaddress.ip_address(item)) for family in ('ipv4','ipv6') for item in row[family]} for row in registry['interfaces']}
                    assert [row['name'] for row in registry['interfaces']]==sorted(actual)
                    for row in registry['interfaces']:
                        for family in ('ipv4','ipv6'):
                            ips=list(map(ipaddress.ip_address,row[family]))
                            assert ips==sorted(set(ips))
                            assert all(item.version==int(family[-1]) for item in ips)
                    command=shutil.which('ip')
                    if sys.platform.startswith('linux') and command:
                        expected={}
                        for interface in json.loads(subprocess.check_output([command,'-j','address','show'], text=True)):
                            for item in interface['addr_info']:
                                if item['family'] not in ('inet','inet6'):continue
                                name=item.get('label',interface['ifname']) if item['family']=='inet' else interface['ifname']
                                expected.setdefault(name,set()).add(str(ipaddress.ip_address(item['local'])))
                        assert actual==expected, 'current process namespace differs from independent Linux netlink oracle'
                    else:
                        assert set(actual) <= {name for _,name in socket.if_nameindex()}
                    print('DDNS real interface addresses match the current process namespace',flush=True)
                admin('/api/accounts','POST',{'username':'interface-test-member','password':password})
                member('/api/login','POST',{'username':'interface-test-member','password':password})
                assert set(member(endpoint,expected=403)[0])=={'error'}
                admin('/api/features','PUT',{'disabled':['ddns']})
                assert set(admin(endpoint,expected=403)[0])=={'error'}
                assert set(anonymous(endpoint,expected=401)[0])=={'error'}
                admin('/api/features','PUT',{'disabled':[]})
                assert admin(endpoint,expected=http_status)[0]==registry
                with psycopg.connect(db_url) as db:
                    db.execute("UPDATE op_auth_sessions SET expires_at=0 WHERE username='admin'")
                assert set(admin(endpoint,expected=401)[0])=={'error'}
                print('DDNS interface HTTP: admin-only, DDNS feature gate and expired-session rejection passed',flush=True)
            except BaseException:
                log.seek(0)
                # Do not print the bootstrap token from the isolated log.
                print('Isolated OriginPilot process failed during DDNS interface acceptance',file=sys.stderr)
                raise
            finally:
                proc.terminate()
                try: proc.wait(timeout=8)
                except subprocess.TimeoutExpired: proc.kill();proc.wait()

if __name__=='__main__':
    from timescale_fixture import timescale_database
    with timescale_database(os.environ["TEST_POSTGRES_URL"],"interfaces") as url:
        test(sys.argv[1],url)
