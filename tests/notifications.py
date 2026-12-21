#!/usr/bin/env python3
"""Verify SMTP aggregation and durable notification delivery using a local test relay."""
import copy, email, email.policy, http.server, http.cookiejar, json, os, pathlib, socket, socketserver, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error, uuid
from html import unescape

class Relay(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 localhost test SMTP\r\n")
        body=None
        while True:
            line=self.rfile.readline(131072)
            if not line:return
            if body is not None:
                if line==b".\r\n":
                    if self.server.reject:
                        self.wfile.write(b"451 temporary failure\r\n")
                    else:
                        self.server.messages.append(b"".join(body));self.wfile.write(b"250 queued\r\n")
                    body=None
                else:body.append(line[1:] if line.startswith(b"..") else line)
                continue
            cmd=line.split(b" ",1)[0].strip().upper()
            if cmd in (b"EHLO",b"HELO"):self.wfile.write(b"250-localhost\r\n250 8BITMIME\r\n")
            elif cmd in (b"MAIL",b"RCPT",b"RSET",b"NOOP"):self.wfile.write(b"250 OK\r\n")
            elif cmd==b"DATA":body=[];self.wfile.write(b"354 End with <CRLF>.<CRLF>\r\n")
            elif cmd==b"QUIT":self.wfile.write(b"221 Bye\r\n");return
            else:self.wfile.write(b"502 unsupported\r\n")

class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(self.server.code);self.end_headers();self.wfile.write(b"test")
    def log_message(self,*_):pass

def run(binary,kind,url=""):
    relay=socketserver.ThreadingTCPServer(("127.0.0.1",0),Relay);relay.daemon_threads=True;relay.messages=[];relay.reject=False
    first=http.server.ThreadingHTTPServer(("127.0.0.1",0),Origin)
    backup=http.server.ThreadingHTTPServer(("127.0.0.2",first.server_port),Origin)
    for s in [relay,first,backup]:
        s.code=200;threading.Thread(target=s.serve_forever,daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as root:
            root=pathlib.Path(root)
            with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
            env=dict(os.environ,ORIGINPILOT_DATA=str(root),ORIGINPILOT_LISTEN=f"127.0.0.1:{port}",ORIGINPILOT_DATABASE_URL=url,ORIGINPILOT_ADMIN_PASSWORD="notifications-test-password")
            log=open(root/"server.log","w+")
            def start():
                return subprocess.Popen([str(pathlib.Path(binary).resolve())],env=env,stdout=log,stderr=log)
            p=start()
            opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            def api(path,method="GET",data=None):
                req=urllib.request.Request(f"http://127.0.0.1:{port}/api"+path,data=None if data is None else json.dumps(data).encode(),method=method,headers={"Content-Type":"application/json","X-OriginPilot-Request":"1"})
                with opener.open(req,timeout=12) as r:return json.load(r)
            def wait(fn,timeout=45):
                end=time.monotonic()+timeout
                while time.monotonic()<end:
                    try:
                        if fn():return
                    except OSError:pass
                    if p.poll() is not None:raise RuntimeError("service stopped")
                    time.sleep(.3)
                raise AssertionError("condition did not become true")
            try:
                wait(lambda:api("/status")["initialized"])
                api("/login","POST",{"password":"notifications-test-password"})
                cfg={"enabled":True,"host":"127.0.0.1","port":relay.server_address[1],"security":"plain","username":"","password":"","sender":"alerts@example.com","recipients":["ops@example.com","admin@example.com"],"event_types":["origin_down"],"window_seconds":10}
                api("/notifications","PUT",cfg)
                assert api("/notifications")["config"]["event_types"]==["origin_down"]
                api("/notifications/test","POST",{});assert len(relay.messages)==1
                test_msg=email.message_from_bytes(relay.messages[0],policy=email.policy.default)
                assert test_msg.get_content_type()=="multipart/alternative"
                assert "SMTP 服务已受理" in test_msg.get_body(preferencelist=("plain",)).get_content()
                assert "SMTP 服务已受理" in unescape(test_msg.get_body(preferencelist=("html",)).get_content())
                site_ids=[]
                for index in range(2):
                    domain=f"notify-{index}.example.com"
                    site={"name":f"CDN {index}","website":"Shared website","domain":domain,"provider":"edgeone","mode":"simulation","enabled":True,"zone_id":f"zone-notify-{index}","public_url":"","interval":5,"timeout":2,"failure_count":1,"recovery_count":1,"recovery_seconds":0,"dwell_seconds":0,"retry_seconds":10,"confirm_seconds":30,"origins":[]}
                    for rank in range(2):
                        site["origins"].append({"id":str(uuid.uuid4()),"name":f"P{rank+1}","target":f"127.0.0.{rank+1}","health_url":f"http://{domain}:{first.server_port}/health","failure_conditions":[{"kind":"unavailable"}]})
                    site_ids.append(api("/sites","POST",site)["id"])
                def rows():return [s for s in api("/overview")["sites"] if s["id"] in site_ids]
                wait(lambda:len(rows())==2 and all(s["runtime"]["status"]=="primary" for s in rows()))
                assert api("/notifications")["pending"]==0
                first.code=503
                wait(lambda:api("/notifications")["pending"]==2)
                assert len(relay.messages)==1
                wait(lambda:len(relay.messages)==2 and api("/notifications")["pending"]==0)
                msg=email.message_from_bytes(relay.messages[-1],policy=email.policy.default)
                body=msg.get_body(preferencelist=("plain",)).get_content()
                assert "notify-0.example.com" in body and "notify-1.example.com" in body,body
                assert str(msg["Subject"])=="notify-0.example.com、notify-1.example.com 源站故障"
                assert msg.get_content_type()=="multipart/alternative"
                assert msg["From"].addresses[0].display_name=="OriginPilot"
                html=unescape(msg.get_body(preferencelist=("html",)).get_content())
                assert "2 个实例 · 2 条事件" in html
                assert "异常 2 · 恢复 0 · 切换与更新 0 · 其他 0" in body
                assert body.count(" UTC [")==2
                assert all(domain in html for domain in ("notify-0.example.com","notify-1.example.com"))
                assert all(s["runtime"]["status"]=="fallback" for s in rows())
                first.code=200;wait(lambda:all(s["runtime"]["status"]=="primary" for s in rows()))
                assert api("/notifications")["pending"]==0
                relay.reject=True;first.code=503
                wait(lambda:api("/notifications")["pending"]==2)
                wait(lambda:bool(api("/notifications")["last_error"]))
                assert api("/notifications")["pending"]==2
                p.terminate();p.wait(timeout=15);relay.reject=False;p=start()
                wait(lambda:api("/status")["initialized"]);api("/login","POST",{"password":"notifications-test-password"})
                assert api("/notifications")["pending"]>=2
                api("/notifications","PUT",dict(cfg,window_seconds=0))
                wait(lambda:api("/notifications")["pending"]==0 and len(relay.messages)>=3)
                cfg["enabled"]=False;api("/notifications","PUT",cfg)
                for sid in site_ids:api("/sites/"+sid,"DELETE")
                print(f"{kind}: SMTP test mail, cross-site aggregation, event filtering, failed-delivery persistence and restart passed",flush=True)
            except BaseException:
                log.seek(0);print(log.read(),file=sys.stderr);raise
            finally:
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=15)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
                log.close()
    finally:
        for s in [relay,first,backup]:s.shutdown();s.server_close()

if __name__=="__main__":
    from timescale_fixture import timescale_database
    with timescale_database(os.environ["TEST_POSTGRES_URL"],"mail") as url:
        run(sys.argv[1],"postgresql",url)
