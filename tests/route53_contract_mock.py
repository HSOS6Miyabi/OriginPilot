#!/usr/bin/env python3
"""Independent bounded Route 53 loopback HTTP contract; see ROUTE53_OFFICIAL_CONTRACT.md."""
import argparse
import ipaddress
import json
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs, urlsplit
import xml.etree.ElementTree as E

ZONE = "Z7EXAMPLEFIXTURE"
ROOT = f"/2013-04-01/hostedzone/{ZONE}/rrset"
NS = "https://route53.amazonaws.com/doc/2013-04-01/"
CASES = ("simple", "missing", "late-create", "late-edit", "weighted", "alias", "multivalue", "cname-missing")
NAME = "origin.fixture.example."
A0 = "192.0.2.20"
A1 = "192.0.2.21"
DRIFT = "192.0.2.89"
V6 = "2001:db8::20"
TYPES = {"A": 1, "CNAME": 5, "TXT": 16, "AAAA": 28}

E.register_namespace("", NS)


class Reject(Exception):
    def __init__(self, message, code="InvalidInput", status=400):
        self.code, self.status = code, status
        super().__init__(message)


def require(ok, message, code="InvalidInput"):
    if not ok:
        raise Reject(message, code)


def x(tag, *children):
    el = E.Element(f"{{{NS}}}{tag}")
    if children and isinstance(children[0], str):
        el.text = children[0]
    else:
        el.extend(children)
    return el


def tags(el):
    require(all(ch.tag.startswith(f"{{{NS}}}") for ch in el), "wrong XML namespace")
    return [ch.tag.split("}", 1)[1] for ch in el]


def text(e, field):
    return e.findtext(f"{{{NS}}}{field}", default="")


def name(value):
    require(isinstance(value, str) and "." in value and len(value) <= 253, "invalid fixture DNS name")
    return value.lower().rstrip(".") + "."


def rec(host=NAME, typ="A", ttl=151, values=(A0,), ident=None, weight=None, alias=None, health=None):
    return dict(host=name(host), typ=typ, ttl=ttl, values=tuple(sorted(values)),
                ident=ident, weight=weight, alias=alias, health=health)


def identity(r):
    return r["host"], r["typ"], r["ident"]


def order(host, typ, ident=None):
    # This bounded fixture uses conventional LDH names; no DNS escape-order emulation.
    return ".".join(reversed(host.rstrip(".").split("."))) + ".", TYPES.get(typ, 0), ident or ""


def encode_record(r):
    out = [x("Name",r["host"]), x("Type",r["typ"])]
    if r["ident"] is not None:
        out.extend([x("SetIdentifier",r["ident"]),x("Weight",str(r["weight"]))])
    if r["alias"]:
        z, target, evaluate = r["alias"]
        out.append(x("AliasTarget",x("HostedZoneId",z),x("DNSName",target),x("EvaluateTargetHealth",evaluate)))
    else:
        out += [x("TTL",str(r["ttl"])),x("ResourceRecords",*(x("ResourceRecord",x("Value",v)) for v in r["values"]))]
    if r["health"]:
        out.append(x("HealthCheckId",r["health"]))
    return x("ResourceRecordSet",*out)


def decode_record(el):
    seq = tags(el)
    routing = ["SetIdentifier","Weight"] if "SetIdentifier" in seq else []
    body = ["AliasTarget"] if "AliasTarget" in seq else ["TTL","ResourceRecords"]
    tail = ["HealthCheckId"] if "HealthCheckId" in seq else []
    require(seq == ["Name","Type"] + routing + body + tail, "RRset XML element sequence or shape")
    host, typ = name(text(el,"Name")), text(el,"Type")
    require(typ in TYPES, "unsupported fixture RRset type")
    health = text(el,"HealthCheckId") if tail else None
    ident = text(el,"SetIdentifier") if routing else None
    weight = int(text(el,"Weight")) if routing else None
    require(not routing or (1 <= len(ident) <= 128 and 0 <= weight <= 255), "invalid weighted shape")
    if body == ["AliasTarget"]:
        a = el.find(f"{{{NS}}}AliasTarget")
        require(tags(a) == ["HostedZoneId","DNSName","EvaluateTargetHealth"], "invalid AliasTarget shape")
        z,target,evaluate = text(a,"HostedZoneId"),name(text(a,"DNSName")),text(a,"EvaluateTargetHealth")
        require(z and evaluate in ("true","false"), "invalid AliasTarget values")
        return rec(host,typ,None,(),ident,weight,(z,target,evaluate),health)
    ttl = int(text(el,"TTL"))
    rr = el.find(f"{{{NS}}}ResourceRecords")
    require(ttl >= 0 and len(rr) > 0 and all(t == "ResourceRecord" for t in tags(rr)) and
            all(tags(child)==["Value"] for child in rr), "invalid TTL/RDATA shape")
    values = [text(child,"Value") for child in rr]
    require(len(set(values))==len(values), "duplicate RDATA")
    if typ in ("A","AAAA"):
        family = 4 if typ == "A" else 6
        require(all(ipaddress.ip_address(v).version == family for v in values), "RDATA family mismatch")
    if typ == "CNAME":
        require(len(values)==1,"CNAME requires one value")
        values=[name(values[0])]
    return rec(host,typ,ttl,values,ident,weight,None,health)


class Zone:
    def __init__(self, case):
        self.case = case
        self.lock = Lock()
        self.logs = []
        self.writes = 0
        self.raced = False
        initial = [rec(typ="AAAA",ttl=319,values=(V6,)),
                   rec(host="z-origin.fixture.example.",ttl=251,values=("198.51.100.20",))]
        if case == "cname-missing":
            initial = [r for r in initial if r["host"] != NAME]
        if case in ("simple","late-edit"):
            initial += [rec()]
        elif case == "weighted":
            initial += [rec(ident=f"node + {i:03}",weight=1) for i in range(301)]
        elif case == "alias":
            initial += [rec(ttl=None,values=(),alias=(ZONE,"upstream.fixture.example.","true"))]
        elif case == "multivalue":
            initial += [rec(values=(A0,"192.0.2.82"))]
        self.rows = {identity(r):r for r in initial}

    def snapshot(self):
        return {"rows":list(self.rows.values()),"requests":self.logs,"writes":self.writes,"raced":self.raced}

    def list(self, query, log):
        fields = parse_qs(query, keep_blank_values=True, strict_parsing=True)
        require(set(fields) <= {"name","type","identifier","maxitems"} and all(len(a)==1 for a in fields.values()),
                "bad ListResourceRecordSets query parameters")
        f = {k:v[0] for k,v in fields.items()}
        log["query"] = f
        limit = int(f.get("maxitems",300))
        require(1 <= limit <= 300,"invalid maxitems")
        host, typ, ident = f.get("name"), f.get("type"), f.get("identifier")
        require(not typ or (host and typ in TYPES),"type needs name")
        require(not ident or (typ and host and 1 <= len(ident) <= 128),"identifier needs same name/type")
        start = order(name(host),typ,ident) if host else None
        selected = [r for r in sorted(self.rows.values(), key=lambda r:order(*identity(r)))
                    if start is None or order(*identity(r)) >= start]
        page = [x("ResourceRecordSets",*(encode_record(r) for r in selected[:limit])),
                x("IsTruncated","true" if len(selected)>limit else "false"), x("MaxItems",str(limit))]
        if len(selected)>limit:
            nxt = selected[limit]
            page += [x("NextRecordName",nxt["host"]),x("NextRecordType",nxt["typ"])]
            if nxt["ident"] is not None:
                page.append(x("NextRecordIdentifier",nxt["ident"]))
        return x("ListResourceRecordSetsResponse",*page)

    def apply(self, data, log):
        root = E.fromstring(data)
        require(root.tag==f"{{{NS}}}ChangeResourceRecordSetsRequest" and tags(root)==["ChangeBatch"],
                "invalid ChangeResourceRecordSets envelope")
        batch = root[0]
        require(tags(batch) in (["Changes"],["Comment","Changes"]),"bad ChangeBatch")
        changes=batch[-1]
        require(len(changes)>0 and all(t=="Change" for t in tags(changes)),"empty/invalid change list")
        updates=[]
        for el in changes:
            require(tags(el)==["Action","ResourceRecordSet"],"invalid change order")
            action=text(el,"Action")
            require(action in ("CREATE","DELETE","UPSERT"),"invalid change action")
            rr=decode_record(el[1])
            updates.append((action,rr))
        log["changes"]=updates
        if not self.raced and self.case in ("late-create","late-edit"):
            r=rec(ttl=222,values=(DRIFT,))
            self.rows[identity(r)]=r
            self.raced=True
        next_rows=deepcopy(self.rows)
        deleted=set()
        for action,r in updates:
            key=identity(r)
            old=next_rows.get(key)
            if action=="DELETE":
                require(key not in deleted and old==r,"old RRset differs or repeated DELETE","InvalidChangeBatch")
                deleted.add(key)
                del next_rows[key]
                continue
            require(action!="CREATE" or old is None,"CREATE collision","InvalidChangeBatch")
            require(all(v["host"]!=r["host"] or v["typ"]!=r["typ"] or bool(v["ident"])==bool(r["ident"])
                        for v in next_rows.values()),"cannot mix simple and weighted RRset","InvalidChangeBatch")
            next_rows[key]=r
        self.rows=next_rows
        self.writes+=1
        return x("ChangeResourceRecordSetsResponse",x("ChangeInfo",x("Id",f"/change/C123FIXTURE{self.writes}"),
                 x("Status","PENDING"),x("SubmittedAt","2026-01-01T00:00:00Z")))


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def send(self, status, data, content_type):
        self.send_response(status)
        self.send_header("Content-Type",content_type)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("X-Amz-Request-Id","fixture-route53-request")
        self.end_headers()
        self.wfile.write(data)

    def dispatch(self):
        zone=self.server.zone
        with zone.lock:
            u=urlsplit(self.path)
            if self.command=="GET" and u.path=="/__fixture_state":
                return self.send(200,json.dumps(zone.snapshot()).encode(),"application/json")
            item={"method":self.command,"path":u.path}
            zone.logs.append(item)
            try:
                if u.path.rstrip("/")!=ROOT:
                    raise Reject("unknown fixture hosted zone", "NoSuchHostedZone", 404)
                if self.command=="GET":
                    reply=zone.list(u.query,item)
                else:
                    size=int(self.headers.get("Content-Length","0"))
                    require(not u.query and 0<size<=65536,"invalid write body size/query")
                    reply=zone.apply(self.rfile.read(size),item)
                status=200
            except (ValueError, E.ParseError) as error:
                item["error"]="InvalidInput"
                status=400
                reply=x("ErrorResponse",x("Error",x("Type","Sender"),x("Code","InvalidInput"),
                        x("Message",str(error))),x("RequestId","fixture-route53-request"))
            except Reject as error:
                item["error"]=error.code
                status=error.status
                reply=x("ErrorResponse",x("Error",x("Type","Sender"),x("Code",error.code),
                        x("Message",str(error))),x("RequestId","fixture-route53-request"))
            self.send(status,E.tostring(reply,encoding="utf-8",xml_declaration=True),"text/xml")

    do_GET=dispatch
    do_POST=dispatch


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("case",choices=CASES)
    args=parser.parse_args()
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    server.zone=Zone(args.case)
    print(server.server_port,flush=True)
    server.serve_forever()
