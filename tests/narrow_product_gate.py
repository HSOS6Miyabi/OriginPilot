#!/usr/bin/env python3
"""Compare real native Rust ABBA/BAAB samples; no production inference."""
import json,math,sys
from pathlib import Path
ORDER=["base","narrow","narrow","base","narrow","base","base","narrow"]
def p95(xs):
    assert xs
    return sorted(xs)[math.ceil(len(xs)*0.95)-1]
def summary(receipts):
    assert [r["arm"] for r in receipts]==ORDER
    assert all(r["version"]==(9 if r["arm"]=="base" else 10) for r in receipts)
    assert len({tuple(r["digest"]) for r in receipts})==1
    assert len({r["api_digest"] for r in receipts})==1
    assert len({tuple(r["counts"]) for r in receipts})==1
    result={}
    for arm in ["base","narrow"]:
        rows=[r for r in receipts if r["arm"]==arm]
        assert all(len(r["write_ms"])==768 and len(r["cold_ms"])==8 and all(len(r["read_ms"][x])==64 for x in ("report","public")) for r in rows)
        result[arm]={"write_p95_ms":p95([x for r in rows for x in r["write_ms"]]),
                     "cold_p95_ms":p95([x for r in rows for x in r["cold_ms"]]),
                     "report_p95_ms":p95([x for r in rows for x in r["read_ms"]["report"]]),
                     "public_p95_ms":p95([x for r in rows for x in r["read_ms"]["public"]]),
                     "check_wal_bytes":sum(r["pgstat"]["checks"][1] for r in rows),
                     "total_storage_bytes":sum(r["final_sizes"][3] for r in rows),
                     "all_statement_wal_bytes":sum(v[1] for r in rows for v in r["pgstat"].values())}
    checks={k:result["narrow"][k]<=v for k,v in result["base"].items()}
    checks["total_storage_bytes"]=result["narrow"]["total_storage_bytes"]<result["base"]["total_storage_bytes"]
    return {"arms":result,"non_increase_observed":checks,"all_equal_digest":True,
            "gate":all(checks.values()),"scope":"isolated native Rust SQL workload only"}
if __name__=="__main__":
    lines=Path(sys.argv[1]).read_text().splitlines()
    receipts=[json.loads(l.split("SCALAR_PRODUCT_RECEIPT ",1)[1]) for l in lines if "SCALAR_PRODUCT_RECEIPT " in l]
    report=summary(receipts);print(json.dumps(report),flush=True)
    if not report["gate"]:raise SystemExit("observed performance/resource regression; hold product candidate")
