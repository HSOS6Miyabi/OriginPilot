#!/usr/bin/env python3
"""One-time, offline import only. The service never invokes this program."""
import argparse
from pathlib import Path
import sqlite3
import sys

BUSINESS = {
    "op_sites": "id resource_key config secret runtime updated_at",
    "op_site_owners": "site_id username",
    "op_checks": "site_id origin_id ts ok eligible latency status_code detail",
    "op_events": "id site_id ts kind message from_origin to_origin request_id",
    "op_notification_outbox": "event_id queued_at kind payload",
}
SINGLETONS = {
    "op_settings": "id retention_days",
    "op_notification_settings": "id config secret last_sent last_error retry_at failures",
}
AUTH = {
    "op_auth_admin": ("installation", "id password_hash"),
    "op_auth_accounts": ("accounts", "username password_hash enabled"),
    "op_auth_retired_accounts": ("retired_accounts", "username"),
    "op_auth_settings": ("account_settings", "id registration_enabled"),
    "op_auth_sessions": ("auth_sessions", "id token_digest username expires_at"),
    "op_feature_settings": ("op_feature_settings", "id disabled"),
}
IDENTITY = {"op_auth_accounts": (2,), "op_auth_settings": (1,)}

class ImportRejected(Exception):
    pass

def require(value, reason):
    if not value:
        raise ImportRejected(reason)

def open_read(path):
    p = Path(path).resolve(strict=True)
    con = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True)
    con.execute("PRAGMA query_only=ON")
    con.execute("BEGIN")
    require(con.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite quick_check failed")
    return con

def count(cur, name):
    return cur.execute(f"SELECT count(*) FROM public.{name}").fetchone()[0]

def transfer(cur, source, old, new, columns, bool_indexes=(), json_type=None):
    names = ", ".join(columns.split())
    total = 0
    with cur.copy(f"COPY public.{new}({names}) FROM STDIN") as copy:
        for item in source.execute(f"SELECT {names} FROM {old}"):
            seq = list(item)
            if new == "op_checks":
                # Validate the legacy source exactly; the v7 target still uses
                # BIGINT, but the supported v10 scalar migration must not truncate.
                require(all(type(seq[i]) is int for i in (3, 4, 5, 6))
                        and seq[3] in (0, 1) and seq[4] in (0, 1)
                        and 0 <= seq[5] <= 2147483647 and 0 <= seq[6] <= 999,
                        "invalid persisted probe scalar; import rejected without coercion")
            for index in bool_indexes:
                require(type(seq[index]) is int and seq[index] in (0, 1), "invalid persisted Boolean")
                seq[index] = bool(seq[index])
            if json_type:
                import json
                data = json.loads(seq[1])
                require(isinstance(data, list), "invalid feature settings")
                seq[1] = json_type(data)
            copy.write_row(tuple(seq))
            total += 1
    require(count(cur, new) == total, "count mismatch: " + new)
    return total

def execute(source, monitor, cur, auth_sql, json_type):
    cur.execute("SET LOCAL search_path = public, pg_catalog")
    require(cur.execute("SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='timescaledb')").fetchone()[0],
            "target must be an existing TimescaleDB database")
    cur.execute("SELECT pg_advisory_xact_lock(418027310214)")
    require(cur.execute("SELECT EXISTS(SELECT 1 FROM timescaledb_information.dimensions "
                        "WHERE hypertable_schema='public' AND hypertable_name='op_checks' "
                        "AND dimension_number=1 AND column_name='ts' AND integer_interval>0)").fetchone()[0],
            "prepare build.52 version 7 and its exact op_checks hypertable before import")
    require(cur.execute("SELECT version FROM public.op_schema_version WHERE id=1 FOR UPDATE").fetchone() == (7,),
            "version 7 target required; never merge into an already migrated instance")
    require(cur.execute("SELECT to_regclass('public.op_auth_admin') IS NULL").fetchone()[0],
            "existing target auth state; refusing to overwrite")
    mode=source.execute("SELECT db_kind FROM installation WHERE id=1").fetchone()
    require(mode == (("sqlite" if monitor else "postgresql"),), "installation source mode disagrees with import mode")
    cur.execute("LOCK TABLE public.op_sites, public.op_site_owners, public.op_checks, public.op_events, "
                "public.op_settings, public.op_notification_settings, public.op_notification_outbox IN ACCESS EXCLUSIVE MODE")
    totals={}
    if monitor:
        require(monitor.execute("SELECT version FROM op_schema_version WHERE id=1").fetchone() == (7,),
                "version 7 source required; finish supported upgrade first")
        for name in BUSINESS:
            require(count(cur,name)==0,"target business rows already exist: "+name)
        require(cur.execute("SELECT retention_days FROM public.op_settings WHERE id=1").fetchone() == (30,),
                "target retention is not the fresh default")
        require(cur.execute("SELECT config,secret,last_sent,last_error,retry_at,failures "
                            "FROM public.op_notification_settings WHERE id=1").fetchone() == ("{}", "",0,"",0,0),
                "target notification settings are not the fresh defaults")
        for name,cols in BUSINESS.items():
            totals[name]=transfer(cur,monitor,name,name,cols)
        for name,cols in SINGLETONS.items():
            cur.execute(f"DELETE FROM public.{name} WHERE id=1")
            totals[name]=transfer(cur,monitor,name,name,cols)
            require(totals[name]==1,"invalid singleton: "+name)
    require(cur.execute("SELECT NOT EXISTS (SELECT 1 FROM public.op_checks WHERE "
                        "ok IS NULL OR eligible IS NULL OR latency IS NULL OR status_code IS NULL "
                        "OR ok NOT IN (0,1) OR eligible NOT IN (0,1) "
                        "OR latency NOT BETWEEN 0 AND 2147483647 OR status_code NOT BETWEEN 0 AND 999)").fetchone()[0],
            "invalid historical probe scalar; import rejected without coercion")
    for statement in auth_sql.split("-- op:statement"):
        if statement.strip():
            cur.execute(statement)
    for name in ("op_auth_settings","op_feature_settings"):
        cur.execute(f"DELETE FROM public.{name} WHERE id=1")
    for new,(old,cols) in AUTH.items():
        totals[new]=transfer(cur,source,old,new,cols,IDENTITY.get(new,()),
                             json_type if new=="op_feature_settings" else None)
    for singleton in ("op_auth_admin","op_auth_settings","op_feature_settings"):
        require(totals[singleton]==1,"missing identity/config singleton")
    require(cur.execute("SELECT NOT EXISTS (SELECT 1 FROM public.op_site_owners o "
                        "LEFT JOIN public.op_auth_accounts a ON a.username=o.username "
                        "WHERE o.username<>'admin' AND a.username IS NULL)").fetchone()[0],
            "unrecognized owner; wrong installation or incomplete export")
    cur.execute("SELECT pg_catalog.setval(pg_catalog.pg_get_serial_sequence('public.op_auth_sessions','id'), "
                "GREATEST(COALESCE(max(id),1), 1), COALESCE(max(id),0)>=1) FROM public.op_auth_sessions")
    cur.execute("UPDATE public.op_schema_version SET version=8 WHERE id=1")
    return totals

def main():
    parser=argparse.ArgumentParser(description="Offline OriginPilot SQLite installation migration")
    parser.add_argument("--installation", required=True, help="stopped source installation.sqlite")
    parser.add_argument("--monitor", help="stopped source monitor.sqlite; omit for existing TS business data")
    parser.add_argument("--database-url-file",required=True,help="protected target database URL file")
    parser.add_argument("--auth-schema",required=True,help="exact reviewed 008_auth_pg.sql")
    args=parser.parse_args()
    try:
        import psycopg
        from psycopg.types.json import Jsonb
        url_path=Path(args.database_url_file)
        if sys.platform != "win32":
            require(url_path.stat().st_mode & 0o077 == 0,"target config must not be group/world readable")
        url=url_path.read_text(encoding="utf-8").strip()
        require(url.startswith(("postgres://","postgresql://")),"invalid target database protocol")
        with open_read(args.installation) as src, psycopg.connect(url) as pg, pg.cursor() as cur:
            cur.execute("SET LOCAL lock_timeout='5s'")
            cur.execute("SET LOCAL statement_timeout='300s'")
            if args.monitor:
                with open_read(args.monitor) as monitor:
                    totals=execute(src,monitor,cur,Path(args.auth_schema).read_text(encoding="utf-8"),Jsonb)
            else:
                totals=execute(src,None,cur,Path(args.auth_schema).read_text(encoding="utf-8"),Jsonb)
        for name,count_value in totals.items():
            print(f"{name}: {count_value}")
    except ImportRejected as e:
        print(f"Import rejected; no changes committed: {e}",file=sys.stderr)
        return 1
    except Exception as e:
        # SQL/COPY exception details may contain credentials, so never print raw diagnostics.
        sqlstate=getattr(e,"sqlstate",None)
        print(f"Import failed; no changes committed: {type(e).__name__} ({sqlstate or 'no SQLSTATE'})",file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
