"""Local identity, response and recovery operations."""
import argparse
import hashlib
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from engine import audit, db, init, CASE_SQL

ROLES = ("analyst", "viewer", "collector", "metrics", "admin")

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def bootstrap():
    """Only seed an empty database, never reactivate revoked accounts."""
    config=os.getenv("INITIAL_IDENTITIES")
    if not config:
        return
    with db() as c:
        c.execute("begin immediate")
        if c.execute("select 1 from identities limit 1").fetchone():
            return
        import json
        for item in json.loads(config):
            name,role,key=item["name"],item["role"],item["hash"]
            if role not in ROLES or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{1,62}",name) or name.lower() in (*ROLES,"demo","worker","engine","operator","unknown","kafka") or not re.fullmatch("[0-9a-f]{64}",key):
                raise ValueError("Invalid initial identity")
            c.execute("insert into identities values(?,?,?,?,0)",(name,role,key,time.time()+30*86400))
            audit(c,"operator",f"bootstrap {name} {role}")
        if not c.execute("select 1 from identities where role='admin'").fetchone():
            raise ValueError("Initial administrator required")

def issue(name, role, days=30):
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{1,62}", name) or name.lower() in (*ROLES,"engine","demo","worker","unknown","kafka","operator"):
        raise ValueError("Use a distinct identity, 2–63 characters")
    if role not in ROLES or not 1 <= days <= 365:
        raise ValueError("Invalid role or validity period")
    token=secrets.token_urlsafe(32)
    with db() as c:
        c.execute("insert into identities(name,role,token_hash,expires) values(?,?,?,?)",
                  (name,role,digest(token),time.time()+days*86400))
        audit(c,"operator",f"issued {name} {role}")
    return token

def revoke(name):
    with db() as c:
        if not c.execute("update identities set disabled=1 where name=? and disabled=0",(name,)).rowcount:
            raise ValueError("No active identity")
        audit(c,"operator","revoked "+name)

class Conflict(Exception):
    pass

def update_case(c,cid,actor,data):
    c.execute("begin immediate")
    case=c.execute(CASE_SQL+" where c.id=?",(cid,)).fetchone()
    if not case:
        raise LookupError
    if type(data.get("revision")) is not int or data["revision"]!=case["revision"]:
        raise Conflict
    action=data.get("action")
    note=data.get("note","")
    if type(note)!=str or len(note)>2000:
        raise ValueError
    note.encode()
    note=note.strip()
    if action not in ("claim","note","resolve","reopen") or (not note and action!="claim"):
        raise ValueError
    closed,ack,owner,verdict=map(case.__getitem__,("closed","ack","owner","verdict"))
    now=time.time()
    if (closed is not None)!=(action=="reopen"):
        raise Conflict
    if action=="claim":
        owner,ack=actor,ack or now
    elif action=="resolve":
        verdict=data.get("verdict")
        if verdict not in ("confirmed","false_positive","benign"):
            raise ValueError
        closed,ack,owner=now,ack or now,owner or actor
    elif action=="reopen":
        closed,verdict=None,None
    c.execute("update cases set closed=? where id=?",(closed,cid))
    c.execute("insert or replace into assignments values(?,?,?,?,?)",(cid,owner,ack,verdict,case["revision"]+1))
    c.execute("insert into timeline values(null,?,?,?,?,?)",(cid,now,actor,action+(" "+verdict if verdict else ""),note))
    audit(c,actor,f"{action} case {cid}")
    return dict(c.execute(CASE_SQL+" where c.id=?",(cid,)).fetchone())

def backup(filename):
    path=Path(filename)
    with path.open("xb"):
        pass
    try:
        with db() as c:
            dest=sqlite3.connect(path)
            try:
                c.backup(dest)
                if dest.execute("pragma integrity_check").fetchone()[0]!="ok":
                    raise RuntimeError("Backup failed integrity check")
            finally:
                dest.close()
            audit(c,"operator","verified backup")
    except Exception:
        path.unlink(missing_ok=True)
        raise

def expire(days,apply=False):
    if days<1:
        raise ValueError
    with db() as c:
        c.execute("begin immediate")
        where="t<? and not exists(select 1 from evidence_links where event_id=events.id)"
        args=(time.time()-days*86400,)
        count=c.execute("select count(*) from events where "+where,args).fetchone()[0]
        if apply:
            c.execute("delete from events where "+where,args)
            audit(c,"operator",f"expired {count} events")
        return count

if __name__=="__main__":
    p=argparse.ArgumentParser()
    commands=p.add_subparsers(dest="cmd",required=True)
    add=commands.add_parser("issue")
    add.add_argument("name")
    add.add_argument("role",choices=ROLES)
    add.add_argument("--days",type=int,default=30)
    commands.add_parser("revoke").add_argument("name")
    commands.add_parser("backup").add_argument("filename")
    clean=commands.add_parser("expire")
    clean.add_argument("days",type=int)
    clean.add_argument("--apply",action="store_true")
    a=p.parse_args()
    init()
    if a.cmd=="issue":
        print(issue(a.name,a.role,a.days))
    elif a.cmd=="revoke":
        revoke(a.name)
    elif a.cmd=="backup":
        backup(a.filename)
        print("Verified backup")
    else:
        print(expire(a.days,a.apply),"removed" if a.apply else "eligible (preview)")
