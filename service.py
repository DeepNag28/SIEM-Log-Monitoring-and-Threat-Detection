import json
import logging
import os
import sqlite3
import threading
import time
from collections import deque
from functools import wraps

from flask import Flask, request, g, send_from_directory, Response
from engine import db, audit, summary, ingest, report, CASE_SQL
from operations import update_case, Conflict, digest
import assistant_api

app=Flask(__name__,static_folder=None)
app.config.update(MAX_CONTENT_LENGTH=65536)
limits={}
lock=threading.Lock()

def limited(key,quota):
    now=time.monotonic()
    with lock:
        bucket=limits.setdefault(key,deque())
        while bucket and bucket[0]<now-60:
            bucket.popleft()
        if len(bucket)>=quota:
            return True
        bucket.append(now)
        return False

def access(*roles):
    def wrap(fn):
        @wraps(fn)
        def run(*args,**kwargs):
            auth=request.headers.get("Authorization","")
            if limited(("all",),6000):
                return {"error":"Server request budget reached"},429
            with db() as c:
                row=None
                if auth.startswith("Bearer ") and 25<len(auth)<256:
                    row=c.execute("select name,role from identities where token_hash=? and disabled=0 and expires>?",(digest(auth[7:]),time.time())).fetchone()
                if not row or row["role"] not in roles:
                    if not limited(("denials",),120):
                        audit(c,row["name"] if row else "unknown","denied "+request.endpoint)
                    return {"error":"Access denied"},403
                g.actor,g.role=row
                if request.endpoint=="ask" and limited(("ai",g.actor),10):
                    return {"error":"Ten questions per minute allowed"},429
                if request.method=="GET" and request.endpoint not in ("metrics","overview"):
                    audit(c,g.actor,request.path)
            return fn(*args,**kwargs)
        return run
    return wrap

@app.after_request
def headers(response):
    response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
        "Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'"})
    return response

@app.errorhandler(ValueError)
@app.errorhandler(OverflowError)
@app.errorhandler(RecursionError)
def invalid(_):
    return {"error":"Invalid request or conflicting event ID"},400

@app.errorhandler(Conflict)
def conflict(_):
    return {"error":"Case changed. Refresh before saving."},409

@app.errorhandler(LookupError)
def missing(_):
    return {"error":"Record unavailable"},404

@app.errorhandler(sqlite3.Error)
def unavailable(exc):
    logging.error("Storage error %s",type(exc).__name__)
    return {"error":"Storage temporarily unavailable"},503

def body():
    data=request.get_json()
    if not isinstance(data,dict):
        raise ValueError
    return data

def page():
    offset=int(request.args.get("offset",0))
    if not 0<=offset<=10_000_000:
        raise ValueError
    return offset

@app.get("/")
def index():
    return send_from_directory(app.root_path,"index.html")

@app.get("/ui/<name>")
def asset(name):
    if name not in ("ui.js","style.css"):
        return {},404
    return send_from_directory(app.root_path,name)

@app.get("/health")
def health():
    return {"ok":True}

@app.get("/ready")
def ready():
    with db() as c:
        c.execute("select id from events limit 1")
    return {"ready":True}

@app.post("/events")
@access("collector")
def events():
    return ingest(body(),g.actor)

@app.post("/batch")
@access("collector")
def batch():
    items=body().get("events")
    if not isinstance(items,list) or not 1<=len(items)<=100:
        raise ValueError
    results=[]
    for i,e in enumerate(items):
        try:
            results.append(ingest(e,g.actor))
        except (ValueError,OverflowError,RecursionError):
            results.append({"error":"Invalid record","index":i})
    return {"results":results}

@app.get("/metrics")
@access("metrics")
def metrics():
    with db() as c:
        stats=summary(c)
        disk=c.execute("select n,t from events where source='system' and kind='disk_used_pct' order by t desc limit 1").fetchone()
        if disk:
            stats["disk_used_pct"]=disk["n"]
            stats["disk_age_seconds"]=int(time.time()-disk["t"])
        stats["dead"]=c.execute("select count(*) from dead").fetchone()[0]
    return Response("".join(f"northstar_{k} {v}\n" for k,v in stats.items()),content_type="text/plain; version=0.0.4")

@app.get("/overview")
@access("analyst","admin","viewer")
def overview():
    with db() as c:
        c.execute("begin")
        stats=summary(c)
        disk=c.execute("select n,t from events where source='system' and kind='disk_used_pct' order by t desc limit 1").fetchone()
        if disk:
            stats["disk"]=str(disk["n"])+"%" if time.time()-disk["t"]<180 else "Stale"
        stats["failed"]=c.execute("select count(*) from dead").fetchone()[0]
        stats["critical"]=c.execute("select count(*) from cases where closed is null and severity='critical'").fetchone()[0]
        stats["mttr"]=c.execute("select round(avg(closed-t)/60,1) from cases where closed is not null").fetchone()[0]
        filters={"open":"c.closed is null","closed":"c.closed is not null","critical":"c.severity='critical' and c.closed is null","all":"1"}
        state=filters.get(request.args.get("state","all"))
        if not state:
            raise ValueError
        term=request.args.get("q","").strip().lower()[:128]
        cases=[dict(r) for r in c.execute(CASE_SQL+" where "+state+""" and instr(lower(c.title||' '||c.entity||' '||c.id||' '||coalesce(a.owner,'')),?)>0
            order by c.closed is null desc,c.severity='critical' desc,c.id desc limit 51 offset ?""",(term,page()))]
        counts=[dict(r) for r in c.execute("select source,count(*) hits,max(t) last from events group by source order by hits desc limit 8")]
        return dict(actor=g.actor,role=g.role,external=assistant_api.enabled(),stats=stats,
                    cases=cases[:50],more=len(cases)>50,sources=counts)

@app.get("/search")
@access("analyst","admin")
def search():
    term=request.args.get("q","").lower().strip()[:128]
    with db() as c:
        rows=[dict(r) for r in c.execute("""select id,t,source,host,ip,kind,n from events
            where instr(lower(id||' '||source||' '||host||' '||ip||' '||kind),?)>0
            order by t desc,id limit 51 offset ?""",(term,page()))]
    return dict(events=rows[:50],more=len(rows)>50)

@app.get("/report/<int:cid>")
@access("analyst","admin")
def detail(cid):
    with db() as c:
        c.execute("begin")
        return report(c,cid,page())

@app.post("/cases/<int:cid>")
@access("analyst","admin")
def change(cid):
    with db() as c:
        return update_case(c,cid,g.actor,body())

@app.post("/ask/<int:cid>")
@access("analyst","admin")
def ask(cid):
    data=body()
    with db() as c:
        case=report(c,cid)
        mode="external" if data.get("external") is True else "local"
        audit(c,g.actor,f"{mode} guidance requested for {cid}")
    try:
        return assistant_api.answer(case,data)
    except PermissionError:
        return {"error":"External assistant disabled"},403
    except ConnectionError:
        return {"error":"Model unavailable. Use local guidance."},502

@app.get("/audit")
@access("analyst","admin")
def activity():
    with db() as c:
        return {"entries":[dict(r) for r in c.execute("select rowid as id,* from audit order by rowid desc limit 200")]}

@app.get("/deliveries")
@access("admin")
def deliveries():
    with db() as c:
        return dict(failed=[dict(r) for r in c.execute("select id,target,failed,reason from dead order by id desc limit 100")],
                    pending=[dict(r) for r in c.execute("select target,count(*) count,max(tries) retries from queue group by target")])

@app.post("/retry/<int:job>")
@access("admin")
def retry(job):
    with db() as c:
        c.execute("begin immediate")
        row=c.execute("select target,payload from dead where id=?",(job,)).fetchone()
        if not row:
            raise LookupError
        target,payload=row
        if target=="SOAR":
            payload=json.dumps({**json.loads(payload),"action":"review"})
        c.execute("insert into queue(target,payload) values(?,?)",(target,payload))
        c.execute("delete from dead where id=?",(job,))
        audit(c,g.actor,f"requeued {job}")
    return {"queued":True}
