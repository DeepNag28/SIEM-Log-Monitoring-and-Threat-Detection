import os, sqlite3, json, time, ipaddress, hashlib, statistics
from contextlib import contextmanager

RULES = {
    "disk_used_pct": ("Storage capacity warning", "", 90),
    "ids_alert": ("IDS alert", "", 1),
    "encrypt": ("Possible ransomware", "T1486", 50),
    "failure": ("Repeated login failures", "T1110", 5),
    "grant_admin": ("Privileged role granted", "T1098", 1),
    "api_denied": ("API denial spike", "", 10),
    "traffic": ("Outbound traffic spike", "", 100_000_000),
}

@contextmanager
def db():
    c = sqlite3.connect(os.getenv("DB","northstar.db"),timeout=10)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()

def init():
    with db() as c:
        c.executescript("""
        pragma journal_mode=WAL;
        create table if not exists events(id text primary key,t real,source text,host text,ip text,kind text,n integer,body text,digest text);
        create index if not exists recent on events(t);
        create index if not exists baseline on events(host,kind,t);
        create table if not exists cases(id integer primary key,t real,title text,tech text,entity text,severity text,ids text,closed real);
        create table if not exists audit(t real,actor text,action text);
        create table if not exists queue(id integer primary key,target text,payload text,tries integer default 0,due real default 0);
        create index if not exists by_ip on events(ip,t);
        create index if not exists recent_cases on cases(entity,title,t);
        create index if not exists due_time on queue(due);
        create table if not exists timeline(id integer primary key,cid integer,t real,actor text,action text,note text);
        create index if not exists case_history on timeline(cid,id);
        create table if not exists assignments(cid integer primary key,owner text,ack real,verdict text,revision integer);
        create table if not exists identities(name text primary key,role text,token_hash text unique,expires real,disabled integer default 0);
        create table if not exists evidence_links(cid integer,event_id text,primary key(cid,event_id));
        create index if not exists protected on evidence_links(event_id);
        create table if not exists dead(id integer primary key,target text,payload text,failed real,reason text);
        """)
        if c.execute("pragma user_version").fetchone()[0]==0:
            c.execute("insert or ignore into evidence_links select cases.id,j.value from cases,json_each(cases.ids) j")
            c.execute("pragma user_version=1")

def audit(c,actor,action):
    c.execute("insert into audit values(?,?,?)",(time.time(),actor,action))

def learn(values,x):
    # Robust one-dimensional novelty detector.
    if len(values)<20:
        return False
    median=statistics.median(values)
    mad=statistics.median(abs(v-median) for v in values)
    # Five-nearest-neighbour novelty score suppresses recurring high-volume modes.
    scale=max(1,1.4826*mad,median*.1)
    distance=sorted(abs(x-v) for v in values)[4]
    return x > median + 5*scale and distance > 2*scale

def ingest(e,actor="collector"):
    from normalize import normalize
    e=normalize(e)
    if type(e)!=dict or any(type(e.get(k))!=str or not 0<len(e[k])<=128 for k in ("id","source","host","kind")):
        raise ValueError
    raw=json.dumps(e,sort_keys=True,allow_nan=False)
    for field in ("id","source","host","kind"):
        e[field].encode()
    if len(raw)>64000 or any(not e[k].isprintable() or not e[k].strip() for k in ("id","source","host","kind")):
        raise ValueError
    ip=str(ipaddress.ip_address(e["ip"])) if "ip" in e and type(e["ip"])==str else ""
    if "ip" in e and (not ip or "%" in ip):
        raise ValueError
    i,s,h,k,n=e["id"],e["source"],e["host"],e["kind"],e.get("value",1)
    if type(n)!=int or not 0<=n<2**63 or (n==0 and k in RULES and k not in ("traffic","disk_used_pct")) or (k=="disk_used_pct" and n>100):
        raise ValueError
    t=time.time()
    digest=hashlib.sha256(raw.encode()).hexdigest()
    with db() as c:
        if not c.execute("insert or ignore into events values(?,?,?,?,?,?,?,?,?)",(i,t,s,h,ip,k,n,raw,digest)).rowcount:
            if c.execute("select digest from events where id=?",(i,)).fetchone()[0]!=digest:
                raise ValueError
            return {"duplicate":True}
        audit(c,actor,"ingest "+i)
        alerts=[]
        def alert(title,tech,entity,ids,sev="high"):
            since=0 if k=="disk_used_pct" else t-300
            prior=c.execute("select id from cases where entity=? and title=? and t>? and closed is null order by id desc limit 1",(entity,title,since)).fetchone()
            if prior:
                c.execute("insert or ignore into evidence_links values(?,?)",(prior[0],i))
                return
            cid=c.execute("insert into cases values(null,?,?,?,?,?,?,null)",(t,title,tech,entity,sev,json.dumps(ids))).lastrowid
            c.executemany("insert or ignore into evidence_links values(?,?)",((cid,key) for key in ids))
            alerts.append(dict(created=t,case_id=cid,title=title,technique=tech,severity=sev,entity=entity))
            audit(c,"engine","opened "+str(cid))
        if k in RULES:
            title,tech,limit=RULES[k]
            entity="ip:"+ip if ip and k in ("failure","api_denied") else "host:"+h
            col="ip" if entity.startswith("ip:") else "host"
            rows=[{"id":i,"n":n}] if k in ("traffic","disk_used_pct") else c.execute(f"select id,n from events where kind=? and {col}=? and t>=? order by t desc,rowid desc limit ?",(k,entity.split(":",1)[1],t-300,limit)).fetchall()
            score=sum(r["n"] for r in rows) if k!="traffic" else n
            if score>=limit:
                alert(title,tech,entity,[r["id"] for r in rows],"critical" if k=="encrypt" else "high")
            elif k=="traffic":
                history=[r[0] for r in c.execute("select n from events where host=? and kind=? and id!=? order by t desc limit 120",(h,k,i))]
                if n>=10000 and learn(history,n):
                    alert("Unusual traffic volume","",entity,[i],"medium")
        if ip and k in RULES and k!="disk_used_pct":
            entity="ip:"+ip
            if c.execute("select 1 from cases where title='Cross-source activity' and entity=? and closed is null and t>?",(entity,t-300)).fetchone():
                alert("Cross-source activity","",entity,[i],"critical")
            else:
                rows=c.execute("select id,source,kind from events where ip=? and t>=? and kind in ('failure','grant_admin','api_denied','encrypt','traffic','ids_alert')",(ip,t-600)).fetchall()
                kinds={r["kind"] for r in rows}
                if len({r["source"] for r in rows})>=2 and len(kinds)>=2 and kinds & {"grant_admin","encrypt"}:
                    alert("Cross-source activity","",entity,[r["id"] for r in rows],"critical")
        def enqueue(target,payload):
            if os.getenv(target):
                c.execute("insert into queue(target,payload) values(?,?)",(target,json.dumps(payload)))
        payload=dict(event=e,alerts=alerts,received=t)
        enqueue("HEC",payload)
        enqueue("SEARCH",payload)
        for a in alerts:
            enqueue("SLACK",{"text":f"Northstar #{a['case_id']} | {a['severity']} | {a['title']}"})
            a["action"]="review"
            if ip and ipaddress.ip_address(ip).is_global:
                enqueue("ABUSE_KEY",dict(ip=ip,case=a["case_id"]))
                if a["title"]=="Cross-source activity" and os.getenv("AUTO_BLOCK")=="yes" and ip in os.getenv("APPROVED_IPS","").split(","):
                    a["action"]="request_temporary_block"
            enqueue("SOAR",a)
        return {"alerts":alerts}

def summary(c):
    total,hosts=c.execute("select count(*),count(distinct host) from events").fetchone()
    opened,late=c.execute("select count(*),count(case when t<? then 1 end) from cases where closed is null",(time.time()-3600,)).fetchone()
    return dict(events=total,hosts=hosts,open=opened,overdue=late,pending=c.execute("select count(*) from queue").fetchone()[0])

CASE_SQL="""select c.id,c.t,c.title,c.tech,c.entity,c.severity,c.closed,a.owner,a.ack,a.verdict,
            coalesce(a.revision,0) revision from cases c left join assignments a on c.id=a.cid"""

def report(c,i,offset=0):
    row=c.execute(CASE_SQL+" where c.id=?",(i,)).fetchone()
    if not row:
        raise ValueError
    evidence=[]
    for t,body,digest in c.execute("""select e.t,e.body,e.digest from evidence_links l join events e on e.id=l.event_id
        where cid=? order by e.t,e.id limit 100 offset ?""",(i,offset)):
        evidence.append(dict(received=t,event=json.loads(body),sha256=digest,verified=hashlib.sha256(body.encode()).hexdigest()==digest))
    total=c.execute("select count(*) from evidence_links where cid=?",(i,)).fetchone()[0]
    history=[dict(x) for x in c.execute("select t,actor,action,note from timeline where cid=? order by id desc limit 200",(i,))]
    return dict(incident=dict(row),evidence=evidence,total=total,timeline=history,offset=offset)
