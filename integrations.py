import json, time, threading, os, hashlib, logging
from urllib import request, parse
from engine import db, audit, ingest

class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def deliver(target,p):
    env=os.environ
    url=env[target]
    headers={"Content-Type":"application/json"}
    method="POST"
    if target=="HEC":
        headers["Authorization"]="Splunk "+env["HEC_TOKEN"]
        p={"event":p,"sourcetype":"northstar:json","time":p["received"]}
    elif target=="SEARCH":
        headers["Authorization"]="Basic "+env["SEARCH_BASIC"]
        url=url.rstrip("/")+"/_doc/"+hashlib.sha256(p["event"]["id"].encode()).hexdigest()
        method="PUT"
    elif target=="SOAR":
        with db() as c:
            active=c.execute("select 1 from cases where id=? and closed is null",(p["case_id"],)).fetchone()
        if not active:
            p["action"]="review"
        headers["ph-auth-token"]=env["SOAR_TOKEN"]
        if p["action"]!="review" and (env.get("AUTO_BLOCK")!="yes" or p["entity"][3:] not in env.get("APPROVED_IPS","").split(",") or not 0<=time.time()-p["created"]<=300):
            p["action"]="review"
        p={"name":p["title"],"label":"northstar","severity":"high","source_data_identifier":"northstar-"+str(p["case_id"]),"data":p}
    elif target=="ABUSE_KEY":
        headers["Key"]=url
        url="https://api.abuseipdb.com/api/v2/check?"+parse.urlencode({"ipAddress":p["ip"],"maxAgeInDays":30})
        method="GET"
    if parse.urlsplit(url).scheme!="https":
        raise ValueError
    req=request.Request(url,None if method=="GET" else json.dumps(p).encode(),headers,method=method)
    with request.build_opener(NoRedirect).open(req,timeout=6) as response:
        if target=="HEC" and json.load(response)["code"]!=0:
            raise ValueError
        if target=="ABUSE_KEY":
            score=int(json.load(response)["data"]["abuseConfidenceScore"])
            with db() as c:
                audit(c,"AbuseIPDB",f"case {p['case']} score {score}")

def dispatch():
    with db() as c:
        row=c.execute("select * from queue where due<=? order by id limit 1",(time.time(),)).fetchone()
    if not row:
        return False
    try:
        deliver(row["target"],json.loads(row["payload"]))
    except Exception as exc:
        with db() as c:
            if row["tries"]>=7:
                c.execute("insert into dead(target,payload,failed,reason) values(?,?,?,?)",(row["target"],row["payload"],time.time(),type(exc).__name__))
                c.execute("delete from queue where id=?",(row["id"],))
                audit(c,"worker",f"delivery exhausted {row['id']}")
                return True
            audit(c,"worker",f"{row['target']} retry {row['id']} {type(exc).__name__}")
            c.execute("update queue set tries=tries+1,due=? where id=?",(time.time()+min(900,2**min(row["tries"],10)),row["id"]))
    else:
        with db() as c:
            audit(c,"worker",f"sent {row['target']} {row['id']}")
            c.execute("delete from queue where id=?",(row["id"],))
    return True

def worker():
    while True:
        if not dispatch():
            time.sleep(1)

def stream():
    from kafka import KafkaConsumer
    consumer=KafkaConsumer(os.getenv("TOPIC","northstar"),bootstrap_servers=os.environ["KAFKA"].split(","),
        group_id="northstar",auto_offset_reset="earliest",enable_auto_commit=False,
        security_protocol=os.getenv("KAFKA_PROTOCOL","SSL"))
    for msg in consumer:
        try:
            if len(msg.value)>65536:
                raise ValueError
            ingest(json.loads(msg.value.decode()),"kafka")
        except (ValueError,RecursionError):
            with db() as c:
                audit(c,"kafka",f"rejected partition {msg.partition} offset {msg.offset}")
        consumer.commit()

def supervise(fn):
    while True:
        try:
            fn()
        except Exception as exc:
            logging.warning("%s restarting after %s",fn.__name__,type(exc).__name__)
        time.sleep(5)

def start():
    for fn in [worker]+([stream] if os.getenv("KAFKA") else []):
        threading.Thread(target=supervise,args=(fn,),daemon=True).start()
