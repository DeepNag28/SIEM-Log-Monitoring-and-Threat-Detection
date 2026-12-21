"""Collect live disk utilization and optional local Suricata events."""
import hashlib
import os
from pathlib import Path
import shutil
import socket
import threading
import time
import uuid
from collector import pump
from engine import db, audit, ingest

def volume():
    return Path(os.getenv("DB","northstar.db")).resolve().parent

def measure():
    usage=shutil.disk_usage(volume())
    event=dict(id=str(uuid.uuid4()),host=socket.gethostname(),kind="disk_used_pct",
               source="system",value=usage.used*100//usage.total,free_bytes=usage.free,total_bytes=usage.total)
    ingest(event,"local-monitor")
    return event

def read_eve(path):
    key=hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:20]
    state=volume()/("sensor-"+key+".cursor")
    return pump(path,state,"suricata",socket.gethostname(),lambda data:ingest(data,"local-sensor"))

def watch(fn,seconds):
    failed=False
    while True:
        try:
            count=fn()
            if failed:
                with db() as c:
                    audit(c,"local-monitor","collection resumed")
            failed=False
            time.sleep(.1 if count==1000 else seconds)
        except Exception as exc:
            if not failed:
                message=f"Collection paused: {type(exc).__name__}. Inspect input and storage. Retrying in 30 seconds."
                print(message,flush=True)
                try:
                    with db() as c:
                        audit(c,"local-monitor",message)
                except Exception:
                    pass
            failed=True
            time.sleep(30)

def start_monitor(path=None):
    threading.Thread(target=watch,args=(measure,60),daemon=True).start()
    if path:
        threading.Thread(target=watch,args=(lambda:read_eve(path),2),daemon=True).start()
