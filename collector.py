"""Forward a JSONL log or sshd text file, checkpointing only acknowledged records."""
import argparse
import hashlib
import json
import os
import time
import sys
from pathlib import Path
from urllib import request, parse
from urllib.error import HTTPError, URLError
from integrations import NoRedirect

def send(url,token,event):
    parsed=parse.urlsplit(url)
    if parsed.scheme!="https" and not (parsed.scheme=="http" and parsed.hostname in ("127.0.0.1","localhost","::1")):
        raise ValueError("Use HTTPS or loopback HTTP")
    payload=json.dumps(event,allow_nan=False).encode()
    req=request.Request(url.rstrip("/")+"/events",payload,{"Content-Type":"application/json","Authorization":"Bearer "+token})
    with request.build_opener(NoRedirect).open(req,timeout=10) as response:
        if response.status!=200:
            raise ValueError("Unexpected response")
        result=json.load(response)
        if "alerts" not in result and result.get("duplicate") is not True:
            raise ValueError("Acknowledgment missing")

def pump(path,state,fmt,host,publish):
    previous=json.loads(state.read_text()) if state.exists() else {}
    count=0
    with path.open("rb") as stream:
        info=os.fstat(stream.fileno())
        origin=f"{host}:{path.resolve()}:{info.st_dev}:{info.st_ino}"
        if previous.get("origin")==origin and previous["offset"]<=info.st_size:
            stream.seek(previous["offset"])
        while count<1000:
            offset=stream.tell()
            line=stream.readline(65537)
            if len(line)>65536:
                raise ValueError(f"Oversized line at offset {offset}")
            if not line.endswith(b"\n"):
                break
            if line.strip():
                record={"message":line.decode()} if fmt=="sshd" else json.loads(line)
                if fmt=="normalized":
                    event=record
                else:
                    key=hashlib.sha256(f"{origin}:{offset}".encode()+line).hexdigest()
                    event={"format":fmt,"host":host,"record":record,"id":key}
                publish(event)
            checkpoint=state.with_suffix(state.suffix+".tmp")
            checkpoint.write_text(json.dumps(dict(origin=origin,offset=stream.tell())))
            checkpoint.replace(state)
            count+=1
    return count

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("file",type=Path)
    p.add_argument("--state",type=Path,required=True)
    p.add_argument("--format",choices=["normalized","nginx","sshd","suricata","cloudtrail"],default="normalized")
    p.add_argument("--host",required=True)
    p.add_argument("--url",default="http://127.0.0.1:8787")
    p.add_argument("--follow",action="store_true")
    args=p.parse_args()
    if args.file.resolve() in (args.state.resolve(),args.state.with_suffix(args.state.suffix+".tmp").resolve()):
        p.error("Choose a separate checkpoint file")
    token=os.environ["COLLECTOR_TOKEN"]
    delay=1
    while True:
        try:
            count=pump(args.file,args.state,args.format,args.host,lambda event:send(args.url,token,event))
            delay=1
            if count:
                print(f"Processed {count} lines",flush=True)
            if count==1000:
                continue
            if not args.follow:
                break
            time.sleep(1)
        except (URLError,TimeoutError,FileNotFoundError,ConnectionError) as exc:
            if not args.follow or (isinstance(exc,HTTPError) and exc.code<500 and exc.code!=429):
                raise
            print(f"{type(exc).__name__}, retry in {delay}s",file=sys.stderr)
            time.sleep(delay)
            delay=min(delay*2,60)
