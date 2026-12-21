"""Synthetic, in-process API measurement. No external delivery."""
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch
import os
import json
from engine import init
from operations import issue
from service import app

def run(n=500):
    with TemporaryDirectory() as tmp, patch.dict(os.environ,{"DB":tmp+"/bench.db"},clear=True):
        init()
        client=app.test_client()
        auth={"Authorization":"Bearer "+issue("test-agent","collector")}
        durations=[]
        started=perf_counter()
        for i in range(n):
            event=dict(id=str(i),kind="failure" if i%5==0 else "traffic",source="lab",host=f"node-{i%20}",value=1)
            tic=perf_counter()
            result=client.post("/events",json=event,headers=auth)
            if result.status_code!=200:
                raise RuntimeError(result.status_code)
            durations.append(perf_counter()-tic)
        elapsed=perf_counter()-started
        print(json.dumps(dict(requests=n,seconds=round(elapsed,3),events_per_second=round(n/elapsed,1),
            p95_ms=round(sorted(durations)[int(.95*n)-1]*1000,2))))
if __name__=="__main__":
    run()
