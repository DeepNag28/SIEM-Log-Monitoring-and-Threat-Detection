"""Northstar service and Windows local console."""
import argparse
import os
import time
import threading
from pathlib import Path
from engine import init, db
from operations import bootstrap, issue
from service import app

def setup(local=False):
    init()
    bootstrap()
    with db() as c:
        empty=c.execute("select 1 from identities limit 1").fetchone() is None
        active=c.execute("select 1 from identities where role in ('admin','analyst') and disabled=0 and expires>?",(time.time(),)).fetchone()
    if empty and local:
        return issue("local.operator","admin")
    if not active:
        raise SystemExit("Run python operations.py issue NEW_OPERATOR_NAME admin before starting.")
    return None

def main():
    parser=argparse.ArgumentParser()
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--local",action="store_true")
    mode.add_argument("--serve",action="store_true")
    parser.add_argument("--eve",type=Path)
    args=parser.parse_args()
    if args.eve and not args.eve.is_file():
        parser.error("Select an existing Suricata EVE file")
    port=int(os.getenv("PORT","8787"))
    if not 1<=port<=65535:
        parser.error("Invalid port")
    if args.serve:
        from waitress import serve
    else:
        from werkzeug.serving import make_server
        server=make_server("127.0.0.1",port,app,threaded=True)
    key=setup(args.local)
    if key:
        print("Save this personal administrator token now. It expires in 30 days and is shown once.\n"+key,flush=True)
    from integrations import start
    start()
    if args.local or args.eve:
        from monitor import start_monitor
        start_monitor(args.eve)
    url=f"http://127.0.0.1:{port}"
    print(url," | Keep this window open. Stop with Ctrl+C.",flush=True)
    if args.serve:
        serve(app,host=os.getenv("BIND","127.0.0.1"),port=port,threads=8,connection_limit=120,max_request_body_size=65536,channel_timeout=30)
    else:
        if args.local:
            import webbrowser
            threading.Timer(.5,webbrowser.open,args=(url,)).start()
        try:
            server.serve_forever()
        finally:
            server.server_close()

if __name__=="__main__":
    main()
