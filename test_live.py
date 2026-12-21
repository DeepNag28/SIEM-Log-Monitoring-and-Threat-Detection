import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from werkzeug.serving import make_server
from urllib.request import Request,urlopen
import app
import collector
import monitor
import operations

class Live(unittest.TestCase):
    def test_fresh_install(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,{"DB":str(Path(root)/"live.db"),**dict.fromkeys(("INITIAL_IDENTITIES","HEC","SEARCH","SOAR","SLACK","ABUSE_KEY"),"")}):
            token=app.setup(True)
            self.assertTrue(token)
            self.assertIsNone(app.setup(True))
            server=make_server("127.0.0.1",0,app.app,threaded=True)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            url="http://127.0.0.1:"+str(server.server_port)
            def get(route):
                with urlopen(Request(url+route,headers={"Authorization":"Bearer "+token}),timeout=5) as r:
                    return json.load(r)
            try:
                self.assertEqual(get("/overview")["stats"]["events"],0)
                real=monitor.measure()
                self.assertGreater(real["total_bytes"],0)
                self.assertEqual(get("/overview")["stats"]["disk"],str(real["value"])+"%")
                self.assertEqual(get("/search")["events"][0]["n"],real["value"])
                key=operations.issue("inbound01","collector")
                collector.send(url,key,dict(real,id="second-reading",kind="volume_reading"))
                self.assertEqual(get("/overview")["stats"]["events"],2)
                source=Path(root)/"eve.json"
                source.write_bytes(b'{"event_type":"alert","src_ip":"192.0.2.3"}\n')
                self.assertEqual(monitor.read_eve(source),1)
                self.assertEqual(monitor.read_eve(source),0)
                self.assertEqual(get("/search?q=suricata")["events"][0]["kind"],"ids_alert")
            finally:
                server.shutdown()
                server.server_close()
