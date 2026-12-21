import unittest, tempfile, os, threading, json, http.client
from unittest.mock import patch
import engine as e
import app, integrations as out

def fixture():
    for idx,(source,kind,n) in enumerate([("linux","failure",5),("aws","grant_admin",1),("container","encrypt",61),("app","api_denied",12),("firewall","traffic",125000000)]):
        e.ingest(dict(id=f"fixture-{idx}",source=source,host=["gateway","iam","worker","orders","edge"][idx],kind=kind,value=n,ip="192.0.2.10"),"fixture")

class Test(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env=patch.dict(os.environ,{"DB":tmp.name+"/test.db"},clear=True)
        env.start()
        self.addCleanup(env.stop)
        e.init()

    def event(self,i=1,k="failure",n=1,s="linux",ip="192.0.2.5"):
        return e.ingest(dict(id=str(i),source=s,host="node",kind=k,value=n,ip=ip))

    def test_fixture(self):
        fixture()
        fixture()
        with e.db() as c:
            self.assertEqual(e.summary(c),dict(events=5,hosts=5,open=6,overdue=0,pending=0))
            self.assertEqual(len(e.report(c,3)["evidence"]),5)
            c.execute("update events set body='{}'")
            self.assertFalse(e.report(c,1)["evidence"][0]["verified"])

    def test_window(self):
        with patch("engine.time.time",return_value=1):
            self.event(0,n=4)
        for i in range(1,5):
            self.assertFalse(self.event(i)["alerts"])
        self.assertTrue(self.event(5)["alerts"])
        self.assertFalse(self.event(6)["alerts"])
        self.assertTrue(self.event(6)["duplicate"])
        with self.assertRaises(ValueError):
            self.event(6,n=7)

    def test_learning(self):
        self.assertFalse(e.learn([5000]*30+[50000]*5,50001))
        for i in range(20):
            self.event(i,"traffic",5000)
        self.assertEqual(self.event(21,"traffic",50000)["alerts"][0]["severity"],"medium")

    def test_safety(self):
        os.environ.update(SOAR="https://example.invalid",AUTO_BLOCK="yes",APPROVED_IPS="192.0.2.5")
        self.event()
        alerts=self.event(2,"grant_admin",1,"cloud")["alerts"]
        self.assertTrue(all(a["action"]=="review" for a in alerts))
        self.assertEqual(len(alerts),2)

    def test_explicit_scope(self):
        ip="8.8.8.8"
        os.environ.update(SOAR="https://example.invalid",APPROVED_IPS=ip)
        self.event(ip=ip)
        self.assertTrue(all(a["action"]=="review" for a in self.event(2,"grant_admin",1,"aws",ip)["alerts"]))

    def test_retry(self):
        os.environ["HEC"]="https://example.invalid"
        self.event()
        with patch("integrations.deliver",side_effect=TimeoutError):
            out.dispatch()
        with e.db() as c:
            self.assertEqual(c.execute("select tries from queue").fetchone()[0],1)
            c.execute("update queue set due=0")
        with patch("integrations.deliver"):
            out.dispatch()
        with e.db() as c:
            self.assertEqual(e.summary(c)["pending"],0)

    def test_http(self):
        from werkzeug.serving import make_server
        from operations import issue
        server=make_server("127.0.0.1",0,app.app)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        tokens={k:issue("test-"+k,k) for k in ["viewer","analyst","collector","metrics"]}
        def call(role,path,status=200,body=None):
            conn=http.client.HTTPConnection(*server.server_address)
            conn.request("GET" if body is None else "POST",path,body,{"Authorization":"Bearer "+tokens.get(role,"unknown"),"Content-Type":"application/json"})
            r=conn.getresponse()
            data=r.read()
            conn.close()
            self.assertEqual(r.status,status)
            return data
        call("unknown","/overview",403)
        call("collector","/events",400,"{}")
        call("collector","/events",200,json.dumps(dict(id="1",source="aws",host="iam",kind="grant_admin")))
        call("viewer","/report/1",403)
        call("viewer","/cases/1",403,"")
        call("analyst","/report/1")
        call("analyst","/cases/1",200,json.dumps(dict(action="resolve",note="checked",revision=0,verdict="benign")))
        self.assertEqual(json.loads(call("viewer","/overview"))["stats"]["open"],0)
        self.assertIn(b"northstar_events 1\n",call("metrics","/metrics"))
