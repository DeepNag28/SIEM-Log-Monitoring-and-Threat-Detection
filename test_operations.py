import os
import sqlite3
import tempfile
import unittest
import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch, MagicMock
from pathlib import Path

import app
import operations as ops
import engine as e
import integrations as out

class Operations(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        env=patch.dict(os.environ,{"DB":str(self.base/"test.db")},clear=True)
        env.start()
        self.addCleanup(env.stop)
        e.init()
        self.client=app.app.test_client()
        self.keys={r:ops.issue("person-"+r,r) for r in ops.ROLES}
        self.event=dict(id="ev",source="endpoint",kind="encrypt",host="sensitive-host",value=50)
        e.ingest(self.event)

    def call(self,path,data=None,role="analyst"):
        return self.client.open(path,method="POST" if data is not None else "GET",json=data,
           headers={"Authorization":"Bearer "+self.keys[role]})

    def test_revocation_expiration(self):
        self.assertEqual(self.call("/overview").status_code,200)
        ops.revoke("person-analyst")
        self.assertEqual(self.call("/overview").status_code,403)
        with e.db() as c:
            c.execute("update identities set expires=0")
        self.assertEqual(self.call("/overview",role="admin").status_code,403)

    def test_access_boundaries(self):
        for path in ["/search","/audit","/report/1","/deliveries","/metrics"]:
            self.assertEqual(self.call(path,role="viewer").status_code,403)
        self.assertEqual(self.call("/deliveries").status_code,403)
        self.assertEqual(self.call("/events",self.event,role="admin").status_code,403)
        self.assertEqual(self.call("/cases/1",{"revision":0,"action":"claim"},"viewer").status_code,403)

    def test_timeline(self):
        def edit(revision,action,**kwargs):
            return self.call("/cases/1",dict(revision=revision,action=action,**kwargs))
        self.assertEqual(edit(0,"claim").json["owner"],"person-analyst")
        self.assertEqual(edit(0,"claim").status_code,409)
        self.assertEqual(edit(1,"resolve",verdict="confirmed").status_code,400)
        self.assertEqual(edit(1,"note",note="Ticket 13").status_code,200)
        self.assertEqual(edit(2,"resolve",note="Ticket verified",verdict="benign").json["verdict"],"benign")
        self.assertEqual(edit(3,"reopen",note="New signal").json["closed"],None)
        self.assertEqual(len(self.call("/report/1").json["timeline"]),4)

    def test_backup_recovery(self):
        e.ingest(dict(self.event,id="other",kind="test"))
        with e.db() as c:
            c.execute("update events set t=0")
        path=self.base/"backup.db"
        ops.backup(path)
        with self.assertRaises(FileExistsError):
            ops.backup(path)
        self.assertEqual(ops.expire(10),1)
        self.assertEqual(ops.expire(10,True),1)
        self.assertEqual(self.call("/overview").json["stats"]["events"],1)
        with patch.dict(os.environ,DB=str(path)):
            e.init()
            self.assertEqual(self.call("/overview").json["stats"]["events"],2)
            self.assertTrue(self.call("/report/1").json["evidence"][0]["verified"])

    def test_replay_concurrency(self):
        with ThreadPoolExecutor(6) as pool:
            replies=list(pool.map(e.ingest,[dict(self.event,id="many")]*12))
        self.assertEqual(sum(r.get("duplicate",False) for r in replies),11)
        self.assertEqual(self.call("/report/1").json["total"],2)

    def test_import(self):
        records=[
          dict(format="cloudtrail",record=dict(eventID="grant",eventName="AttachRolePolicy",recipientAccountId="demo",
            requestParameters=dict(policyArn="arn:aws:iam::aws:policy/AdministratorAccess"))),
          dict(format="sshd",host="a",id="ssh",record={"message":"Failed password for alice from 192.0.2.1 port 22 ssh2"}),
          dict(format="nginx",host="b",id="api",record=dict(remote_addr="192.0.2.1",status=403)),
          dict(format="suricata",host="c",id="sensor",record=dict(event_type="alert",src_ip="192.0.2.1")),
          dict(format="suricata",host="d",id="flow",outbound=True,record=dict(event_type="flow",flow=dict(bytes_toserver=20))),
          {}]
        result=self.call("/batch",{"events":records},"collector").json
        self.assertEqual(result["results"][-1]["index"],5)
        self.assertEqual({row["kind"] for row in self.call("/search").json["events"]},
                         {"encrypt","failure","api_denied","grant_admin","ids_alert","traffic"})
        self.assertEqual(len(self.call("/search?q=192.0.2").json["events"]),3)

    def test_dead_letter(self):
        os.environ["HEC"]="https://example.invalid"
        e.ingest(dict(self.event,id="two"))
        with e.db() as c:
            c.execute("update queue set tries=7")
        with patch("integrations.deliver",side_effect=TimeoutError):
            out.dispatch()
        data=self.call("/deliveries",role="admin").json
        self.assertNotIn("payload",data["failed"][0])
        self.assertEqual(self.call("/retry/1",{},"admin").status_code,200)
        self.assertEqual(self.call("/retry/1",{},"admin").status_code,404)

    def test_ai_policy(self):
        question=dict(question="why?")
        with patch("assistant_api.request.build_opener") as opener:
            self.assertIn("50",self.call("/ask/1",question).json["answer"])
            self.assertEqual(self.call("/ask/1",dict(question,external=True)).status_code,403)
            opener.assert_not_called()
            os.environ.update(OPENAI_API_KEY="fake",ALLOW_AI="yes",OPENAI_MODEL="test")
            opener.return_value.open.return_value.__enter__.return_value.read.return_value=b'{"output":[{"content":[{"type":"output_text","text":"Advice"}]}]}'
            self.assertEqual(self.call("/ask/1",dict(question,external=True)).json["answer"],"Advice")
            payload=opener.return_value.open.call_args.args[0].data
            self.assertNotIn(b"sensitive-host",payload)
            self.assertFalse(json.loads(payload)["store"])

    def test_bad_data(self):
        for key,value in [("id"," "),("ip","invalid"),("value",True),("host","a\nb")]:
            self.assertEqual(self.call("/events",dict(self.event,**{key:value}),"collector").status_code,400)
        self.assertEqual(self.call("/events",dict(self.event,data="a"*66000),"collector").status_code,413)
        self.assertEqual(self.call("/search?offset=-1").status_code,400)

    def test_migration(self):
        with e.db() as c:
            c.execute("delete from evidence_links")
            c.execute("pragma user_version=0")
        e.init()
        e.init()
        self.assertEqual(self.call("/report/1").json["total"],1)

    def test_bootstrap(self):
        import secrets
        token=secrets.token_urlsafe(32)
        os.environ.update(DB=str(self.base/"fresh.db"),INITIAL_IDENTITIES=json.dumps([
            dict(name="first-admin",role="admin",hash=ops.digest(token))]))
        e.init()
        ops.bootstrap()
        self.keys["admin"]=token
        self.assertEqual(self.call("/deliveries",role="admin").status_code,200)
        ops.revoke("first-admin")
        ops.bootstrap()
        self.assertEqual(self.call("/deliveries",role="admin").status_code,403)

    def test_file_checkpoint(self):
        from collector import pump
        source=self.base/"eve.json"
        state=self.base/"offset.json"
        source.write_bytes(b'{"event_type":"alert"}\n{"event_type":')
        def run(callback):
            return pump(source,state,"suricata","sensor",callback)
        def fail(event):
            e.ingest(event)
            raise TimeoutError
        with self.assertRaises(TimeoutError):
            run(fail)
        self.assertFalse(state.exists())
        self.assertEqual(run(e.ingest),1)
        self.assertEqual(run(e.ingest),0)
        with source.open("ab") as f:
            f.write(b'"alert"}\n')
        self.assertEqual(run(e.ingest),1)
        self.assertEqual(self.call("/overview").json["stats"]["events"],3)

    def test_dashboard_assets(self):
        for path in ("/","/ui/style.css","/ui/ui.js","/ready","/health"):
            with self.client.get(path) as response:
                self.assertEqual(response.status_code,200)
                self.assertIn("frame-ancestors 'none'",response.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/ui/engine.py").status_code,404)

    def test_soar_guard(self):
        import time
        os.environ.update(SOAR="https://example.invalid",SOAR_TOKEN="test",AUTO_BLOCK="yes",APPROVED_IPS="8.8.8.8")
        e.ingest(dict(self.event,id="fail",ip="8.8.8.8",kind="failure"))
        alerts=e.ingest(dict(self.event,id="grant",ip="8.8.8.8",source="iam",kind="grant_admin"))["alerts"]
        case=next(a for a in alerts if a["title"]=="Cross-source activity")
        self.assertEqual(case["action"],"request_temporary_block")
        with patch("integrations.request.build_opener") as sender:
            def send(**kw):
                out.deliver("SOAR",dict(case,**kw))
                return json.loads(sender.return_value.open.call_args.args[0].data)["data"]["action"]
            self.assertEqual(send(created=time.time()-301),"review")
            self.assertEqual(send(),"request_temporary_block")
            self.call("/cases/"+str(case["case_id"]),dict(action="resolve",verdict="benign",note="checked",revision=0))
            self.assertEqual(send(),"review")

    def test_hec_contract(self):
        os.environ.update(HEC="https://example.invalid",HEC_TOKEN="fake")
        with patch("integrations.request.build_opener") as sender:
            reply=sender.return_value.open.return_value.__enter__.return_value
            reply.read.return_value=b'{"code":0}'
            out.deliver("HEC",dict(event=self.event,received=3))
            req=sender.return_value.open.call_args.args[0]
            self.assertEqual(json.loads(req.data)["event"]["event"]["id"],"ev")
            self.assertEqual(req.get_header("Authorization"),"Splunk fake")
            reply.read.return_value=b'{"code":4}'
            with self.assertRaises(ValueError):
                out.deliver("HEC",dict(event=self.event,received=3))
