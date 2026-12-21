"""Exercise the real dashboard in an ephemeral, loopback-only headless browser."""
import os
import shutil
import subprocess
import tempfile
import threading
from unittest.mock import patch
from werkzeug.serving import make_server
from flask import Flask
import app
from operations import issue
from engine import init

SCRIPT="""
<iframe src="/"></iframe><output>WAIT</output>
<script>
const frame=document.querySelector('iframe')
const out=document.querySelector('output')
const pause=()=>new Promise(done=>setTimeout(done,50))
async function wait(fn,label){
 for(let i=0;i<120;i++){if(fn())return;await pause()}
 throw Error(label)
}
window.onload=async()=>{
 try{
 const doc=frame.contentDocument
 const q=s=>doc.querySelector(s)
 q('#login input').value='TOKEN'
 q('#login').requestSubmit()
 await wait(()=>q('tbody button'),'dashboard')
 q('tbody button').click()
 await wait(()=>q('dialog[open]'),'detail')
 q('#actions button:last-child').click()
 await wait(()=>q('#history p'),'claim')
 q('textarea').value='Validated synthetic activity'
 q('#note select').value='benign'
 q('#note').requestSubmit()
 await wait(()=>q('#description').textContent.includes('benign'),'resolve')
 q('#ask input').value='why?'
 q('#ask').requestSubmit()
 await wait(()=>q('#answer').textContent.includes('Local playbook'),'guidance')
 q('#dismiss').click()
 q('[data-tab=Events]').click()
 await wait(()=>q('tbody').textContent.includes('grant_admin'),'events')
 out.textContent='PASSED'
 }catch(e){out.textContent=e.message}
}
</script>"""

def run():
    browser=os.getenv("CHROME") or shutil.which("google-chrome") or r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, patch.dict(os.environ,{"DB":tmp+"/test.db"},clear=True):
        init()
        from test_service import fixture
        fixture()
        token=issue("browser-test","admin")
        harness=Flask("harness")
        @harness.get("/verify")
        def verify():
            return SCRIPT.replace("TOKEN",token)
        def server_app(environ,start):
            target=harness if environ["PATH_INFO"]=="/verify" else app.app
            # Permit only the same-origin test harness to frame this ephemeral instance.
            if environ["PATH_INFO"]=="/":
                def framed(status,headers,exc_info=None):
                    return start(status,[(k,v.replace("frame-ancestors 'none'","frame-ancestors 'self'"))
                                         for k,v in headers],exc_info)
                return target(environ,framed)
            return target(environ,start)
        server=make_server("127.0.0.1",0,server_app,threaded=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            result=subprocess.run([browser,"--headless","--disable-background-networking","--no-first-run",
              "--user-data-dir="+tmp+"/profile","--virtual-time-budget=15000","--dump-dom",
              f"http://127.0.0.1:{server.server_port}/verify"],capture_output=True,timeout=45)
            if b"<output>PASSED</output>" not in result.stdout:
                print(result.stderr.decode(errors="replace")[-400:])
                raise RuntimeError(result.stdout.split(b"<output>")[-1].split(b"</output>")[0][:80])
            print("Browser workflow passed")
        finally:
            server.shutdown()
            server.server_close()

if __name__=="__main__":
    run()
