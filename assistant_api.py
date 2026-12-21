"""Read-only case guidance. External calls require server and per-request opt-in."""
import json
import os
from urllib import request
from integrations import NoRedirect
from engine import RULES

GUIDES={
 "Storage capacity warning":"Review free space on the database volume. Check retention, backlog and backup status before approving cleanup.",
 "Repeated login failures":"Check whether a successful sign-in followed the failures. Verify the source with the account owner and check for shared gateways.",
 "Privileged role granted":"Compare the change with an approved access ticket. Verify who authorized the grant and review subsequent actions.",
 "Cross-source activity":"Compare timestamps across the linked sources. Check for NAT or shared egress before attributing activity to a single actor.",
 "Possible ransomware":"Verify the affected paths against scheduled backup or encryption jobs. Preserve snapshots and escalate confirmed activity to incident response.",
 "Outbound traffic spike":"Compare destination, transfer size and schedule with approved exports and backup windows.",
 "Unusual traffic volume":"Review historical samples and sampling intervals. Check for a planned workload change.",
 "IDS alert":"Review the original sensor event in the authorized collection system and corroborate it with endpoint evidence.",
 "API denial spike":"Check recent releases, expired application tokens and gateway policy changes."
}
def answer(case,data):
    incident=case["incident"]
    question=data.get("question")
    if not isinstance(question,str) or not question.strip() or len(question)>600:
        raise ValueError
    title=incident["title"]
    action=GUIDES.get(title,"Review evidence and validate the detection with the asset owner.")
    facts={"signal":title if title in GUIDES else "Other","severity":incident["severity"],
           "linked_events":case["total"],"resolved":bool(incident["closed"])}
    if data.get("external") is True:
        if not enabled():
            raise PermissionError
        payload={"model":os.environ["OPENAI_MODEL"],"store":False,
                 "instructions":"Give concise defensive triage guidance from the supplied facts only. State uncertainty. Never claim to have executed actions. Do not request credentials.",
                 "input":json.dumps({"facts":facts,"question":question}),"max_output_tokens":400}
        req=request.Request("https://api.openai.com/v1/responses",json.dumps(payload).encode(),
                  {"Authorization":"Bearer "+os.environ["OPENAI_API_KEY"],"Content-Type":"application/json"})
        try:
            with request.build_opener(NoRedirect).open(req,timeout=15) as resp:
                output=json.load(resp)["output"]
            text=" ".join(part["text"] for item in output for part in item.get("content",[]) if part.get("type")=="output_text")
            if not text.strip():
                raise ValueError
        except Exception as exc:
            raise ConnectionError from exc
        return dict(mode="OpenAI",answer=text)
    q=question.lower()
    prefix=f"#{incident['id']} · {title} · {case['total']} linked events. "
    if "owner" in q or "assigned" in q:
        action="Assigned to "+(incident["owner"] or "nobody yet")+"."
    elif "evidence" in q or "source" in q:
        sources=sorted({v["event"]["source"] for v in case["evidence"]})
        action="Sources on this page: "+", ".join(sources)+". Check the report for evidence hashes."
    elif "why" in q or "threshold" in q:
        threshold=next((v[2] for v in RULES.values() if v[0]==title),None)
        if threshold:
            unit={"Outbound traffic spike":"bytes in a sample. ","Storage capacity warning":"percent in a sample. "}.get(title,"within five minutes. ")
            action=f"Rule threshold: {threshold:,} "+unit+action
        elif title=="Cross-source activity":
            action="Two or more source labels and signal types shared an IP within ten minutes, including a grant or encryption indicator. "+action
    return dict(mode="Local playbook",answer=prefix+action)

def enabled():
    return bool(os.getenv("OPENAI_API_KEY") and os.getenv("OPENAI_MODEL") and os.getenv("ALLOW_AI")=="yes")
