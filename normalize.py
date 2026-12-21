"""Allowlisted extraction. Never forward native raw messages or request bodies."""
import ipaddress
import re

def normalize(x):
    if not isinstance(x,dict):
        raise ValueError
    source=x.get("format")
    if source is None:
        return x
    r=x.get("record")
    if not isinstance(r,dict):
        raise ValueError
    key=x.get("id")
    host=x.get("host")
    ip=None
    kind="observation"
    if source=="cloudtrail":
        host=host or r.get("recipientAccountId")
        key=key or r.get("eventID")
        ip=r.get("sourceIPAddress")
        if not isinstance(r.get("eventName"),str):
            raise ValueError
        if r.get("errorCode") in ("AccessDenied","AccessDeniedException","UnauthorizedOperation"):
            kind="api_denied"
        elif not r.get("errorCode") and r["eventName"] in ("AttachUserPolicy","AttachRolePolicy","AttachGroupPolicy"):
            params=r.get("requestParameters")
            if isinstance(params,dict) and str(params.get("policyArn","")).endswith(":policy/AdministratorAccess"):
                kind="grant_admin"
    elif source=="nginx":
        if not re.fullmatch("[1-5][0-9]{2}",str(r.get("status"))):
            raise ValueError
        ip=r.get("remote_addr")
        if str(r.get("status")) in ("401","403"):
            kind="api_denied"
    elif source=="sshd":
        if type(r.get("message"))!=str:
            raise ValueError
        match=re.search(r"Failed password for .{1,256}? from ([0-9a-fA-F:.]+) port ",r["message"][:2048])
        if match:
            ip,kind=match[1],"failure"
    elif source=="suricata":
        if not isinstance(r.get("event_type"),str):
            raise ValueError
        ip=r.get("src_ip")
        if r.get("event_type")=="alert":
            kind="ids_alert"
        elif r.get("event_type")=="flow" and x.get("outbound") is True:
            kind="traffic"
    else:
        raise ValueError
    if not key or not host:
        raise ValueError
    e=dict(id=key,source=source,host=host,kind=kind)
    if kind=="traffic":
        if not isinstance(r.get("flow"),dict):
            raise ValueError
        e["value"]=r["flow"].get("bytes_toserver")
    if ip:
        try:
            e["ip"]=str(ipaddress.ip_address(str(ip)))
        except ValueError:
            if source!="cloudtrail":
                raise
    return e
