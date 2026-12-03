"""Anonymous Chrome diagnostics over a local pipe, isolated from the user's profile."""
import base64
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from asn1crypto import x509

from scan_network import SIG

def tabs(store):
    js=r"""
    const app=Application('Google Chrome');const counts={};
    if(app.running())for(const w of app.windows())for(const url of w.tabs.url()){
      const m=/^https:\/\/(?:[^/@]*@)?(\[[^\]]+\]|[a-zA-Z0-9.-]+)(?::(\d+))?(?:[/?#]|$)/.exec(url);
      if(m){const host=m[1].toLowerCase()+(m[2]?':'+m[2]:'');counts[host]=(counts[host]||0)+1;}
    } JSON.stringify(counts);
    """
    r=subprocess.run(["/usr/bin/osascript","-l","JavaScript","-e",js],capture_output=True,text=True,timeout=30)
    if r.returncode:raise ValueError("Chrome 标签页自动化不可用或未获授权。")
    for host,n in json.loads(r.stdout).items():
        store.add(host,"API","打开的 HTTPS 标签页",kind="Chrome 窗口快照",detail=f"{n} 个标签页；只记录主机，不推断原连接的算法。",source="Chrome")

def probe_chrome(store,url):
    exe=next((p for p in (Path("/Applications/Google Chrome.app"),Path.home()/"Applications/Google Chrome.app") if p.exists()),None)
    if not exe:raise ValueError("未发现 Google Chrome")
    with tempfile.TemporaryDirectory(prefix="crypto-inventory-browser-") as profile:
        r,w=os.pipe();answer,out=os.pipe()
        # Chrome expects inbound FD 3 and outbound FD 4. Remap after Popen closes unused descriptors.
        shim="import os,sys,fcntl;a,b=[fcntl.fcntl(int(i),fcntl.F_DUPFD,5) for i in sys.argv[1:3]];os.dup2(a,3);os.dup2(b,4);os.execv(sys.argv[3],sys.argv[3:])"
        args=[str(exe/"Contents/MacOS/Google Chrome"),"--headless","--remote-debugging-pipe",
              "--user-data-dir="+profile,"--disable-background-networking","--disable-sync","--disable-extensions","--no-first-run","--no-default-browser-check","about:blank"]
        try:p=subprocess.Popen([sys.executable,"-I","-c",shim,str(r),str(out),*args],pass_fds=(r,out),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        except BaseException:
            for fd in (r,w,answer,out):os.close(fd)
            raise
        os.close(r);os.close(out);deadline=time.monotonic()+20;buffer=bytearray();seq=0;session=None;seen=None
        def send(method,params=None,attached=True):
            nonlocal seq
            seq+=1;req={"id":seq,"method":method,"params":params or {}}
            if attached and session:req["sessionId"]=session
            os.write(w,json.dumps(req).encode()+b"\0");return seq
        def event():
            nonlocal seen
            while b"\0" not in buffer:
                rem=deadline-time.monotonic()
                if rem<=0 or not select.select([answer],[],[],rem)[0]:raise TimeoutError("Chrome 响应超时")
                data=os.read(answer,65536)
                if not data:raise OSError("Chrome 已退出")
                buffer.extend(data)
                if len(buffer)>8<<20:raise ValueError("诊断事件过大")
            cut=buffer.index(0);msg=json.loads(bytes(buffer[:cut]));del buffer[:cut+1]
            args=msg.get("params",{});name=msg.get("method")
            if name=="Fetch.requestPaused":
                keep=args["request"]["url"]==url and args["request"]["method"]=="GET" and args.get("resourceType")=="Document"
                param={"requestId":args["requestId"]}
                if not keep:param["errorReason"]="Aborted"
                send("Fetch.continueRequest" if keep else "Fetch.failRequest",param)
            res=args.get("response") if name=="Network.responseReceived" else args.get("redirectResponse") if name=="Network.requestWillBeSent" else None
            if res and res.get("url")==url and res.get("securityDetails"):seen=res
            return msg
        def call(method,params=None):
            rid=send(method,params)
            while True:
                msg=event()
                if msg.get("id")==rid:
                    if "error" in msg:raise ValueError("Chrome "+method+" 失败")
                    return msg.get("result",{})
        try:
            target=call("Target.createTarget",{"url":"about:blank"})["targetId"]
            session=call("Target.attachToTarget",{"targetId":target,"flatten":True})["sessionId"]
            call("Network.enable");call("Page.enable");call("Emulation.setScriptExecutionDisabled",{"value":True})
            call("Fetch.enable",{"patterns":[{"urlPattern":"*"}]});send("Page.navigate",{"url":url})
            while seen is None:event()
            sec=seen["securityDetails"];code=sec.get("serverSignatureAlgorithm")
            detail=f"临时 Chrome 的 GET 首跳；HTTP {seen['status']}；{sec.get('protocol','')}；连接复用 {seen.get('connectionReused')}；签发者 {sec.get('issuer','未知')}。"
            for use,alg in [("TLS 密钥建立",sec.get("keyExchangeGroup","")),("TLS 服务端握手签名",SIG.get(code,hex(code) if code else ""))]:
                store.add(url,"API",use,alg,kind="Chrome 指定入口实测",detail=detail,source=url)
            store.add(url,"API","内容加密",sec.get("cipher",""),kind="Chrome 指定入口实测",detail=detail,source=url,pq="不适用")
            parts=urlsplit(url);certs=[]
            try:certs=call("Network.getCertificate",{"origin":parts.scheme+"://"+parts.netloc}).get("tableNames",[])
            except (ValueError,OSError):pass
            key=issuer=""
            if certs:
                der=base64.b64decode(certs[0],validate=True);cert=x509.Certificate.load(der)
                key=f"{cert.public_key.algorithm} {cert.public_key.bit_size} bit";issuer=cert["signature_algorithm"]["algorithm"].native
                detail+=" SHA-256 "+hashlib.sha256(der).hexdigest()
            for use,alg in [("TLS 叶证书公钥",key),("TLS 叶证书签发签名",issuer)]:
                store.add(url,"API",use,alg,kind="Chrome 指定入口实测",detail=detail,source=url)
        finally:
            os.close(w);os.close(answer)
            try:os.killpg(p.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:p.wait(3)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid,signal.SIGKILL);p.wait()
