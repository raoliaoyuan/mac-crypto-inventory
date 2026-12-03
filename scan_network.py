"""Passive local network metadata and opt-in anonymous HTTPS measurements."""
import collections
import http.client
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET

from asn1crypto import x509
import inventory

GROUP={23:"secp256r1",24:"secp384r1",25:"secp521r1",29:"X25519",30:"X448",
       4587:"SecP256r1MLKEM768",4588:"X25519MLKEM768",4589:"SecP384r1MLKEM1024",25497:"X25519Kyber768Draft00"}
SIG={0x0401:"RSA PKCS1 SHA256",0x0501:"RSA PKCS1 SHA384",0x0601:"RSA PKCS1 SHA512",
     0x0403:"ECDSA P-256 SHA256",0x0503:"ECDSA P-384 SHA384",0x0603:"ECDSA P-521 SHA512",
     0x0807:"Ed25519",0x0808:"Ed448",0x0904:"ML-DSA-44",0x0905:"ML-DSA-65",0x0906:"ML-DSA-87"}
SIG.update({n:"RSA-PSS SHA"+h for n,h in zip([0x804,0x805,0x806,0x809,0x80a,0x80b],["256","384","512"]*2)})

def bundle(exe):
    apps=[p for p in Path(exe).parents if p.suffix==".app"]
    return apps[-1].stem if apps else Path(exe).name

def socket_sample(store, watched=()):
    t=time.time()
    cmd=subprocess.run(["/usr/sbin/lsof","-nP","-iTCP","-sTCP:ESTABLISHED","-Fpcn"],
                       capture_output=True,text=True,errors="replace",timeout=12)
    if cmd.returncode not in (0,1) or cmd.stderr.strip():store.note("TCP 套接字","可能不完整","lsof 返回诊断或权限受限。")
    ps=subprocess.run(["/bin/ps","-axo","pid=,comm="],capture_output=True,text=True,errors="replace",timeout=8)
    paths={}
    for line in ps.stdout.splitlines():
        fields=line.strip().split(None,1)
        if len(fields)==2:paths[fields[0]]=fields[1]
    if watched:
        targets={pid:bundle(path) for pid,path in paths.items() if bundle(path) in watched}
        if targets:
            libs=subprocess.run(["/usr/sbin/lsof","-nP","-a","-p",",".join(targets),"-d","txt","-Fpn"],
                                capture_output=True,text=True,errors="replace",timeout=15)
            pid=""
            for line in libs.stdout.splitlines():
                if line.startswith("p"):pid=line[1:]
                elif line.startswith("n") and pid in targets:
                    leaf=Path(line[1:]).name.lower()
                    if any(x in leaf for x in ("libcrypto","libssl","gnutls","libssh","liboqs","boringssl","libsodium","mbedtls")):
                        store.add(targets[pid],"SDK","已映射密码库",kind="进程文件映射",source=line[1:],detail="PID "+pid+"；加载不证明执行了特定算法。")
            if libs.returncode or libs.stderr.strip():store.note("运行时 SDK","可能不完整","部分进程的映射不可读或已退出。")
        else:store.note("运行时 SDK","抽样时无匹配进程","、".join(watched))
    pid=proc="";seen=set()
    for line in cmd.stdout.splitlines():
        if line.startswith("p"):pid=line[1:];proc=""
        elif line.startswith("c"):proc=line[1:]
        elif line.startswith("n") and "->" in line:
            local,peer=line[1:].split("->",1);app=bundle(paths[pid]) if pid in paths else proc
            key=(local,peer,pid,app)
            if key in seen:continue
            seen.add(key)
            store.add(app,"通信","已建立 TCP 套接字",kind="本机进程快照",source=f"{proc} ({pid}) {local} → {peer}",
                      detail="相同套接字可在多次快照中出现。端口不能证明协议或算法。",when=t)
            with store.lock:store.db.execute("INSERT INTO sockets VALUES(?,?,?,?)",(t,local,peer,app))
    return len(seen)

def capture(store, end, stop, interface, pcap=None, sudo=False, tls_ports=()):
    label="导入握手" if pcap else "被动握手"
    processes=[];packets=0
    def flush(row):
        row=dict(row)
        for k in ("interfaces","process"):row[k]=sorted(row.get(k,set()))
        row["origin"]=label;row["origin_file"]=str(pcap) if pcap else ""
        with store.lock:store.db.execute("INSERT INTO handshakes VALUES(?)",(json.dumps(row,ensure_ascii=False),))
    class Flows(collections.OrderedDict):
        def __setitem__(self,key,value):
            if key in self:flush(self.pop(key))
            super().__setitem__(key,value)
    active=Flows()
    def terminate():
        # sudo forwards terminal signals to its command. Closing the reader also closes the capture pipe.
        for p in reversed(processes):
            if p.poll() is None:
                try:os.killpg(p.pid,signal.SIGINT)
                except ProcessLookupError:pass
    def timer():
        while not done.wait(.15):
            if stop.is_set() or (not pcap and time.monotonic()>=end):
                terminate();return
    done=threading.Event();guard=None
    with tempfile.TemporaryFile() as errors:
        try:
            tool=inventory.tool("tshark")
            args=[tool,"-n","-l","-o","tls.keylog_file:","-Y","tls.handshake.type or ssh.host_key.type","-T","pdml"]
            for port in tls_ports:args+=["-d",f"tcp.port=={port},tls"]
            stream=None
            if pcap:args+=["-r",str(pcap)]
            elif sudo:
                cmd=["/usr/bin/sudo","-n","/usr/sbin/tcpdump","-p","-U","-P","-s","0","-i",interface,"-w","-"]
                # Keep the terminal used by sudo -v so its cached authorization applies.
                p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=errors,process_group=0);processes.append(p);stream=p.stdout;args+=["-r","-"]
            else:args+=["-i",interface,"-p","-a",f"duration:{max(1,int(end-time.monotonic()+.99))}"]
            p=subprocess.Popen(args,stdin=stream,stdout=subprocess.PIPE,stderr=errors,start_new_session=True);processes.append(p)
            if stream:stream.close()
            guard=threading.Thread(target=timer,daemon=True);guard.start()
            root=None
            for event,node in ET.iterparse(p.stdout,events=("start","end")):
                if root is None:root=node
                if event!="end" or node.tag!="packet":continue
                hostkey=inventory.field(node,"ssh.host_key.type")
                if hostkey:
                    server=inventory.endpoint(node,"src","tcp");client=inventory.endpoint(node,"dst","tcp")
                    flush({"stream":"TCP "+inventory.field(node,"tcp.stream"),"time":inventory.field(node,"frame.time_epoch"),
                           "client":client,"server":server,"ssh_key":hostkey})
                inventory.consume(node,active,[])
                if len(active)>8192:flush(active.popitem(last=False)[1])
                root.remove(node);packets+=1
            rc=p.wait(timeout=5)
            if rc not in (0,130,-2) or (len(processes)>1 and processes[0].poll() not in (None,0,130,-2)):
                raise OSError("读取器或接口退出异常")
            store.note(label,"已解析",f"含可解析 TLS 握手或 SSH 主机公钥的包 {packets}；已有连接、ECH、隧道、权限和丢包会影响覆盖。")
        except (ValueError,OSError,ET.ParseError,subprocess.SubprocessError) as exc:
            errors.seek(0);msg=errors.read(4096).decode(errors="replace").strip()
            store.note(label,"中断或不可用",str(exc)+" "+msg[-500:])
            print(f"{label}不可用或已中断。其他采集继续；详情将写入「范围与缺口」。",flush=True)
        finally:
            done.set();terminate()
            for p in reversed(processes):
                try:p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except (ProcessLookupError,PermissionError):pass
                if p.stdout:p.stdout.close()
            for row in active.values():flush(row)
            if guard:guard.join(1)

def finish_handshakes(store,interval):
    for (raw,) in store.db.execute("SELECT raw FROM handshakes"):
        r=json.loads(raw);t=float(r.get("time") or time.time());local=r.get("client","");peer=r.get("server","")
        matches=[]
        if r["origin"]!="导入握手" and r["stream"].startswith("TCP "):
            matches=[a for a, in store.db.execute("SELECT DISTINCT app FROM sockets WHERE local=? AND peer=? AND ts BETWEEN ? AND ?",
                                                 (local,peer,t-min(interval,10),t+min(interval,10)))]
        proc="、".join(r["process"])
        app=matches[0] if len(matches)==1 else proc or "未归属握手"
        detail=("同一 TCP 四元组近时快照推定客户端" if len(matches)==1 else "包内进程元数据" if proc else "无可匹配进程")
        detail+=f"；{local} → {peer}；SNI {r.get('sni') or '不可见'}；{r.get('version','')} {r.get('state','')}"
        ref=" ".join(filter(None,[r["origin"],r.get("origin_file"),r["stream"],"@"+str(t)]))
        if "ssh_key" in r:
            store.add(app,"通信","SSH 服务端主机公钥类型",r["ssh_key"],kind=r["origin"],source=ref,when=t,
                      detail=f"{local} → {peer}；主机公钥不能确定会话 KEX 或 RSA 签名摘要。")
            continue
        if r.get("suite","").startswith("TLS_RSA_WITH_"):r["group"]="静态 RSA 密钥传输"
        for field,use in [("group","TLS 密钥建立"),("sig","TLS 服务端握手签名"),("cert","TLS 叶证书公钥"),("certsig","TLS 叶证书签发签名"),("suite","TLS 套件")]:
            store.add(app,"通信",use,r.get(field,""),kind=r["origin"],source=ref,when=t,detail=detail,pq="不适用" if field=="suite" and r.get(field) else None)

def validate_url(url):
    p=urllib.parse.urlsplit(url)
    if (p.scheme!="https" or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment
        or any(ord(c)<33 for c in url)):raise ValueError("请提供无账号、查询串和片段的 HTTPS 入口。")
    _=p.port
    return p

def probe(store,url):
    p=validate_url(url);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if Path("/etc/ssl/cert.pem").is_file():ctx.load_verify_locations("/etc/ssl/cert.pem")
    else:ctx.load_default_certs()
    observed={}
    def handshake(_conn,direction,version,content,typ,data):
        if direction!="read" or int(content)!=22:return
        body=data[4:]
        if int(typ)==15 and len(body)>=2:
            n=int.from_bytes(body[:2],"big");observed["TLS 服务端握手签名"]=SIG.get(n,hex(n))
        if int(typ)==2 and len(body)>=38 and body[2:34].hex()!=inventory.HRR:
            i=38+body[34]
            if len(body)<i+2:return
            end=min(len(body),i+2+int.from_bytes(body[i:i+2],"big"));i+=2
            while i+4<=end:
                tag=int.from_bytes(body[i:i+2],"big");sz=int.from_bytes(body[i+2:i+4],"big");i+=4
                if i+sz>end:break
                if tag==51 and sz>=4:
                    n=int.from_bytes(body[i:i+2],"big");observed["TLS 密钥建立"]=GROUP.get(n,f"组 {n}")
                i+=sz
    ctx._msg_callback=handshake
    conn=http.client.HTTPSConnection(p.hostname,p.port or 443,context=ctx,timeout=8)
    try:
        conn.connect();tls=conn.sock;ver=tls.version();cipher=tls.cipher()[0]
        cert=x509.Certificate.load(tls.getpeercert(binary_form=True));key=cert.public_key
        observed["TLS 叶证书公钥"]=key.algorithm+" "+str(key.bit_size)+" bit"
        observed["TLS 叶证书签发签名"]=cert["signature_algorithm"]["algorithm"].native
        status="未取得 HTTP 响应"
        try:
            conn.request("HEAD",p.path or "/",headers={"User-Agent":"Mac-Crypto-Inventory/1","Connection":"close"})
            status="HTTP "+str(conn.getresponse().status)
        except (OSError,http.client.HTTPException) as exc:status=type(exc).__name__
        detail=f"独立匿名 HEAD；{ver}；{cipher}；{status}。认证使用本机 CA 文件。"
        store.add(url,"API","TLS 套件",cipher,kind="指定入口独立实测",source=url,detail=detail,pq="不适用")
        for purpose in ("TLS 密钥建立","TLS 服务端握手签名","TLS 叶证书公钥","TLS 叶证书签发签名"):
            store.add(url,"API",purpose,observed.get(purpose,""),kind="指定入口独立实测",source=url,detail=detail)
    except (OSError,ValueError,http.client.HTTPException) as e:store.note(url,"入口实测失败",str(e))
    finally:conn.close()
