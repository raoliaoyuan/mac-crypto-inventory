"""Local public metadata. Only user-selected project roots are searched for source."""
import base64
import collections
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from xml.parsers.expat import ExpatError

from asn1crypto import algos, cms, keys, pem, x509
from endpoint_assets import firmware, keychains, ssh, storage, PACKAGE
from scan_report import UNKNOWN

HOME=Path.home()
SKIP={".git","node_modules",".venv","venv","dist","build","target","vendor",".cache",".gradle","__pycache__","Pods"}
def where(p):
    try:return "~/"+str(Path(p).relative_to(HOME))
    except ValueError:return str(p)

def limited(p,limit):
    if p.stat().st_size>limit:raise ValueError("文件超过解析上限")
    with p.open("rb") as f:
        data=f.read(limit+1)
    if len(data)>limit:raise ValueError("文件超过解析上限")
    return data

def info_plist(p):
    try:return plistlib.loads(limited(p,4<<20))
    except (plistlib.InvalidFileException,ValueError,ExpatError):
        r=subprocess.run(["/usr/bin/plutil","-convert","xml1","-o","-",str(p)],capture_output=True,timeout=5)
        return plistlib.loads(r.stdout) if not r.returncode else {}

def macho_signature(exe):
    with exe.open("rb") as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as m:
        start=0;magic=m[:4]
        if magic in (bytes.fromhex("cafebabe"),bytes.fromhex("cafebabf")):
            wide=magic[-1]==191
            options=[]
            for i in range(min(struct.unpack_from(">I",m,4)[0],64)):
                pos=8+i*(32 if wide else 20);cpu=struct.unpack_from(">I",m,pos)[0]
                offset=struct.unpack_from(">Q" if wide else ">I",m,pos+8)[0];options.append((cpu,offset))
            if not options:return None
            want=0x100000C if platform.machine()=="arm64" else 0x1000007
            start=next((o for c,o in options if c==want),options[0][1])
        magic,cpu,_,_,count=struct.unpack_from("<5I",m,start)
        if magic not in (0xfeedfacf,0xfeedface):return None
        pos=start+(32 if magic==0xfeedfacf else 28)
        for _ in range(min(count,65536)):
            cmd,size=struct.unpack_from("<II",m,pos)
            if size<8:return None
            if cmd==0x1d:
                sup=start+struct.unpack_from("<I",m,pos+8)[0]
                marker,_,slots=struct.unpack_from(">III",m,sup)
                if marker!=0xfade0cc0:return None
                for j in range(min(slots,4096)):
                    slot,offset=struct.unpack_from(">II",m,sup+12+8*j)
                    if slot!=0x10000:continue
                    marker,length=struct.unpack_from(">II",m,sup+offset)
                    if marker==0xfade0b01 and 8<length<=16<<20 and sup+offset+length<=len(m):
                        return m[sup+offset+8:sup+offset+length]
                return None
            pos+=size

def cms_signers(der):
    signed=cms.ContentInfo.load(der)["content"]
    certs=[x.chosen for x in signed["certificates"] if x.name=="certificate"]
    for signer in signed["signer_infos"]:
        alg=signer["signature_algorithm"]["algorithm"].native;digest=signer["digest_algorithm"]["algorithm"].native
        sid=signer["sid"];cert=None
        if sid.name=="issuer_and_serial_number":
            cert=next((c for c in certs if c.serial_number==sid.chosen["serial_number"].native and c.issuer==sid.chosen["issuer"]),None)
        if sid.name=="subject_key_identifier":cert=next((c for c in certs if c.key_identifier==sid.native),None)
        yield alg+" / "+digest,cert

def parse_bundle(store,p,owner=None):
    app=owner or p.stem;info={};exe=p
    if p.is_dir():
        infofile=p/"Contents/Info.plist"
        if not infofile.exists():
            store.add(app,"签名","制品清单",kind="安装目录",source=where(p),detail="未取得可解析的包元数据。");return
        info=info_plist(infofile);name=info.get("CFBundleExecutable","")
        if Path(name).name!=name or not name:raise ValueError("缺少可执行文件名")
        exe=p/"Contents/MacOS"/name
        for key in ("SUPublicEDKey","SUPublicDSAKeyFile"):
            if not info.get(key):continue
            path=infofile
            if key=="SUPublicEDKey":
                if len(base64.b64decode(info[key],validate=True))!=32:continue
                alg="Ed25519"
            else:
                name=info[key]
                if Path(name).name!=name:continue
                path=p/"Contents/Resources"/name;raw=limited(path,65536)
                _,_,der=pem.unarmor(raw);pub=keys.PublicKeyInfo.load(der);alg=f"{pub.algorithm} {pub.bit_size} bit"
            store.add(app,"签名","更新包验签公钥",alg,kind="更新器配置",source=where(path),detail=key+"；实际更新或回退路径待核实。")
    detached=p/"Contents/_CodeSignature/CodeSignature"
    der=limited(detached,16<<20) if detached.is_file() else macho_signature(exe)
    version=str(info.get("CFBundleShortVersionString",""));purpose="组件发布签名" if owner else "软件发布签名"
    if not der:
        store.add(app,"签名",purpose,kind="安装制品",source=where(p),detail=f"{version} 未取得 CMS；可能为临时签名、无签名或格式不支持。")
        return
    for alg,cert in cms_signers(der):
        pub=(f"{cert.public_key.algorithm} {cert.public_key.bit_size} bit" if cert is not None else "未匹配")
        detail=f"{version}；签名者公钥 {pub}；检查所选切片或包级 CMS 元数据。"
        store.add(app,"签名",purpose,alg,kind="CMS SignerInfo",source=where(p),detail=detail)
        if cert is not None:
            store.add(app,"签名","签发者对叶证书签名",cert.signature_algo+" / "+cert.hash_algo,kind="签名者证书",source=where(p),
                      detail="SHA-256 "+hashlib.sha256(cert.dump()).hexdigest())

def attempt(store,label,fn,*args):
    try:return fn(*args)
    except (OSError,ValueError,KeyError,TypeError,IndexError,struct.error,subprocess.SubprocessError,zipfile.BadZipFile,OverflowError,AttributeError,ExpatError) as exc:
        store.note(label,"部分不可读或未解析",str(exc)[:360])

def bundles(store):
    roots=[Path("/Applications"),Path("/Applications/Utilities"),Path("/System/Applications"),
           Path("/System/Applications/Utilities"),HOME/"Applications",Path("/Library/Application Support/Microsoft/MAU2.0")]
    seen=set()
    for root in roots:
        for p in sorted(root.glob("*.app")):
            if p.resolve() in seen:continue
            seen.add(p.resolve());attempt(store,where(p),parse_bundle,store,p)
            def onerror(err):store.note(where(p),"组件目录不可读",str(err))
            for folder,dirs,_ in os.walk(p/"Contents",onerror=onerror):
                d=Path(folder);depth=len(d.relative_to(p).parts)
                dirs[:]=[n for n in dirs if depth<10 and not n.startswith(".") and n not in SKIP and
                         not n.endswith((".lproj",".bundle",".assets",".dSYM")) and not (d/n).is_symlink()]
                for n in dirs:
                    child=d/n
                    if child.suffix not in (".app",".xpc",".appex",".systemextension") or child.resolve() in seen:continue
                    seen.add(child.resolve());attempt(store,where(child),parse_bundle,store,child,p.stem)
    for root in [Path("/Library/PrivilegedHelperTools"),Path("/Library/Extensions")]:
        if root.is_dir():
            for p in root.iterdir():
                if p.is_file() or p.suffix==".kext":attempt(store,where(p),parse_bundle,store,p)
    store.note("应用和组件","已检查","应用与实用工具目录、用户应用、选定系统级组件和更新器；嵌套目录最多十层，跳过资源包、依赖树和目录链接。")

def b64(s):return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
def cbor(data):
    f=io.BytesIO(data)
    def take(depth=0):
        if depth>16:raise ValueError("CBOR 嵌套过深")
        v=f.read(1)[0];major=v>>5;n=v&31
        if 24<=n<=27:n=int.from_bytes(f.read(1<<(n-24)),"big")
        elif n>=28:raise ValueError("未支持的不定长 CBOR")
        if major==0:return n
        if major==1:return -1-n
        if major in (2,3):
            if n>len(data):raise ValueError("CBOR 长度异常")
            return f.read(n)
        if major in (4,5) and n>4096:raise ValueError("CBOR 容器过大")
        if major==4:return [take(depth+1) for _ in range(n)]
        if major==5:return {take(depth+1):take(depth+1) for _ in range(n)}
        if major==6:return (n,take(depth+1))
        if major==7 and n==22:return None
        raise ValueError("未支持的 COSE 编码")
    return take()

def chromium_ext(store,p,app):
    data=json.loads(limited(p,8<<20));root=p.parent.parent
    mf=json.loads(limited(root/"manifest.json",2<<20))
    for block in data:
        for sig in block.get("signed_content",{}).get("signatures",[]):
            if not sig.get("signature") or not sig.get("protected"):continue
            alg=json.loads(b64(sig["protected"])).get("alg","")
            store.add(app,"签名","扩展内容签名",alg,kind="JWS 受保护算法头",source=where(p),
                      detail=f"{root.parent.name}，版本 {mf.get('version','')}；仅确认留存制品，未验证商店签名或启用状态。")

def firefox_ext(store,p):
    with zipfile.ZipFile(p) as z:
        def read(name):
            if z.getinfo(name).file_size>8<<20:raise ValueError("签名元数据过大")
            return z.read(name)
        files=set(z.namelist())
        if "META-INF/mozilla.rsa" in files:
            der=read("META-INF/mozilla.rsa");ok=False
            if "META-INF/mozilla.sf" in files:
                with tempfile.NamedTemporaryFile() as sf:
                    sf.write(read("META-INF/mozilla.sf"));sf.flush()
                    ok=subprocess.run(["/usr/bin/openssl","cms","-verify","-binary","-noverify","-inform","DER","-content",sf.name,"-out","/dev/null"],
                                      input=der,capture_output=True,timeout=8).returncode==0
            for alg,_ in cms_signers(der):
                store.add("Firefox","签名","扩展包 CMS 签名",alg,kind="CMS 数学验签通过" if ok else "签名结构",source=where(p),detail="检查 .sf 签名；包完整性、信任链与启用状态另查。")
        if "META-INF/cose.sig" in files:
            tag,fields=cbor(read("META-INF/cose.sig"))
            if tag!=98:raise ValueError("非 COSE_Sign")
            for protected,_,signature in fields[3]:
                h=cbor(protected);n=h[1];alg={-7:"ECDSA SHA256",-35:"ECDSA SHA384",-36:"ECDSA SHA512",-37:"RSA-PSS SHA256"}.get(n,f"COSE {n}")
                checked=False
                if isinstance(h.get(4),bytes):
                    k=x509.Certificate.load(h[4]).public_key
                    alg+=" / "+str(k.algorithm)+" "+str(k.bit_size)+" bit"
                    if n==-7 and k.algorithm=="ec" and len(signature)==64 and fields[2] is None and "META-INF/cose.manifest" in files:
                        def bstr(v):
                            n=len(v)
                            if n<24:return bytes([64+n])+v
                            size=1 if n<256 else 2 if n<65536 else 4
                            return bytes([{1:88,2:89,4:90}[size]])+n.to_bytes(size,"big")+v
                        # Firefox XPI Autograph serializes nil external_aad as CBOR null.
                        payload=b'\x85\x69Signature'+bstr(fields[0])+bstr(protected)+b'\xf6'+bstr(read("META-INF/cose.manifest"))
                        der=algos.DSASignature({"r":int.from_bytes(signature[:32],"big"),"s":int.from_bytes(signature[32:],"big")}).dump()
                        with tempfile.TemporaryDirectory() as tmp:
                            pub=Path(tmp)/"public.pem";sig=Path(tmp)/"sig.der"
                            pub.write_bytes(pem.armor("PUBLIC KEY",k.dump()));sig.write_bytes(der)
                            checked=subprocess.run(["/usr/bin/openssl","dgst","-sha256","-verify",str(pub),"-signature",str(sig)],
                                                   input=payload,capture_output=True,timeout=8).returncode==0
                store.add("Firefox","签名","扩展包 COSE 签名",alg,kind="COSE 数学验签通过" if checked else "签名结构",source=where(p),detail="COSE 清单验签与已启用版本、证书链信任分别取证。")
        if not {"META-INF/mozilla.rsa","META-INF/cose.sig"}&files:store.note(where(p),"未解析","没有匹配的扩展签名结构")

def extensions(store):
    support=HOME/"Library/Application Support"
    for name,d in [("Google Chrome","Google/Chrome"),("Microsoft Edge","Microsoft Edge"),("Brave","BraveSoftware/Brave-Browser"),("Chromium","Chromium")]:
        for p in (support/d).glob("*/Extensions/*/*/_metadata/verified_contents.json"):attempt(store,where(p),chromium_ext,store,p,name)
    for p in (support/"Firefox/Profiles").glob("**/*.xpi"):attempt(store,where(p),firefox_ext,store,p)
    store.note("浏览器扩展","已枚举","当前用户 Chrome、Edge、Brave、Chromium、Firefox 的可见本地版本目录。")

def local_platform(store):
    for name,v in keychains().items():
        store.note("钥匙串 "+name,"查询返回 "+str(v["query_status"]),f"可见公开证书 {len(v['certificates'])} 张。信任材料无法直接归属到具体会话。")
        for cert in v["certificates"]:
            for role,alg in [("证书公钥"," ".join(str(cert[k]) for k in ("public_key","bits","curve")).strip()),("证书签发签名",cert["issuer_signature"])]:
                store.add(name+"钥匙串","密钥",role,alg,kind="公开证书",source=cert["fingerprint"])
    s=ssh()
    for name,r in s["public_files"].items():
        store.add("OpenSSH","密钥","用户身份公钥",r["kind"],kind="公开文件",detail=str(r["bits"])+" bit",source="~/.ssh/"+name)
    for alg,n in s["known_hosts_records"].items():
        store.add("OpenSSH","密钥","缓存主机公钥",alg,kind="已缓存公钥",detail=f"{n} 条；无法推断当前会话签名。",source="~/.ssh/known_hosts")
    for line in s["effective_localhost"]:
        typ,_,values=line.partition(" ")
        for i,alg in enumerate(values.split(","),1):
            store.add("OpenSSH","密钥","localhost 可选 "+typ,alg,kind="客户端配置",detail=f"顺序 {i}；不是协商证据。",source="ssh -G localhost")
    fw=firmware()
    for manifest in fw["restore_manifests"]:
        for alg in manifest["algorithm_identifiers"]:store.add("macOS 恢复固件","签名","恢复票据算法标识",alg,kind="制品 OID",source=manifest["file"],detail=manifest["sha256"]+"；启动链待确认。")
    st=storage();store.note("卷与备份","系统配置"," / ".join(st["filevault"]+[st["time_machine"]]))
    for name,db in st["database_and_backup"].items():
        store.add("Open WebUI","密钥","数据库/备份密钥包装",kind="文件头",source="~/.open-webui/"+name,detail=f"SQLite 文件头 {db['sqlite_header']}；字段加密和包装算法未知。")
    store.note("密钥包装","待核实","文件头或卷加密状态不能证明 DEK/KEK 包装算法。云端 KMS 与恢复事件需另取证。")
