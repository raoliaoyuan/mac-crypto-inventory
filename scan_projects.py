"""Inspect explicitly selected local repositories, manifests and crypto call sites."""
import base64
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
import xml.etree.ElementTree as ET

from scan_assets import PACKAGE, SKIP, attempt, limited, where

RULES=[
 (r'generateKeyPairSync\s*\(\s*["\x27]ed25519|(?:ed25519|Ed25519PrivateKey)\.(?:GenerateKey|from_private_bytes|generate|Sign|Verify)\s*\(',"设备或业务签名","Ed25519"),
 (r'createSign\s*\(\s*["\x27]RSA-SHA256|Algorithm\.RSA256\s*\(|Signature\.getInstance\s*\(\s*"SHA256withRSA',"业务签名","RSA SHA256"),
 (r'createVerify\s*\(\s*\x22RSA-SHA256|rsa\.VerifyPKCS1v15\s*\(',"业务验签","RSA PKCS1"),
 (r'rsa\.(?:DecryptOAEP|EncryptOAEP)\s*\(|Cipher\.getInstance\s*\(\s*"RSA/ECB/OAEP',"公钥加解密","RSA-OAEP"),
 (r'Curve25519\.KeyAgreement\.(?:PrivateKey|PublicKey)|ecdh\.X25519\s*\(',"密钥协商","X25519"),
 (r'P256\.KeyAgreement\.|ecdh\.P256\s*\(',"密钥协商","secp256r1"),
 (r'P256\.Signing\.',"签名或验签","ECDSA P-256"),
 (r'\b(?:wrapKey|unwrapKey|GenerateDataKey|ReEncrypt|WrapKey|UnwrapKey)\s*\(',"密钥包装或 KMS API",""),
 (r'\.createTimeline\s*\(',"快照或时间线 API 候选",""),
 (r'\b(?:mlkem768|ml_kem_768)\.(?:encapsulate|decapsulate|Encapsulate|Decapsulate)\s*\(',"密钥封装","ML-KEM-768"),
]
RULES=[(re.compile(p),use,alg) for p,use,alg in RULES]
SUFFIX={".go",".py",".ts",".tsx",".js",".mjs",".java",".swift",".kt",".rs",".cs",".c",".cpp"}
MANIFEST={"go.sum","Cargo.lock","uv.lock","package-lock.json","pnpm-lock.yaml","yarn.lock","pom.xml"}

def manifest_hits(p,text):
    if p.name=="package-lock.json":
        for key,v in json.loads(text).get("packages",{}).items():
            name=key.rsplit("node_modules/",1)[-1]
            if PACKAGE.fullmatch(name):yield name,str(v.get("version",""))
    elif p.name in ("Cargo.lock","uv.lock"):
        for v in tomllib.loads(text).get("package",[]):
            if PACKAGE.fullmatch(v.get("name","")):yield v["name"],v.get("version","")
    elif p.name=="pom.xml":
        root=ET.fromstring(text)
        for dep in root.findall(".//{*}dependency"):
            name=dep.findtext("{*}artifactId","")
            if PACKAGE.fullmatch(name) or name in ("spring-security-crypto","bcprov-jdk18on","postgresql"):
                yield name,dep.findtext("{*}version","")
    else:
        for line in text.splitlines():
            if p.name=="go.sum":
                parts=line.split()
                if len(parts)>1 and PACKAGE.fullmatch(parts[0]):yield parts[0],parts[1].split("/")[0]
            elif p.name.startswith("requirements"):
                m=re.match(r'^\s*([\w.-]+)\s*([=<>~!\d.,*]*)',line)
                if m and PACKAGE.fullmatch(m[1]):yield m[1],m[2]
            else:
                m=re.match(r'^\s*["\x27]?(@?[\w./-]+)@(?:npm:)?([\d~^][\w.*~^+-]*)',line)
                if m and PACKAGE.fullmatch(m[1]):yield m[1],m[2]

def git_commits(store,repo,limit):
    exe=shutil.which("git")
    if not exe:return store.note("Git","缺少 git","跳过提交签名。")
    if exe=="/usr/bin/git" and subprocess.run(["/usr/bin/xcode-select","-p"],capture_output=True).returncode:
        return store.note("Git","缺少开发工具","跳过系统 Git 启动器。")
    def git(*args):
        p=subprocess.run([exe,"--no-optional-locks","-C",str(repo),*args],capture_output=True,timeout=20,
                         env={**os.environ,"GIT_ALLOW_PROTOCOL":"","GIT_NO_LAZY_FETCH":"1","GIT_TERMINAL_PROMPT":"0"})
        if p.returncode:raise ValueError("未读取到 Git 对象或 HEAD")
        return p.stdout
    def sshfield(b):
        n=int.from_bytes(b[:4],"big")
        if len(b)<4+n:raise ValueError("SSH 签名长度无效")
        return b[4:4+n],b[4+n:]
    ids=git("rev-list",f"--max-count={limit}","HEAD").decode().splitlines()
    for h in ids:
        if int(git("cat-file","-s",h))>4<<20:continue
        obj=git("cat-file","commit",h)
        m=re.search(rb'^gpgsig (-----BEGIN (PGP|SSH) SIGNATURE-----\n(?: [^\n]*\n)*? -----END \2 SIGNATURE-----)\n',obj.split(b'\n\n',1)[0]+b'\n',re.M)
        if not m:continue
        armor=m[1].replace(b'\n ',b'\n')+b'\n';category="签名对象"
        if m[2]==b'SSH':
            b=base64.b64decode(b''.join(armor.splitlines()[1:-1]));alg=""
            if b[:10]==b'SSHSIG'+bytes.fromhex("00000001"):
                b=b[10:]
                for _ in range(4):_,b=sshfield(b)
                blob,_=sshfield(b);alg=sshfield(blob)[0].decode()
                with tempfile.NamedTemporaryFile() as f:
                    f.write(armor);f.flush()
                    verified=subprocess.run(["/usr/bin/ssh-keygen","-Y","check-novalidate","-n","git","-s",f.name],
                        input=obj[:m.start()]+obj[m.end():],capture_output=True,timeout=8)
                if not verified.returncode:category="SSH 数学验签通过"
        else:
            alg="";exe_gpg=shutil.which("gpg")
            if exe_gpg:
                with tempfile.TemporaryDirectory() as gh:
                    out=subprocess.run([exe_gpg,"--homedir",gh,"--no-options","--batch","--list-packets"],
                        input=armor,capture_output=True,timeout=10,env={**os.environ,"LC_ALL":"C"}).stdout
                num=re.search(rb':signature packet: algo (\d+)',out)
                alg={1:"OpenPGP RSA",3:"OpenPGP RSA",17:"DSA",19:"ECDSA",22:"EdDSA（旧编码）",27:"Ed25519"}.get(int(num[1]),"") if num else ""
            else:store.note("OpenPGP","缺少 gpg","已记录带签名的提交，PGP 算法待核实。")
        store.add("Git / "+where(repo),"签名","提交签名",alg,kind=category,source=h,detail="本地历史对象；作者或签名者可能来自上游，签名者信任另查。")
    store.note(where(repo),"Git 已取样",f"HEAD 最近 {len(ids)} 个提交。")

def project(store,root,git_count):
    totals=collections.Counter();repos={root:root}
    def err(exc):store.note(where(root),"项目读取受限",str(exc))
    for folder,dirs,files in os.walk(root,onerror=err):
        d=Path(folder);repo=repos.pop(d,root)
        if ".git" in dirs or ".git" in files:
            repo=d
            if git_count:attempt(store,where(d),git_commits,store,d,git_count)
        dirs[:]=[n for n in dirs if n not in SKIP and not n.startswith(".") and not (d/n).is_symlink()]
        for n in dirs:repos[d/n]=repo
        app="项目 / "+where(repo)
        for n in files:
            p=d/n;is_manifest=n in MANIFEST or (n.startswith("requirements") and n.endswith(".txt"))
            if p.is_symlink() or (not is_manifest and p.suffix not in SUFFIX):continue
            try:
                maxbytes=(12 if is_manifest else 1)<<20
                if p.stat().st_size>maxbytes:totals["超过大小上限"]+=1;continue
                text=limited(p,maxbytes).decode("utf-8",errors="replace")
                if is_manifest:
                    totals["依赖清单"]+=1
                    for pkg,ver in sorted(set(manifest_hits(p,text))):
                        store.add(app,"SDK","构建依赖",kind="清单或锁文件",source=where(p),detail=pkg+" "+ver+"；调用方式与部署版本待核实。")
                else:
                    totals["源码文件"]+=1
                    for pattern,use,alg in RULES:
                        for match in pattern.finditer(text):
                            line=text.count("\n",0,match.start())+1
                            store.add(app,"SDK",use,alg,kind="源码模式命中",source=where(p)+":"+str(line),
                                      detail="仅保留路径和行号。注释、测试和未部署分支亦可能匹配，需结合运行证据。")
            except (OSError,ValueError,KeyError,ET.ParseError) as exc:store.note(where(p),"项目记录未解析",type(exc).__name__)
    store.note(where(root),"项目遍历完成",str(dict(totals)))
