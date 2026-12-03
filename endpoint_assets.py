#!/usr/bin/env python3
"""盘点 macOS 本地公开证书、配置、依赖和资产元数据，按时间保存 JSON。"""
import argparse
import datetime as dt
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

HOME = Path.home()
HERE = Path(__file__).resolve().parent
OPENSSL = "/usr/bin/openssl"


def run(*cmd, data=None, timeout=30):
    return subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, env={**os.environ, "LC_ALL": "C"})


def lines(cmd, pattern):
    result = run(*cmd)
    return [s.strip() for s in result.stdout.decode(errors="replace").splitlines()
            if re.search(pattern, s, re.I)]


def cert_details(cert, form):
    result = run(OPENSSL, "x509", "-inform", form, "-noout", "-text", "-fingerprint", "-sha256", data=cert)
    text = result.stdout.decode(errors="replace")
    def match(pattern):
        item = re.search(pattern, text, re.I)
        return item[1].strip() if item else ""
    return {"public_key": match(r"Public Key Algorithm: *([^\n]+)"),
            "bits": match(r"Public.Key: *\((\d+) bit"),
            "curve": match(r"ASN1 OID: *([^\n]+)"),
            "issuer_signature": match(r"Signature Algorithm: *([^\n]+)"),
            "fingerprint": match(r"Fingerprint=([^\n]+)"), "parsed": result.returncode == 0}


def keychains():
    stores = {"系统根": "/System/Library/Keychains/SystemRootCertificates.keychain",
              "系统": "/Library/Keychains/System.keychain", "用户登录": str(HOME/"Library/Keychains/login.keychain-db")}
    out = {}
    for name, store in stores.items():
        r = run("/usr/bin/security", "find-certificate", "-a", "-p", store)
        certs = re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", r.stdout, re.S)
        out[name] = {"query_status": r.returncode, "certificates": [cert_details(c, "PEM") for c in certs]}
    return out


def applications():
    assets = []
    with tempfile.TemporaryDirectory() as scratch:
        for app in sorted(Path("/Applications").glob("*.app")):
            path = app / "Contents/Info.plist"
            if not path.is_file():
                path = app / "Wrapper/iTunesMetadata.plist"
            info = plistlib.loads(path.read_bytes()) if path.is_file() else {}
            prefix = str(Path(scratch)/str(len(assets))) + "-"
            r = run("/usr/bin/codesign", "-dv", "--extract-certificates="+prefix, str(app))
            leaf = Path(prefix+"0")
            assets.append({"name": app.name, "version": info.get("CFBundleShortVersionString",info.get("bundleShortVersionString","")),
                           "leaf": cert_details(leaf.read_bytes(), "DER") if leaf.exists() else None,
                           "display_status": r.returncode,
                           "ad_hoc": b"Signature=adhoc" in r.stderr})
    return assets


def ssh():
    r = run("/usr/bin/ssh", "-G", "localhost")
    algs = [x for x in r.stdout.decode().splitlines() if x.startswith(("hostkeyalgorithms ", "kexalgorithms ", "pubkeyacceptedalgorithms "))]
    directory = HOME/".ssh"
    public = {}
    for p in directory.glob("*.pub"):
        record = run("/usr/bin/ssh-keygen", "-lf", str(p))
        words = record.stdout.decode(errors="replace").split()
        if len(words) >= 3:
            public[p.name] = {"bits": words[0], "kind": words[-1].strip("()")}
    known = Counter()
    p = directory/"known_hosts"
    if p.exists():
        for line in p.read_text(errors="replace").splitlines():
            words = line.split()
            if words and not line.lstrip().startswith("#"):
                pos = 2 if words[0].startswith("@") else 1
                if len(words)>pos:
                    known[words[pos]] += 1
    return {"client": run("/usr/bin/ssh", "-V").stderr.decode().strip(),
            "effective_localhost": algs, "public_files": public, "known_hosts_records": known,
            "system_kex_config": lines(["/usr/bin/awk", "/^KexAlgorithms/", "/etc/ssh/crypto.conf"],".")}


PACKAGE = re.compile(r"^(?:openssl(?:-sys|-src)?|rustls(?:-webpki|-pki-types)?|ring|aws-lc-(?:rs|sys)|native-tls|libssh2(?:-sys)?|ssh2|cryptography|pyopenssl|paramiko|bcrypt|pynacl|pycryptodome|golang.org/x/crypto|node-forge|jose|jsonwebtoken|elliptic|tweetnacl|pg|postgres|mysql2|redis|sqlcipher|sqlite3|better-sqlite3|sqlalchemy|psycopg\w*|asyncpg|@aws-sdk/client-kms|@noble/(?:curves|post-quantum))$",re.I)


def dependencies(work):
    rg = shutil.which("rg")
    if not rg:
        return {"status":"rg unavailable"}
    r = run(rg,"--files","--hidden","-g","!**/{.git,node_modules,.venv,venv,target,dist,vendor,.cache}/**",str(work))
    out = {}
    for name in r.stdout.decode(errors="replace").splitlines():
        p = Path(name)
        if p.name not in ("go.sum","Cargo.lock","uv.lock","package-lock.json","pnpm-lock.yaml","yarn.lock") and not re.fullmatch(r"requirements[^/]*\.txt",p.name):
            continue
        data=p.read_text(errors="replace")
        hits=[]
        if p.name=="package-lock.json":
            for path, spec in json.loads(data).get("packages",{}).items():
                pkg=path.split("node_modules/")[-1]
                if PACKAGE.fullmatch(pkg):
                    hits.append(pkg+" "+str(spec.get("version","")))
        elif p.name in ("Cargo.lock","uv.lock"):
            for pkg,ver in re.findall(r'(?m)^name = "([^"]+)"\nversion = "([^"]+)"',data):
                if PACKAGE.fullmatch(pkg): hits.append(pkg+" "+ver)
        elif p.name=="go.sum":
            for row in data.splitlines():
                words=row.split()
                if len(words)>=2 and PACKAGE.fullmatch(words[0]): hits.append(words[0]+" "+words[1].split("/")[0])
        elif p.name.startswith("requirements"):
            for row in data.splitlines():
                m=re.match(r"^\s*([\w.-]+)\s*([=~<>!\d.,*]*)",row)
                if m and PACKAGE.fullmatch(m[1]): hits.append(m[1]+m[2])
        else:
            hits=["格式未解析"]
        out[str(p.relative_to(work))]=sorted(set(hits))
    return {"status":r.returncode,"manifests":out}


def firmware():
    board=lines(["/usr/sbin/ioreg","-rd1","-c","IOPlatformExpertDevice"],'"target-type"')
    target=re.search(r'<"([a-zA-Z0-9]+)">',board[0]) if board else None
    records=[]
    if target:
        for path in Path("/System/Volumes/Preboot").glob("*/restore/apticket."+target[1].lower()+"ap.im4m"):
            output=run(OPENSSL,"asn1parse","-inform","DER","-in",str(path))
            oids=re.findall(r"prim: OBJECT\s+:([^\n]+)",output.stdout.decode(errors="replace"))
            records.append({"file":path.name,"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
                            "algorithm_identifiers":sorted({s for s in oids if re.search(r"rsa|ecdsa|ecPublic|ed25519",s,re.I)})})
    return {"board":target[1] if target else "", "hardware":lines(["/usr/sbin/system_profiler","SPHardwareDataType"],
              "System Firmware Version|OS Loader Version|Model Identifier|Chip:"),"restore_manifests":records}


def storage():
    db=HOME/".open-webui"
    files={}
    for p in db.glob("webui.db*"):
        if p.is_file() and (p.name=="webui.db" or p.name.startswith("webui.db.bak")):
            with p.open("rb") as f:
                files[p.name]={"sqlite_header":f.read(16)==b"SQLite format 3\0","bytes":p.stat().st_size}
    tm=run("/usr/bin/tmutil","destinationinfo")
    return {"filevault":lines(["/usr/bin/fdesetup","status"],"FileVault"),
            "time_machine":("无已配置目的地" if b"No destinations configured" in tm.stdout+tm.stderr else
                            "存在目的地，需核对包装策略" if tm.returncode==0 and tm.stdout.strip() else "不可见"),
            "tm_running":lines(["/usr/bin/tmutil","status"],"Running ="),"database_and_backup":files}


def collect(work):
    libs={}
    for base in (Path("/opt/homebrew/Cellar"),Path("/usr/local/Cellar")):
        if base.is_dir():
            for p in base.iterdir():
                if re.fullmatch(r"(openssl(@[0-9.]+)?|gnutls|libgcrypt|libssh2?|liboqs|sqlite|gnupg|p11-kit|restic|rclone|kopia|openvpn|postgresql(@\d+)?|mysql)",p.name):
                    libs[p.name]=sorted(v.name for v in p.iterdir() if v.is_dir())
    vpn=lines(["/usr/sbin/scutil","--nc","list"],r"\((?:Connected|Disconnected|Connecting)\)")
    return {"collected":dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "macOS":lines(["/usr/bin/sw_vers"],"."),"firmware":firmware(),"ssh":ssh(),
            "vpn_network_services":[re.sub(r"\b[\da-fA-F-]{36}\b","[id]",v) for v in vpn],
            "storage":storage(),"keychains":keychains(),"applications":applications(),
            "homebrew":libs,"work_manifests":dependencies(work)}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path,default=HOME/"Work")
    parser.add_argument("--out",type=Path,default=HERE/"reports"/"assets")
    args=parser.parse_args()
    data=collect(args.work)
    args.out.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=args.out,mode="w",encoding="utf-8",delete=False,
                                    prefix="assets-"+dt.datetime.now().strftime("%Y%m%d-%H%M%S-"),suffix=".json") as f:
        json.dump(data,f,ensure_ascii=False,indent=2)
        print(f.name)
