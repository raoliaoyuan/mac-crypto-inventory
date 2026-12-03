"""Evidence storage and portable Excel output for the Mac inventory."""
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
import os
import re
import sqlite3
import threading
import time

import xlsxwriter

UNKNOWN = "待核实"

def stamp(ts):
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")

def classify(algorithm):
    a = re.sub(r"[ _-]", "", algorithm.lower())
    classical = ("x25519", "curve25519", "x448", "rsa", "ecdsa", "ecpublickey", "ed25519",
                 "ed448", "secp", "nistp", "sshdss", "dsa", "ecdhe", "ffdhe", "diffiehellman")
    pq = ("mlkem", "mldsa", "slhdsa")
    if any(x in a for x in pq):
        return "混合 PQC" if any(x in a for x in classical) else "PQC"
    if any(x in a for x in ("kyber", "sntrup", "dilithium")):
        return "含后量子组件（另核规范）"
    if (any(x in a for x in classical) or a.startswith(("sha256withec","eddsa"))
            or re.match(r"^(?:rs|es|ps)(?:256|384|512)\b",a) or re.match(r"^ec(?:256|384|521)bit",a)):
        return "否"
    if a.startswith(("aes","chacha20","sha1","sha256","sha384","sha512","hmac","hkdf")):
        return "不适用"
    return UNKNOWN

class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("""
          CREATE TABLE evidence(app, area, purpose, algorithm, pq, kind, detail, source, first REAL, last REAL, n INTEGER,
             UNIQUE(app,area,purpose,algorithm,pq,kind,detail,source));
          CREATE TABLE sockets(ts REAL, local, peer, app);
          CREATE INDEX sock_pair ON sockets(local,peer,ts);
          CREATE TABLE handshakes(raw);
          CREATE TABLE coverage(section, status, note, UNIQUE(section,status,note));
        """)
    def add(self, app, area, purpose, algorithm="", *, kind, detail="", source="", pq=None, when=None):
        ts = time.time() if when is None else when
        with self.lock:
            self.db.execute("""INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?,?,1)
               ON CONFLICT DO UPDATE SET first=min(first,excluded.first),last=max(last,excluded.last),n=n+1""",
               (app or "未归属",area,purpose,algorithm or "未取得",pq or classify(algorithm),kind,detail,str(source),ts,ts))
    def note(self, section, status, note):
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO coverage VALUES(?,?,?)",(section,status,str(note)))
    def commit(self):
        with self.lock:
            self.db.commit()

def write_report(store, filename, meta):
    partial = filename.with_suffix(".partial")
    book = xlsxwriter.Workbook(partial, {"constant_memory":True,"strings_to_formulas":False,
                                        "strings_to_urls":False,"tmpdir":str(filename.parent)})
    title = book.add_format({"bold":True,"font_size":16,"font_color":"#233B50"})
    caption = book.add_format({"italic":True,"font_color":"#366580"})
    header = book.add_format({"bold":True,"bg_color":"#25465A","font_color":"#FFFFFF","valign":"vcenter"})
    tags = {k:book.add_format({"bg_color":c}) for k,c in
            [("否","#FBE8DE"),("混合 PQC","#DDF2E6"),("PQC","#DDF2E6"),(UNKNOWN,"#EEEEEE")]}
    def sheet(name, note, columns, widths):
        s=book.add_worksheet(name);s.hide_gridlines(2);s.freeze_panes(4,1)
        s.write(0,0,name,title);s.write(1,0,note,caption);s.write_row(3,0,columns,header)
        for col,w in enumerate(widths):s.set_column(col,col,w)
        return s
    summary=sheet("应用密码使用统计","按本次设备和证据归属汇总。空白表示本次没有相应证据；套接字不等于握手。",
        ["应用、项目或服务","领域","传统公钥算法","后量子或混合算法","传统证据行","混合或后量子证据行","待核实证据行","证据总行数"],
        [42,60,95,50,18,25,20,19])
    columns=["应用、项目或服务","领域","密码用途","观测算法","是否 PQC","证据类别","事实及限制","本机来源或流标识","首次记录（本地）","末次记录（本地）","观察次数"]
    counts=defaultdict(Counter);areas=defaultdict(set);algs=defaultdict(lambda:defaultdict(set))
    base_names={"通信":"通信证据","API":"网页与API","SDK":"SDK与源码","签名":"签名与更新","密钥":"密钥及存储"}
    tables={};numbers=Counter()
    for category,name in base_names.items():
        tables[category]=sheet(name,"每行按对象、用途和证据去重；观察次数仅在同一类别内解释。",
                              columns,[42,14,27,56,24,29,85,95,29,29,16])
    for row in store.db.execute("SELECT * FROM evidence ORDER BY area,app,purpose,source,first"):
        app,area,_,alg,pq,*_=row
        counts[app][pq]+=1;areas[app].add(area)
        if pq not in (UNKNOWN,"不适用"):algs[app][pq].add(alg)
        pg=numbers[area]//1048572
        key=area if not pg else area+str(pg+1)
        if key not in tables:tables[key]=sheet(base_names[area]+str(pg+1),"续表",columns,[42,14,27,56,24,29,85,95,29,29,16])
        idx=4+numbers[area]%1048572;values=list(row);values[8:10]=[stamp(row[8]),stamp(row[9])]
        for j,v in enumerate(values):tables[key].write(idx,j,v,tags.get(pq) if j==4 else None)
        numbers[area]+=1
    for key,s in tables.items():
        s.autofilter(3,0,max(3,s.dim_rowmax),len(columns)-1)
    for i,app in enumerate(sorted(counts),4):
        c=counts[app];post=set(c)-{UNKNOWN,"不适用","否"}
        summary.write_row(i,0,[app,"、".join(sorted(areas[app])),"、".join(sorted(algs[app]["否"])),
            "、".join(sorted({a for k in post for a in algs[app][k]})),c["否"] or None,sum(c[k] for k in post) or None,c[UNKNOWN] or None,sum(c.values())])
    summary.autofilter(3,0,max(3,summary.dim_rowmax),7)
    coverage=sheet("范围与缺口","状态与缺失原因决定此次结果能覆盖哪些业务。",["项目","状态或值","说明"],[35,35,125])
    items=list(meta)+list(store.db.execute("SELECT * FROM coverage ORDER BY section,status,note"))
    for i,item in enumerate(items,4):coverage.write_row(i,0,item)
    coverage.autofilter(3,0,max(3,coverage.dim_rowmax),2)
    book.close()
    os.replace(partial,filename)
