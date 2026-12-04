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
        other_components = re.sub(r"mlkem|mldsa|slhdsa", "", a)
        return "混合 PQC" if any(x in other_components for x in (*classical, "sm2")) else "PQC"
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

# These labels describe where a use claim comes from. Unknown evidence kinds
# stay outside runtime counts until their collection method is reviewed.
LIVE = "本机流量：握手已选用"
PROBE = "独立测试连接：已协商"
IMPORTED = "导入流量：握手已选用"
REPORTED = "应用自报：操作成功"
VERIFIED = "历史制品：数学验签通过"
PQC_TYPES = {"PQC", "混合 PQC"}


def evidence_scope(kind, purpose, algorithm):
    if algorithm in ("", "未取得"):
        return "未取得算法"
    if algorithm == "静态 RSA 密钥传输":  # Older exports derived this from the suite alone.
        return "套件推定：未确认密钥传输"
    if purpose in ("TLS 密钥建立", "TLS 服务端握手签名"):
        if kind == "被动握手":
            return LIVE
        if kind == "导入握手":
            return IMPORTED
        if kind in ("指定入口独立实测", "Chrome 指定入口实测"):
            return PROBE
    if kind in ("CMS 数学验签通过", "COSE 数学验签通过", "SSH 数学验签通过"):
        return VERIFIED
    if kind == "应用自报成功事件":
        return REPORTED
    if kind.startswith("应用自报"):
        return "应用自报：未确认成功"
    if kind in ("更新器配置", "清单或锁文件", "客户端配置", "源码模式命中", "进程文件映射"):
        return "能力或配置线索"
    return "资产、元数据或其他线索"


METHODS = {
    "通信": ("TShark 解析实时或导入的握手，读取服务端选定组及可见签名；lsof 和 scutil 另做连接与 VPN 抽样。",
           "客户端候选和重试请求不计。握手选择不能证明业务完成；应用归属依据见明细，历史流量单列。"),
    "API": ("原生 HTTPS 客户端或临时 Chrome 连接指定入口，读取该连接的协商组和签名；另读取标签页及选定的应用事件。",
            "独立测试只代表该测试连接。证书公钥、已打开标签页和应用自报分别标记。"),
    "SDK": ("扫描指定项目的清单、锁文件与源码，抽样进程加载库；从指定 JSONL 文件读取应用报告的操作和算法。",
            "依赖、源码或已加载库只作线索。显式成功事件单列为应用自报，未经独立验证。"),
    "签名": ("解析应用、扩展、固件票据和 Git 签名材料；对支持的 CMS、COSE 或 SSH 签名执行数学验签。",
           "验签通过仅证明该历史制品的签名。更新配置、算法头、OID 和签名结构保留为线索。"),
    "密钥": ("读取钥匙串公开证书、SSH 公钥与缓存、SSH 客户端配置；检查可见数据库与备份文件头。",
           "密钥类型和候选算法说明资产或能力；密钥包装是否执行仍需运行证据。"),
}


def write_report(store, filename, meta):
    partial = filename.with_suffix(".partial")
    book = xlsxwriter.Workbook(partial, {"constant_memory":True,"strings_to_formulas":False,
                                        "strings_to_urls":False,"tmpdir":str(filename.parent)})
    title = book.add_format({"bold":True,"font_size":16,"font_color":"#233B50"})
    header = book.add_format({"bold":True,"bg_color":"#25465A","font_color":"#FFFFFF","valign":"vcenter"})
    tags = {k:book.add_format({"bg_color":c}) for k,c in
            [("否","#FBE8DE"),("混合 PQC","#DDF2E6"),("PQC","#DDF2E6"),(UNKNOWN,"#EEEEEE")]}
    note_style = book.add_format({"font_color":"#324D63","valign":"vcenter","text_wrap":True})
    def sheet(name, method, limit, columns, widths):
        s=book.add_worksheet(name)
        s.hide_gridlines(2)
        s.freeze_panes(4,1)
        for col,w in enumerate(widths):
            s.set_column(col,col,w)
        s.write(0,0,name,title)
        # Limit the note width so it can be read from the left edge on a laptop.
        last = 2 if len(columns) > 3 else 1
        for idx,text in ((1,"检测方法　"+method),(2,"判定口径　"+limit)):
            s.merge_range(idx,0,idx,last,text,note_style)
            s.set_row(idx,38)
        s.write_row(3,0,columns,header)
        return s

    summary_columns=["应用、项目或服务","领域","本机握手所见传统算法","本机握手所见纯 PQC","本机握手所见混合 PQC",
                     "本机握手 PQC 证据行","独立测试 PQC 行","导入握手 PQC 行","自报成功 PQC 行",
                     "制品验签 PQC 行","其他已分类 PQC 线索行","全部证据行"]
    summary=sheet("应用密码使用统计",
        "按对象归集各明细表的去重证据行。本机握手列只计服务端实际选择的组或握手签名。",
        "纯 PQC 与混合 PQC 分列。独立测试、历史抓包、自报、制品及线索各自计数。0 表示本次没有该类证据。",
        summary_columns,[34,16,43,35,38,25,23,22,24,23,29,18])
    columns=["应用、项目或服务","领域","密码用途","记录的算法","算法类别（是否 PQC）","证据类别","事实及限制","本机来源或流标识",
             "首次记录（本地）","末次记录（本地）","观察次数","使用判定"]
    widths=[36,14,32,55,24,30,85,95,30,30,16,34]
    counts=defaultdict(Counter)
    areas=defaultdict(set)
    live_algs=defaultdict(lambda:defaultdict(set))
    base_names={"通信":"通信证据","API":"网页与API","SDK":"SDK与源码","签名":"签名与更新","密钥":"密钥及存储"}
    tables={}
    numbers=Counter()
    for area,name in base_names.items():
        tables[area]=sheet(name,*METHODS[area],columns,widths)
    for row in store.db.execute("SELECT * FROM evidence ORDER BY area,app,purpose,source,first"):
        app,area,purpose,alg,pq,kind=row[:6]
        scope=evidence_scope(kind,purpose,alg)
        counts[app]["total"]+=1
        areas[app].add(area)
        if scope==LIVE and pq in (PQC_TYPES | {"否"}):
            live_algs[app][pq].add(alg)
        if pq in PQC_TYPES:
            counts[app][scope if scope in (LIVE,PROBE,IMPORTED,REPORTED,VERIFIED) else "other"]+=1
        pg=numbers[area]//1048572
        key=area if not pg else area+str(pg+1)
        if key not in tables:
            tables[key]=sheet(base_names[area]+str(pg+1),*METHODS[area],columns,widths)
        idx=4+numbers[area]%1048572
        values=list(row)+[scope]
        values[8:10]=[stamp(row[8]),stamp(row[9])]
        for j,v in enumerate(values):
            tables[key].write(idx,j,v,tags.get(pq) if j==4 else None)
        numbers[area]+=1
    for s in tables.values():
        s.autofilter(3,0,max(3,s.dim_rowmax),len(columns)-1)
    for i,app in enumerate(sorted(counts),4):
        c=counts[app]
        names=["、".join(sorted(live_algs[app][k])) for k in ("否","PQC","混合 PQC")]
        summary.write_row(i,0,[app,"、".join(sorted(areas[app])),*names,
                               *(c[k] for k in (LIVE,PROBE,IMPORTED,REPORTED,VERIFIED,"other","total"))])
    summary.autofilter(3,0,max(3,summary.dim_rowmax),len(summary_columns)-1)
    coverage=sheet("范围与缺口","汇总各采集模块的执行状态、观察时段、权限及错误。",
                   "用本表核对缺失原因。未观测到 PQC 时，结合测试场景和覆盖范围判断。",
                   ["项目","状态或值","说明"],[35,35,125])
    items=list(meta)+list(store.db.execute("SELECT * FROM coverage ORDER BY section,status,note"))
    for i,item in enumerate(items,4):coverage.write_row(i,0,item)
    coverage.autofilter(3,0,max(3,coverage.dim_rowmax),2)
    book.close()
    os.replace(partial,filename)
