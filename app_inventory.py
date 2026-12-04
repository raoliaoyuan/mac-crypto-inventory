#!/usr/bin/env python3
"""在本机生成按应用和用途归属的密码使用统计。"""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
for wheel in sorted((HERE/"vendor").glob("*.whl")):sys.path.insert(0,str(wheel))
from scan_report import Store, stamp, write_report
from scan_assets import attempt, bundles, extensions, local_platform, where
from scan_network import capture, finish_handshakes, probe, socket_sample, validate_url
from scan_browser import probe_chrome, tabs
from scan_projects import project
import inventory
from scan_events import EventLog

def duration(value):
    if re.fullmatch(r"[0-9]+",value):seconds=int(value)
    elif re.fullmatch(r"(?:[0-9]+[smhd])+",value):
        seconds=sum(int(n)*{"s":1,"m":60,"h":3600,"d":86400}[unit] for n,unit in re.findall(r"([0-9]+)([smhd])",value))
    else:raise argparse.ArgumentTypeError("例如 30m、2h、1h30m、1d；纯数字表示秒。")
    if not 1<=seconds<=365*86400:raise argparse.ArgumentTypeError("单轮时长为 1 秒至 365 天。")
    return seconds

def vpn_sample(store):
    r=subprocess.run(["/usr/sbin/scutil","--nc","list"],capture_output=True,text=True,errors="replace",timeout=6)
    if r.returncode:raise ValueError("VPN 状态查询失败")
    for line in r.stdout.splitlines():
        m=re.search(r'\((Connected|Disconnected|Connecting|Disconnecting)\).*?"([^"]+)"',line)
        if m:store.add(m[2],"通信","VPN 状态",kind="系统状态快照",source="scutil --nc list",detail=m[1]+"；节点认证和隧道协商算法待核实。")

def arguments():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check-tshark",action="store_true",help="检查 TShark 来源、版本和可执行性后退出")
    p.add_argument("--duration",type=duration,default=600,metavar="时长",help="监控时长，如 30m、2h、1d，默认 10m")
    p.add_argument("--interval",type=duration,default=15,metavar="间隔",help="套接字和 VPN 抽样间隔，默认 15s")
    p.add_argument("--capture",choices=["auto","off"],default="auto",help="auto 使用可用 Wireshark，off 仅做快照及其他采集")
    p.add_argument("--sudo-capture",action="store_true",help="先由 sudo 授权系统 tcpdump 读取接口，解码器保持普通用户身份")
    p.add_argument("--interface",default="pktap,all")
    p.add_argument("--tls-port",type=int,action="append",default=[],help="将指定的额外 TCP 端口按 TLS 解码，可重复")
    p.add_argument("--pcap",type=Path,action="append",default=[],help="附加解析已有 pcap/pcapng，单独标记，不与本次进程关联")
    p.add_argument("--project",type=Path,action="append",default=[],help="审阅所选源码目录的依赖、调用和 Git 签名，可重复")
    p.add_argument("--commits",type=int,default=20,help="每仓库抽样的最新提交数，0 为关闭")
    p.add_argument("--observe-app",action="append",default=[],help="按应用名抽样映射的密码 SDK，如 OneDrive，可重复")
    p.add_argument("--url",action="append",default=[],help="单独测试的 HTTPS 网页/API，无账号、查询参数或片段，可重复")
    p.add_argument("--client",choices=["native","chrome"],default="native",help="指定 URL 的测试客户端，默认内置 TLS 客户端")
    p.add_argument("--tabs",action="store_true",help="只读统计 Chrome 当前窗口 HTTPS 域名，需要 macOS 自动化授权")
    p.add_argument("--event-log",type=Path,action="append",default=[],help="在监控窗口跟踪应用主动输出的结构化密码调用 JSONL，可重复")
    p.add_argument("--out",type=Path,default=Path.home()/"应用密码使用统计",help="本地输出目录")
    p.add_argument("--open",action="store_true",help="完成后用默认应用打开 xlsx")
    args=p.parse_args()
    if args.commits<0:p.error("--commits 必须为非负数")
    if any(not 0<n<65536 for n in args.tls_port):p.error("端口必须在 1 至 65535 内")
    if args.sudo_capture and args.capture=="off":p.error("--sudo-capture 与 --capture off 不能组合")
    args.project=[x.expanduser().resolve() for x in args.project]
    args.project=list(dict.fromkeys(args.project));args.project=[x for x in args.project if not any(y in x.parents for y in args.project)]
    args.pcap=[x.expanduser().resolve() for x in args.pcap]
    for x in args.project:
        if not x.is_dir():p.error(f"找不到项目目录 {x}")
    for x in args.pcap:
        if not x.is_file():p.error(f"找不到抓包 {x}")
    try:
        for url in args.url:validate_url(url)
    except ValueError as e:p.error(str(e))
    return args

def main():
    args=arguments()
    if sys.platform!="darwin":raise SystemExit("此程序适用于 macOS。")
    if os.geteuid()==0:raise SystemExit("请使用本机普通登录用户启动；仅在需要时使用 --sudo-capture。")
    if args.check_tshark:
        try:
            tshark = Path(inventory.tool("tshark"))
            version = subprocess.run([str(tshark), "--version"], check=True, capture_output=True,
                                     text=True, errors="replace", timeout=30).stdout.splitlines()[0]
        except (ValueError, OSError, IndexError, subprocess.SubprocessError) as error:
            raise SystemExit(f"TShark 无法启动：{error}")
        origin = "分发包内置" if tshark.parent == inventory.bundled_tools() else "本机安装"
        print(f"{origin} · {version}")
        return
    os.umask(0o077)
    out=args.out.expanduser().resolve();out.mkdir(parents=True,exist_ok=True)
    outname=out/("应用密码使用统计-"+datetime.now().strftime("%Y%m%d-%H%M%S")+"-"+uuid.uuid4().hex[:8]+".xlsx")
    stop=threading.Event()
    with tempfile.TemporaryDirectory(prefix="mac-crypto-inventory-") as tmp:
        store=Store(Path(tmp)/"scan.sqlite")
        live=args.capture!="off"
        if live:
            try:inventory.tool("tshark")
            except ValueError as e:store.note("被动握手","不可用",str(e));live=False
        if live and args.sudo_capture:
            if subprocess.run(["/usr/bin/sudo","-v"]).returncode:
                live=False;store.note("被动握手","未获授权","仍运行套接字和资产采集。")
        if not live:
            print("本轮不读取实时握手。套接字、资产和所选诊断仍将采集。",flush=True)
            if args.capture=="off":store.note("被动握手","未选择","--capture off")
        signal.signal(signal.SIGINT,lambda *_:stop.set())
        signal.signal(signal.SIGTERM,lambda *_:stop.set())
        logs=[]
        for path in dict.fromkeys(args.event_log):
            tracker=attempt(store,where(path),EventLog,path.expanduser())
            if tracker:logs.append(tracker)
        start=time.time();zero=time.monotonic();end=zero+args.duration
        print(f"网络观察开始 {stamp(start)}，计划 {args.duration} 秒，每 {args.interval} 秒抽样。按 Ctrl-C 提前结束网络观察并导出。",flush=True)
        def guarded(label,func,*params):
            try:func(*params)
            except Exception as exc:store.note(label,"模块未完成",f"{type(exc).__name__}: {exc}")
        def worker(label,fn,*params):
            t=threading.Thread(target=guarded,args=(label,fn,*params),name=label);t.start();return t
        def assets():
            for name,fn in [("应用签名",bundles),("浏览器制品",extensions),("系统公开材料",local_platform)]:
                if stop.is_set():store.note(name,"已提前结束","用户中断");continue
                guarded(name,fn,store)
            for root in args.project:
                if stop.is_set():store.note(where(root),"已提前结束","用户中断");break
                guarded(where(root),project,store,root,args.commits)
        def diagnostics():
            if args.tabs:guarded("当前 Chrome 标签页",tabs,store)
            for url in dict.fromkeys(args.url):
                if stop.is_set():break
                guarded(url,probe_chrome if args.client=="chrome" else probe,store,url)
        def telemetry():
            try:
                while not stop.is_set() and time.monotonic()<end:
                    for log in logs:guarded(where(log.path),log.poll,store)
                    stop.wait(max(0,min(.5,end-time.monotonic())))
                for log in logs:guarded(where(log.path),log.poll,store)
            finally:
                for log in logs:log.close(store)
        jobs=[]
        if logs:jobs.append(worker("应用事件",telemetry))
        if live:jobs.append(worker("被动握手",capture,store,end,stop,args.interface,None,args.sudo_capture,args.tls_port))
        jobs.append(worker("静态资产",assets));jobs.append(worker("入口诊断",diagnostics))
        samples=0;tick=zero;last_msg=zero
        while not stop.is_set() and (not samples or time.monotonic()<end):
            guarded("套接字",socket_sample,store,args.observe_app if samples==0 or samples%max(1,60//args.interval)==0 else ())
            guarded("VPN 状态",vpn_sample,store)
            samples+=1;store.commit()
            if time.monotonic()-last_msg>=60:
                print(f"已完成 {samples} 轮抽样，网络观察剩余约 {max(0,int(end-time.monotonic()))} 秒。",flush=True);last_msg=time.monotonic()
            tick+=args.interval
            if tick<time.monotonic():tick=time.monotonic()+args.interval
            stop.wait(max(0,min(tick,end)-time.monotonic()))
        elapsed=time.monotonic()-zero;interrupted=stop.is_set()
        print("网络观察结束，正在汇总资产及握手证据。",flush=True)
        for j in jobs:j.join()
        for p in args.pcap:
            if stop.is_set():break
            guarded(where(p),capture,store,0,stop,args.interface,p,False,args.tls_port)
        finish_handshakes(store,args.interval)
        store.note("API、SDK 归属","证据边界","被动握手通常只能给出可见域名。具体 URL 来自指定入口测试。源码、构建依赖、进程映射与真实调用分别记录。")
        if not args.project:store.note("项目与 Git","未选择","可用 --project 指定一个或多个本地项目目录。")
        if not args.url:store.note("指定 API/网页","未选择","可用 --url 添加匿名独立入口测试。")
        if not args.observe_app:store.note("SDK 运行时映射","未选择","--observe-app 只检查选定进程可见的映射文件；静态链接库可能不可见。")
        store.note("SSH、VPN、数据库、备份","运行时盲区","缓存主机密钥、VPN 状态、端口、SQLite 文件头均不能替代真实协商或密钥包装事件。")
        store.note("算法判定","分类口径","传统 RSA、DSA、ECC 和经典 DH 标为否；含传统与 ML-KEM 的组合单列混合。未识别的算法保留待核实。对称套件单列。")
        meta=[("工具","1.2.0","本地扫描器"),("平台",platform.machine(),platform.mac_ver()[0]),
              ("网络观察开始",stamp(start),args.interface),("网络观察结束",stamp(start+elapsed),"定时窗口不含其后完成的静态分析与导入。"),
              ("计划时长",str(args.duration)+" 秒","实际主循环 "+str(round(elapsed,1))+" 秒"),
              ("抽样",str(samples)+" 轮",f"目标间隔 {args.interval} 秒；休眠和较慢的系统查询可能造成间隙。"),
              ("结束方式","提前结束" if interrupted else "定时结束","动态观察按窗口计，制品数量按明细计。")]
        write_report(store,outname,meta);store.db.close()
    print("报告："+str(outname),flush=True)
    if args.open:subprocess.run(["/usr/bin/open",str(outname)])

if __name__=="__main__":main()
