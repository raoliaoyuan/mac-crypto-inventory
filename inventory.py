#!/usr/bin/env python3
"""从本机实时捕获或已有抓包中提取 TLS 握手证据。"""
import argparse
import datetime as dt
import functools
import html
import os
import platform
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

HRR = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
HERE = Path(__file__).resolve().parent


def bundled_tools():
    return HERE / "tools" / "Wireshark.app" / "Contents" / "MacOS"


def tool(name):
    bundled = bundled_tools() / name
    version = platform.mac_ver()[0]
    if bundled.is_file() and os.access(bundled, os.X_OK) and version:
        if tuple(map(int, version.split(".")[:2])) >= (14, 4):
            return str(bundled)
    for directory in ("/opt/homebrew/bin", "/usr/local/bin", "/Applications/Wireshark.app/Contents/MacOS"):
        path = Path(directory) / name
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    installed = shutil.which(name)
    if installed:
        return installed
    if bundled.is_file():
        raise ValueError("内置 Wireshark 需要 macOS 14.4 或更新版本。请使用与本机兼容的 Wireshark。")
    raise ValueError("缺少 " + name + "。请解压包含 Wireshark 的完整 Release ZIP。")


def field(node, name, attr="show"):
    found = node.find(".//field[@name='%s']" % name)
    return found.get(attr, "") if found is not None else ""


def label(node, name):
    text = field(node, name, "showname")
    return text.partition(": ")[2] or field(node, name)


@functools.lru_cache(maxsize=1024)
def certificate(raw):
    try:
        der = bytes.fromhex(raw)
        result = subprocess.run(["/usr/bin/openssl", "x509", "-inform", "DER", "-text", "-noout"],
                                input=der, capture_output=True, timeout=4)
    except (ValueError, subprocess.TimeoutExpired):
        return "证书解析失败", ""
    description = result.stdout.decode("utf-8", "replace")
    algorithm = re.search(r"Public Key Algorithm:\s*([^\n]+)", description)
    bits = re.search(r"(?:RSA )?Public.Key:\s*\((\d+) bit\)", description, re.I)
    curve = re.search(r"ASN1 OID:\s*([^\n]+)", description)
    if not algorithm:
        return "证书公钥未解析", ""
    details = [algorithm[1].strip()]
    if bits:
        details.append(bits[1] + " bit")
    if curve:
        details.append(curve[1].strip())
    exponent = re.search(r"Exponent:\s*(\d+)", description)
    if exponent:
        details.append("e=" + exponent[1])
    issuer_sig = re.search(r"Signature Algorithm:\s*([^\n]+)", description)
    return " · ".join(details), issuer_sig[1].strip() if issuer_sig else ""


def endpoint(packet, direction, proto):
    ip = field(packet, "ip." + direction) or field(packet, "ipv6." + direction)
    port = field(packet, proto + "." + direction + "port")
    if ":" in ip:
        ip = "[" + ip + "]"
    return ip + ":" + port if ip and port else ""


def consume(packet, active, records):
    proto = "tcp" if field(packet, "tcp.stream") else "udp"
    quic = field(packet, "quic.connection.number")
    stream = field(packet, proto + ".stream")
    if not stream:
        return
    key = ("QUIC", quic) if quic else (proto.upper(), stream)
    src = endpoint(packet, "src", proto)
    dst = endpoint(packet, "dst", proto)
    for hs in packet.iterfind(".//field[@name='tls.handshake']"):
        kind = field(hs, "tls.handshake.type")
        if kind not in ("1", "2", "11", "12", "15"):
            continue
        row = active.get(key)
        if row is None or (kind == "1" and row.get("suite")):
            row = {"stream": " ".join(key), "process": set(), "interfaces": set(),
                   "time": field(packet, "frame.time_epoch"), "state": "仅观察到部分握手"}
            active[key] = row
            records.append(row)
        iface = field(packet, "pktap.ifname") or field(packet, "frame.interface_name")
        if iface:
            row["interfaces"].add(iface)
        for namefield, pidfield in [
            ("pktap.cmdname", "pktap.pid"),
            ("frame.darwin.process_info.pname", "frame.darwin.process_info.pid"),
            ("frame.process.name", "frame.process.pid"),
        ]:
            name = field(packet, namefield)
            if name:
                pid = field(packet, pidfield)
                row["process"].add(name + (" (" + pid + ")" if pid else ""))
        if kind == "1":
            row.update(client=src, server=dst)
            sni = field(hs, "tls.handshake.extensions_server_name")
            if sni:
                row["sni"] = sni
        elif kind == "2":
            row.update(server=src, client=dst)
            if field(hs, "tls.handshake.random", "value") == HRR:
                row["state"] = "HelloRetryRequest，等待最终选择"
                continue
            row.update(state="已见 ServerHello", suite=label(hs, "tls.handshake.ciphersuite"),
                       version=label(hs, "tls.handshake.extensions.supported_version") or label(hs, "tls.handshake.version"),
                       group=label(hs, "tls.handshake.extensions_key_share_group"))
        elif kind == "12":
            row.update(server=src, client=dst)
            row["group"] = label(hs, "tls.handshake.server_named_curve")
            row["sig"] = label(hs, "tls.handshake.sig_hash_alg")
        elif src and src == row.get("server"):
            if kind == "15":
                row["sig"] = label(hs, "tls.handshake.sig_hash_alg")
            elif kind == "11":
                raw = field(hs, "tls.handshake.certificate", "value")
                if raw:
                    row["cert"], row["certsig"] = certificate(raw)


COLUMNS = [
    ("time", "本地时间"), ("process", "本机进程 / PID"), ("sni", "可见 SNI"),
    ("server", "服务端"), ("client", "客户端"), ("version", "TLS 版本"),
    ("suite", "服务端选择的套件"), ("group", "实际密钥交换组 / 用途"),
    ("sig", "服务端握手签名"), ("cert", "服务端叶证书公钥"),
    ("certsig", "签发者对叶证书的签名"), ("stream", "流编号"), ("interfaces", "接口"), ("state", "握手证据"),
]


# TShark computes tap statistics on all input frames, independently of -Y.
STATS = [("总包数", "frame"), ("IP", "ip or ipv6"), ("TCP", "tcp"), ("UDP", "udp"),
         ("TCP/443", "tcp.port==443"), ("UDP/443", "udp.port==443"), ("TLS", "tls"),
         ("QUIC", "quic"), ("ClientHello", "tls.handshake.type==1"),
         ("ServerHello", "tls.handshake.type==2")]


def parse_with_stats(stream):
    parser = ET.XMLPullParser(events=("start", "end"))
    root = None
    active, records = {}, []
    for line in stream:
        parser.feed(line)
        for event, node in parser.read_events():
            if root is None:
                root = node
            if event == "end" and node.tag == "packet":
                consume(node, active, records)
                root.remove(node)
        if line.strip() == b"</pdml>":
            break
    parser.close()
    counts = None
    for line in stream:
        cells = line.decode("utf-8", "replace").strip().strip("|").split("|")
        if len(cells) == 1 + 2 * len(STATS) and "<>" in cells[0]:
            values = [v.strip() for v in cells[1::2]]
            if all(v.isdecimal() for v in values):
                counts = [int(v) for v in values]
    return records, counts


def snapshot():
    result = subprocess.run(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn"],
                            capture_output=True, text=True, errors="replace", timeout=20)
    if result.returncode not in (0, 1) or result.stderr.strip():
        return "<p>系统套接字快照不可用或不完整。</p>"
    pid, process = "", ""
    rows = []
    for line in result.stdout.splitlines():
        if line.startswith("p"):
            pid = line[1:]
        elif line.startswith("c"):
            process = line[1:]
        elif line.startswith("n") and "->" in line:
            local, peer = line[1:].split("->", 1)
            if peer.endswith(":443"):
                cells = [process, pid, local, peer]
                rows.append("<tr>" + "".join("<td>" + html.escape(x) + "</td>" for x in cells) + "</tr>")
    return (f"<details><summary>本机当前可见的对端 TCP/443 已建立套接字（{len(rows)}）</summary>"
            "<p>这是生成报告时的系统快照，仅表示进程持有这个连接。端口号不能确认 TLS 或具体算法。"
            "UDP/QUIC 不在这张 TCP 快照里。</p><div class='scroll'><table><thead><tr>"
            "<th>进程</th><th>PID</th><th>本地端点</th><th>对端</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table></div></details>")


def diagnostics(counts, records):
    if counts is None:
        return "<p>此报告没有包计数。</p>"
    numbers = " · ".join(f"{label} {n}" for (label, _), n in zip(STATS, counts))
    if not counts[0]:
        status = "采集输入为空。请检查所选接口及其流量。"
    elif not counts[1]:
        status = "有包，但没有解码出 IP。请检查接口与链路层封装。"
    elif not records and any(counts[-2:]):
        status = "解码器看到了握手，但报告没有提取到记录，请检查解析器。"
    elif not records:
        status = "观察到网络包，未提取到可盘点的握手。现有连接可能继续传输，亦可能涉及隧道、协议识别或抓包时机。"
    else:
        status = "已提取握手记录。"
    return "<p>" + numbers + "</p><p>" + status + "</p>"


def report(records, source, folder, counts=None, sockets=""):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    now = dt.datetime.now().astimezone()
    table = []
    for row in records:
        if row.get("suite", "").startswith("TLS_RSA_WITH_"):
            row["group"] = "静态 RSA 密钥传输"
        if row["time"]:
            row["time"] = dt.datetime.fromtimestamp(float(row["time"])).astimezone().isoformat(timespec="seconds")
        cells = []
        for key, _ in COLUMNS:
            value = row.get(key)
            if isinstance(value, set):
                value = "、".join(sorted(value))
            cells.append("<td>" + html.escape(value or "未观察到") + "</td>")
        table.append("<tr>" + "".join(cells) + "</tr>")
    header = "".join("<th>" + name + "</th>" for _, name in COLUMNS)
    template = (HERE / "report.html").read_text()
    page = template.replace("{{HEAD}}", header).replace("{{TOTAL}}", str(len(records)))
    page = page.replace("{{SOURCE}}", html.escape(source + " · " + now.isoformat(timespec="seconds")))
    page = page.replace("{{DIAGNOSTICS}}", diagnostics(counts, records)).replace("{{SOCKETS}}", sockets)
    page = page.replace("{{ROWS}}", "\n".join(table))
    with tempfile.NamedTemporaryFile(dir=folder, prefix="TLS-" + now.strftime("%Y%m%d-%H%M%S-"),
                                     suffix=".html", mode="w", encoding="utf-8", delete=False) as output:
        output.write(page)
        return output.name


def run(args):
    if args.connections:
        name = report([], "当前套接字快照（未运行抓包）", args.out, sockets=snapshot())
        print(name)
        if args.open:
            subprocess.run(["/usr/bin/open", name], check=True)
        return
    tshark = tool("tshark")
    capture = None
    infile = str(args.read.resolve()) if args.read else "-"
    command = [tshark, "-n", "-r", infile, "-o", "tls.keylog_file:" + (str(args.keys.resolve()) if args.keys else ""),
               "-Y", "tls.handshake.type", "-T", "pdml",
               "-z", "io,stat,0," + ",".join(expr for _, expr in STATS)]
    for port in args.tls_port:
        command += ["-d", "tcp.port==" + str(port) + ",tls"]
    if not args.read:
        dump = [tool("dumpcap"), "-p", "-q", "-i", args.interface, "-a", "duration:" + str(args.seconds), "-w", "-"]
        if not os.access("/dev/bpf0", os.R_OK | os.W_OK):
            dump = ["/usr/bin/sudo", "--"] + dump
        print(f"正在采集 {args.interface}，时长 {args.seconds} 秒。请在此期间正常使用要盘点的应用。", flush=True)
        capture = subprocess.Popen(dump, stdout=subprocess.PIPE)
    try:
        with subprocess.Popen(command, stdin=capture.stdout if capture else None, stdout=subprocess.PIPE) as reader:
            if capture:
                capture.stdout.close()
            try:
                records, counts = parse_with_stats(reader.stdout)
            finally:
                reader.stdout.close()
            if reader.wait():
                raise ValueError("TShark 读取失败，请查看上方诊断。")
        if capture and capture.wait():
            raise ValueError("采集失败，请检查抓包权限和接口。")
    finally:
        if capture and capture.poll() is None:
            capture.terminate()
            capture.wait()
    name = report(records, args.read.name if args.read else args.interface, args.out, counts,
                  "" if args.read else snapshot())
    print(f"已识别 {len(records)} 条握手记录，报告位于 {name}")
    if args.open:
        subprocess.run(["/usr/bin/open", name], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--connections", action="store_true", help="只列出当前对端 TCP/443 套接字，不需要抓包权限")
    modes.add_argument("--read", type=Path, help="分析已有 pcap / pcapng")
    parser.add_argument("--keys", type=Path, help="应用自愿导出的匹配的 TLS 密钥日志")
    parser.add_argument("--interface", default="pktap,all", help="默认覆盖环回、隧道和物理接口")
    parser.add_argument("--seconds", type=int, default=600, help="实时观察秒数，默认 600")
    parser.add_argument("--out", type=Path, default=HERE / "reports", help="本地报告目录")
    parser.add_argument("--tls-port", type=int, action="append", default=[], help="将指定 TCP 端口按 TLS 解码，可重复")
    parser.add_argument("--open", action="store_true", help="在浏览器打开本地报告")
    options = parser.parse_args()
    if options.seconds < 1 or any(not 0 < port < 65536 for port in options.tls_port):
        parser.error("时长必须大于零，端口必须在 1 至 65535 之间。")
    try:
        run(options)
    except (OSError, ValueError, ET.ParseError, subprocess.SubprocessError, StopIteration) as error:
        sys.exit("盘点未完成：" + (str(error) or "没有收到有效抓包数据"))
    except KeyboardInterrupt:
        sys.exit("盘点已中止。")
