"""Follow explicitly selected application telemetry during the observation window."""
import json
import os
from pathlib import Path
import stat
import time
from urllib.parse import urlsplit
from scan_assets import where

class EventLog:
    limit=16384
    def __init__(self, path):
        self.path=path;self.file=None;self.partial=b"";self.discard=False;self.valid=0;self.bad=0
        self.open(initial=True)

    def open(self,initial=False):
        if not self.path.exists():return
        if not stat.S_ISREG(self.path.stat().st_mode):raise ValueError("事件日志须为普通文件")
        self.file=self.path.open("rb");self.partial=b"";self.discard=False
        if initial:
            self.file.seek(0,os.SEEK_END)
            if self.file.tell():
                self.file.seek(-1,os.SEEK_END);self.discard=self.file.read(1)!=b"\n"

    def read_available(self,store):
        f=self.file
        # Bound each pass so a noisy log cannot block the sampling timer.
        for _ in range(8192):
            chunk=f.readline(self.limit+1)
            if not chunk:return
            end=chunk.endswith(b"\n")
            if self.discard:
                if end:self.discard=False
                continue
            if len(chunk)+len(self.partial)>self.limit:
                self.partial=b"";self.discard=not end;self.bad+=1;continue
            self.partial+=chunk
            if not end:return
            data=self.partial;self.partial=b""
            try:
                event=json.loads(data)
                def text(k,required=False):
                    v=event.get(k,"")
                    if not isinstance(v,str) or len(v)>512 or any(ord(ch)<32 for ch in v) or (required and not v):raise ValueError(k)
                    return v
                app=text("app",True);use=text("operation",True);algorithm=text("algorithm",True);sdk=text("sdk");route=text("route")
                if use not in ("sign","verify","wrap","unwrap","encrypt","decrypt","key_exchange"):raise ValueError("operation")
                if route:
                    p=urlsplit(route)
                    if p.scheme or p.netloc or '?' in route or '#' in route or not route.startswith('/'):raise ValueError("route template")
                status = text("status")
                kind = "应用自报成功事件" if status == "success" else "应用自报调用事件"
                store.add(app,"API" if route else "SDK",use,algorithm,kind=kind,
                          source=where(self.path),detail="SDK "+(sdk or "未提供")+"；路由模板 "+(route or "未提供")+f"；结果 {status or '未标明'}；按读取时间计。")
                self.valid+=1
            except (ValueError,AttributeError,TypeError):self.bad+=1

    def poll(self,store):
        if self.file:self.read_available(store)
        try:current=self.path.stat()
        except FileNotFoundError:return
        if self.file:
            old=os.fstat(self.file.fileno())
            if (current.st_dev,current.st_ino)==(old.st_dev,old.st_ino) and current.st_size>=self.file.tell():return
            self.file.close();self.file=None
        self.open()
        if self.file:self.read_available(store)

    def close(self,store):
        if self.file:self.file.close()
        store.note(where(self.path),"应用事件窗口",f"接受 {self.valid} 行，格式不符或过长 {self.bad} 行。没有完整换行的末行不计。")
