"""Regression checks for the report's evidence boundaries (synthetic data only)."""
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import app_inventory  # also makes the bundled report dependencies available
import inventory
from scan_report import Store, classify, write_report


def cells(sheet, row):
    return ["".join(cell.itertext()) for cell in sheet.findall(f".//{{*}}row[@r='{row}']/{{*}}c")]


class UsageReportTests(unittest.TestCase):
    def test_separate_scopes(self):
        self.assertEqual(classify("ML-DSA-65"), "PQC")
        self.assertEqual(classify("SLH-DSA-SHA2-128s"), "PQC")
        with tempfile.TemporaryDirectory() as directory:
            store = Store(":memory:")
            for kind, area, purpose in [
                ("被动握手", "通信", "TLS 密钥建立"), ("导入握手", "通信", "TLS 密钥建立"),
                ("Chrome 指定入口实测", "API", "TLS 密钥建立"), ("源码模式命中", "SDK", "代码"),
                ("客户端配置", "密钥", "SSH 候选组"), ("CMS 数学验签通过", "签名", "制品签名"),
                ("应用自报成功事件", "SDK", "sign"), ("应用自报调用事件", "SDK", "sign"),
                ("被动握手", "通信", "TLS 叶证书公钥")]:
                alg = "X25519MLKEM768" if "密钥" in purpose or "组" in purpose else "ML-DSA-65"
                store.add("示例", area, purpose, alg, kind=kind)
            store.add("示例", "通信", "TLS 密钥建立", "X25519", kind="被动握手")
            store.add("仅支持", "SDK", "构建依赖", "ML-KEM-768", kind="清单或锁文件")
            with open(Path(directory) / "events", "wb") as log:
                tracker = app_inventory.EventLog(Path(log.name))
                for state in (b'', b',"status":"success"', b',"status":"failed"'):
                    log.write(b'{"app":"event","operation":"sign","algorithm":"ML-DSA-65"' + state + b'}\n')
                log.flush()
                tracker.poll(store)
                tracker.close(store)
            out = Path(directory) / "report.xlsx"
            write_report(store, out, [])
            with zipfile.ZipFile(out) as book:
                for i in range(1, 8):
                    sheet = ET.fromstring(book.read(f"xl/worksheets/sheet{i}.xml"))
                    self.assertIn("检测方法", cells(sheet, 2)[0])
                    self.assertIn("判定口径", cells(sheet, 3)[0])
                sheet = ET.fromstring(book.read("xl/worksheets/sheet1.xml"))
                rows = {cells(sheet, i)[0]: sheet.find(f".//{{*}}row[@r='{i}']") for i in (5, 6, 7)}
                def counts(app):
                    return [int("".join(c.itertext())) for c in rows[app] if c.get("r")[0] in "FGHIJKL"]
                self.assertEqual(counts("示例"), [1, 1, 1, 1, 1, 4, 10])
                self.assertEqual(counts("仅支持"), [0, 0, 0, 0, 0, 1, 1])
                self.assertEqual(counts("event"), [0, 0, 0, 1, 0, 2, 3])
            store.db.close()

    def test_offers_and_retries_do_not_supply_selected_group(self):
        active = {}
        records = []
        for typ, random, group in [(1,"","X25519MLKEM768"), (2,inventory.HRR,"X25519MLKEM768"),
                                   (2,"01","X25519")]:
            packet = ET.fromstring(f"""<packet><field name="tcp.stream" show="0"/>
              <field name="tls.handshake"><field name="tls.handshake.type" show="{typ}"/>
              <field name="tls.handshake.random" value="{random}"/>
              <field name="tls.handshake.extensions_key_share_group" showname="Group: {group}"/>
              </field></packet>""")
            inventory.consume(packet, active, records)
            expected = "X25519" if random == "01" else None
            self.assertEqual(records[0].get("group"), expected)


if __name__ == "__main__":
    unittest.main()
