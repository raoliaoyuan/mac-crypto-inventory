"""Build a distributable ZIP from an explicit source allowlist and verified CPython runtimes."""
import argparse
import hashlib
from pathlib import Path
import zipfile
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent
RUNTIMES={"aarch64":"36a3944fac60849b70a557f7b3ae6bbe71ffd8776a903b836e9517067de83f65",
          "x86_64":"67787e702e1deee0e5b718668371b122ae3df669298890c47a5a1b03874b1607"}
WHEELS={"asn1crypto-1.5.1-py2.py3-none-any.whl":"db4e40728b728508912cbb3d44f19ce188f218e9eba635821bb4b68564f8fd67",
        "xlsxwriter-3.2.9-py3-none-any.whl":"9a5db42bc5dff014806c58a20b9eae7322a134abb6fce3c92c181bfb275ec5b3"}
FILES=["启动应用密码盘点.command","应用密码盘点说明.md","app_inventory.py","scan_assets.py","scan_projects.py",
       "scan_browser.py","scan_network.py","scan_report.py","scan_events.py","inventory.py","endpoint_assets.py","report.html","build_distribution.py"]
WIRESHARK_SHA256 = "a4545aa5d53239ffe5ade902ccb016fe178bd7f80bf917e60482b0c23168bb4a"


def add_wireshark(archive, image):
    """Preserve the official app bundle, signed nested binaries and framework symlinks."""
    if hashlib.sha256(image.read_bytes()).hexdigest() != WIRESHARK_SHA256:
        raise ValueError("Wireshark 5.0.0 image checksum mismatch")
    ditto = "/usr/bin/ditto"
    with tempfile.TemporaryDirectory(dir=archive.parent) as scratch:
        root = Path(scratch)
        mount = root / "mount"
        mount.mkdir()
        subprocess.run([ditto, "-x", "-k", archive, root], check=True)
        package = root / "Mac应用密码盘点"
        tools = package / "tools"
        tools.mkdir()
        subprocess.run(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse",
                        "-mountpoint", mount, image], check=True)
        try:
            subprocess.run([ditto, "--noextattr", "--noacl", mount / "Wireshark.app",
                            tools / "Wireshark.app"], check=True)
        finally:
            subprocess.run(["/usr/bin/hdiutil", "detach", mount], check=True)
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict",
                        tools / "Wireshark.app"], check=True)
        result = root / "integrated.zip"
        subprocess.run([ditto, "-c", "-k", "--norsrc", "--noextattr", "--noacl",
                        "--keepParent", package, result], check=True)
        result.replace(archive)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in RUNTIMES:p.add_argument("--"+name,type=Path)
    p.add_argument("--wireshark-dmg",type=Path,help="Official Wireshark 5.0.0 universal macOS disk image")
    p.add_argument("--out",required=True,type=Path);args=p.parse_args()
    parts=[(HERE/f,f,None) for f in FILES]
    parts.extend((HERE/"vendor"/n,"vendor/"+n,h) for n,h in WHEELS.items())
    if any(getattr(args, name) for name in RUNTIMES):
        if not all(getattr(args, name) for name in RUNTIMES):
            p.error("Supply both runtime archives for a bundled build, or neither for an installed-Python build.")
        parts.extend((getattr(args,n),"runtime/"+n+".tar.gz",h) for n,h in RUNTIMES.items())
    args.out.parent.mkdir(parents=True,exist_ok=True)
    part=args.out.with_suffix(".partial")
    with zipfile.ZipFile(part,"w",zipfile.ZIP_DEFLATED) as z:
        for file,name,expected in parts:
            data=file.read_bytes()
            if expected and hashlib.sha256(data).hexdigest()!=expected:raise ValueError("Checksum mismatch: "+name)
            item=zipfile.ZipInfo("Mac应用密码盘点/"+name,(2026,12,3,0,0,0));item.create_system=3
            item.external_attr=(0o100755 if name.endswith(".command") else 0o100644)<<16
            z.writestr(item,data,compress_type=zipfile.ZIP_STORED if expected else zipfile.ZIP_DEFLATED)
    if args.wireshark_dmg:
        add_wireshark(part.resolve(), args.wireshark_dmg.resolve())
    part.replace(args.out)
    print(hashlib.sha256(args.out.read_bytes()).hexdigest(),args.out)
if __name__=="__main__":main()
