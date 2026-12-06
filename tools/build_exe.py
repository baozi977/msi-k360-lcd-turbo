#!/usr/bin/env python3
"""Build standalone single-file Windows GUI executable MSI_K360_Studio.exe via PyInstaller."""

import hashlib
import os
import subprocess
import sys
from PIL import Image, ImageDraw

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(ROOT_DIR, "tools")
DIST_DIR = os.path.join(ROOT_DIR, "dist")
WORK_DIR = os.path.join(ROOT_DIR, "build", "pyinstaller_work")
SPEC_DIR = os.path.join(ROOT_DIR, "build", "pyinstaller_spec")
ICON_PATH = os.path.join(TOOLS_DIR, "k360_studio.ico")
EXE_NAME = "MSI_K360_Studio"


def generate_app_icon(ico_path: str):
    """Generate a crisp multi-size Windows .ico (16..256 px) depicting K360 cyan-blue LCD."""
    sz = 256
    img = Image.new("RGBA", (sz, sz), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Outer dark metallic rounded square bezel
    draw.rounded_rectangle((12, 12, sz - 12, sz - 12), radius=52, fill=(14, 19, 30, 255), outline=(56, 189, 248, 255), width=8)
    # Inner glowing cyan-indigo ring
    draw.ellipse((34, 34, sz - 34, sz - 34), fill=(18, 26, 42, 255), outline=(99, 102, 241, 255), width=6)
    # Inner portrait 3:4 LCD screen rectangle
    draw.rounded_rectangle((74, 52, 182, 204), radius=14, fill=(6, 182, 212, 255), outline=(224, 242, 254, 255), width=5)
    # Stylized play/turbo triangle + flash bolt accent inside LCD
    draw.polygon([(108, 96), (108, 160), (158, 128)], fill=(11, 14, 20, 255))
    # Subtle top highlight bar
    draw.rounded_rectangle((96, 66, 160, 74), radius=4, fill=(224, 242, 254, 220))
    draw.rounded_rectangle((96, 182, 160, 190), radius=4, fill=(14, 19, 30, 180))

    img.save(ico_path, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print(f"Generated icon: {ico_path} ({os.path.getsize(ico_path):,} B)")


def main():
    generate_app_icon(ICON_PATH)

    # Collect bundled data files preserving exact relative layout inside sys._MEIPASS
    datas = [
        (os.path.join(TOOLS_DIR, "k360_flash_p2.ps1"), "tools"),
        (os.path.join(ROOT_DIR, "flasher", "MSI_B310_UpdateTool.exe"), "flasher"),
        (os.path.join(ROOT_DIR, "flasher", "MsiHid.dll"), "flasher"),
        (os.path.join(ROOT_DIR, "flasher", "SDK", "MSIDTOLEDISPDll.dll"), os.path.join("flasher", "SDK")),
        (os.path.join(ROOT_DIR, "flasher", "SDK", "NuSDKFWTOOL_v1_02.exe"), os.path.join("flasher", "SDK")),
        (os.path.join(ROOT_DIR, "stock", "MS_B130_LCLCD_v0005_20210617_woCKS.bin"), "stock"),
    ]
    for fn in sorted(os.listdir(os.path.join(ROOT_DIR, "build"))):
        if fn.startswith("k360_p") and (fn.endswith(".bin") or fn.endswith("_meta.json")):
            datas.append((os.path.join(ROOT_DIR, "build", fn), "build"))

    for src, _dst in datas:
        assert os.path.isfile(src), f"Missing required bundle asset: {src}"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onefile",
        "--noconsole",
        "--clean",
        "--noconfirm",
        "--name",
        EXE_NAME,
        "--icon",
        ICON_PATH,
        "--distpath",
        DIST_DIR,
        "--workpath",
        WORK_DIR,
        "--specpath",
        SPEC_DIR,
        "--paths",
        TOOLS_DIR,
        "--hidden-import",
        "k360_upload_gif",
        "--hidden-import",
        "k360s_codec",
    ]
    for mod in ("tkinter", "matplotlib", "scipy", "unittest", "pytest", "IPython", "notebook"):
        cmd.extend(["--exclude-module", mod])
    for src, dst in datas:
        cmd.extend(["--add-data", f"{src};{dst}"])
    cmd.append(os.path.join(TOOLS_DIR, "k360_uploader_gui.py"))

    print("Running PyInstaller with", len(datas), "bundled data assets...")
    subprocess.run(cmd, check=True)

    out_exe = os.path.join(DIST_DIR, f"{EXE_NAME}.exe")
    assert os.path.isfile(out_exe), f"Expected output EXE missing: {out_exe}"
    sz = os.path.getsize(out_exe)
    sha = hashlib.sha256(open(out_exe, "rb").read()).hexdigest().lower()
    print(f"\nBUILD SUCCESS: {out_exe}")
    print(f"  Size  : {sz:,} B ({sz / 1048576:.2f} MiB)")
    print(f"  SHA256: {sha}")


if __name__ == "__main__":
    main()
