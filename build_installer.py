"""
Build standalone Windows GUI installer: dist/RoseChatAI_<version>_x64-setup.exe
Uses Windows built-in .NET C# compiler (csc.exe) with embedded payload ZIP & custom .ico icon.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import json
import tempfile
import zipfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTALLER_DIR = BASE_DIR / "installer"
DIST_DIR = BASE_DIR / "dist"
PAYLOAD_ZIP = INSTALLER_DIR / "RoseChatAIPayload.zip"
CS_SOURCE = INSTALLER_DIR / "NebulaDeskSetup.cs"
ICON_PATH = BASE_DIR / "nebuladesk.ico"
VERSION_FILE = BASE_DIR / "version.json"


def get_app_version() -> str:
    try:
        data = json.loads(VERSION_FILE.read_text(encoding="utf-8"))
        version = str(data.get("version", "1.2.2")).strip()
        if version:
            return version
    except Exception:
        pass
    return "1.2.2"


APP_VERSION = get_app_version()
OUTPUT_EXE = DIST_DIR / f"RoseChatAI_{APP_VERSION}_x64-setup.exe"

CSC_CANDIDATES = [
    Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
    Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"),
]

PAYLOAD_FILES = [
    "main.py",
    "index.html",
    "landing.html",
    "auth.html",
    "admin.html",
    "version.json",
    "schema.sql",
    "requirements.txt",
    ".env.example",
    "nebuladesk.ico",
    "assets/nebuladesk-icon.png",
    "assets/rosechatai-mark.png",
    "assets/rosechatai-logo.png",
    "launch-nebuladesk.ps1",
    "launch-nebuladesk.vbs",
]


def maybe_sign_windows_exe(exe_path: Path) -> bool:
    """Sign with an optional trusted Authenticode certificate when CI provides one."""
    encoded_cert = os.getenv("WINDOWS_CODESIGN_PFX_BASE64", "").strip()
    if not encoded_cert:
        print("Warning: installer is unsigned; set WINDOWS_CODESIGN_PFX_BASE64 to enable Authenticode signing.")
        return False

    signtool = os.getenv("SIGNTOOL_PATH", "").strip() or shutil.which("signtool.exe")
    if not signtool:
        raise RuntimeError("WINDOWS_CODESIGN_PFX_BASE64 is set but signtool.exe was not found.")

    password = os.getenv("WINDOWS_CODESIGN_PFX_PASSWORD", "")
    timestamp_url = os.getenv("WINDOWS_CODESIGN_TIMESTAMP_URL", "http://timestamp.digicert.com")
    cert_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix="rosechat-signing-", suffix=".pfx", delete=False) as cert_file:
            cert_path = Path(cert_file.name)
            cert_file.write(base64.b64decode(encoded_cert, validate=True))
        cmd = [
            signtool,
            "sign",
            "/fd",
            "SHA256",
            "/f",
            str(cert_path),
            "/tr",
            timestamp_url,
            "/td",
            "SHA256",
        ]
        if password:
            cmd.extend(["/p", password])
        cmd.append(str(exe_path))
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"signtool.exe failed:\n{result.stdout}\n{result.stderr}")
        print(f"Signed installer with Authenticode: {exe_path}")
        return True
    finally:
        if cert_path:
            cert_path.unlink(missing_ok=True)


def build_windows_exe() -> Path:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    INSTALLER_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Build clean embedded payload ZIP (never includes private .env)
    with zipfile.ZipFile(PAYLOAD_ZIP, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in PAYLOAD_FILES:
            fpath = BASE_DIR / fname
            if fpath.exists():
                zf.write(fpath, arcname=fname)
        cards_dir = BASE_DIR / "assets" / "cards"
        if cards_dir.exists():
            for asset in sorted(cards_dir.iterdir()):
                if asset.is_file() and asset.suffix.lower() in {".jpg", ".jpeg", ".png", ".svg", ".webp"}:
                    zf.write(asset, arcname=f"assets/cards/{asset.name}")

    # 2. Locate Windows built-in csc.exe
    csc = next((p for p in CSC_CANDIDATES if p.exists()), None)
    if csc is None:
        raise RuntimeError("Windows .NET csc.exe compiler not found.")

    cmd = [
        str(csc),
        "/nologo",
        "/optimize+",
        "/target:winexe",
        "/platform:x64",
        f"/out:{OUTPUT_EXE}",
        f"/resource:{PAYLOAD_ZIP},RoseChatAIPayload.zip",
        "/reference:System.Windows.Forms.dll",
        "/reference:System.Drawing.dll",
        "/reference:System.IO.Compression.dll",
        "/reference:System.IO.Compression.FileSystem.dll",
    ]
    if ICON_PATH.exists():
        cmd.append(f"/win32icon:{ICON_PATH}")
    cmd.append(str(CS_SOURCE))

    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"csc.exe failed:\n{res.stdout}\n{res.stderr}")

    maybe_sign_windows_exe(OUTPUT_EXE)
    return OUTPUT_EXE


if __name__ == "__main__":
    exe_path = build_windows_exe()
    print(f"Built installer successfully: {exe_path} ({exe_path.stat().st_size:,} bytes)")

