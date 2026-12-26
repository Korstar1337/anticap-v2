# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files

block_cipher = None

hiddenimports = [
    "rt", "util_proc", "dpi_aware", "inject_shield", "winpick",
    "master", "protect_mine", "shield", "virtual_screen", "vscreen_host",
    "fog", "sentinel", "evasion", "harden", "watch", "preflight",
    "hotkey", "clipguard", "drvscan", "demo", "undo", "check",
    "tia_only", "switch_guard", "patch_api", "status", "test_all",
    "_decoy_window", "diag", "gui_app", "gui_widgets",
    "win32gui", "win32process", "win32ui", "win32con", "win32api",
    "win32security", "win32file", "win32event", "pythoncom", "pywintypes",
    "psutil", "pefile", "capstone",
]

datas = [
    ("evasion_hook.dll", "."),
    ("anticap.ico", "."),
] + collect_data_files("capstone")

a = Analysis(
    ["anticap_main.py"],
    pathex=["."],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["PyQt5", "PyQt6", "PySide2", "PySide6", "numpy", "pandas", "matplotlib"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="AntiCapV2",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="anticap.ico",
    uac_admin=False,
    dpi_aware=True,
    version="version_info.txt",
)
