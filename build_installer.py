# -*- coding: utf-8 -*-
"""build_installer.py —— 用 NSIS 把 dist\\AntiCapV2.exe 打包成单个安装程序 EXE

前置检查（修复「改了源码没重编 EXE 就打出旧版安装包」）：
  若 dist\\AntiCapV2.exe 不存在或比任何源码/资源旧，自动先用带 PyInstaller 的 Python 调用 build_exe.py 重编。

输出：dist\\AntiCapV2_Setup_2.0.exe（单文件安装程序，可直接发给别人双击安装）
"""
import glob
import importlib.util
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def find_makensis():
    local = os.path.join(HERE, "_installer_tools", "nsis-3.10", "makensis.exe")
    if os.path.exists(local):
        return local
    p = shutil.which("makensis")
    if p:
        return p
    for cand in (r"C:\Program Files (x86)\NSIS\makensis.exe", r"C:\Program Files\NSIS\makensis.exe"):
        if os.path.exists(cand):
            return cand
    raise SystemExit("未找到 makensis.exe（NSIS）。请把便携版 NSIS 放到 _installer_tools/nsis-3.10/")


def source_files():
    pats = ("*.py", "*.c", "*.h", "*.spec", "*.nsi")
    files = []
    for pat in pats:
        files.extend(glob.glob(os.path.join(HERE, pat)))
    for extra in ("version_info.txt", "anticap.ico", "wizard_banner.bmp"):
        p = os.path.join(HERE, extra)
        if os.path.exists(p):
            files.append(p)
    return files


def find_builder_python():
    if importlib.util.find_spec("PyInstaller") is not None:
        return sys.executable
    cand = r"C:\Users\lei\AppData\Local\Programs\Python\Python313\python.exe"
    if os.path.exists(cand):
        try:
            r = subprocess.run([cand, "-c", "import PyInstaller"], capture_output=True)
            if r.returncode == 0:
                return cand
        except Exception:
            pass
    py = shutil.which("py")
    if py:
        return None  # 调用方用 [py, "-3.13", ...]
    raise SystemExit("需要带 PyInstaller 的 Python（推荐 Python 3.13）来先重建 AntiCapV2.exe")


def ensure_exe_fresh():
    app_exe = os.path.join(HERE, "dist", "AntiCapV2.exe")
    need_build = not os.path.exists(app_exe)
    if not need_build:
        exe_mt = os.path.getmtime(app_exe)
        newer = [p for p in source_files()
                 if os.path.basename(p) not in ("build_installer.py",) and not p.endswith(".nsi")
                 and os.path.getmtime(p) > exe_mt + 1]
        if newer:
            need_build = True
            print("[build_installer] 检测到源码比 EXE 新（如 " +
                  ", ".join(os.path.basename(x) for x in newer[:5]) + "），先自动重编 AntiCapV2.exe ...", flush=True)
    if need_build:
        bpy = find_builder_python()
        if bpy:
            cmd = [bpy, os.path.join(HERE, "build_exe.py")]
        else:
            py = shutil.which("py")
            cmd = [py, "-3.13", os.path.join(HERE, "build_exe.py")]
        print("[build_installer] 执行:", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=HERE, check=True)
    return app_exe


def main():
    app_exe = ensure_exe_fresh()
    est_kb = max(1, int((os.path.getsize(app_exe) + 1023) // 1024))

    makensis = find_makensis()
    cmd = [makensis, "/INPUTCHARSET", "UTF8", "/V3", "/OUTPUTCHARSET", "UTF8",
           f"/DAPP_EST_SIZE_KB={est_kb}", "installer.nsi"]
    print("运行 NSIS 打包安装程序:", " ".join(cmd), flush=True)
    r = subprocess.run(cmd, cwd=HERE, capture_output=True)
    out_log = (r.stdout or b"").decode("utf-8", errors="replace")
    err_log = (r.stderr or b"").decode("utf-8", errors="replace")
    print(out_log, flush=True)
    if err_log:
        print(err_log, flush=True)
    if r.returncode != 0:
        raise SystemExit(f"NSIS 编译失败，返回码={r.returncode}")
    if "warning" in out_log.lower():
        raise SystemExit("[x] NSIS 编译产生警告（必须 0 警告才能出包，防止 $ 变量等被静默吞掉）:\n" + out_log[-2000:])

    out = os.path.join(HERE, "dist", "AntiCapV2_Setup_2.0.exe")
    if not os.path.exists(out):
        raise SystemExit("编译报告成功但未找到输出文件: " + out)
    print(f"安装包已生成: {out}（{os.path.getsize(out) / 1024 / 1024:.2f} MB）", flush=True)


if __name__ == "__main__":
    main()
