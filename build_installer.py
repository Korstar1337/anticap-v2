# -*- coding: utf-8 -*-
"""build_installer.py —— 用 NSIS 把 dist\\AntiCapV2.exe 打包成单个安装程序 EXE

前置：先运行 build_exe.py 生成 dist\\AntiCapV2.exe。
NSIS：优先用仓库本地便携版 _installer_tools/nsis-3.10/makensis.exe，其次找系统 PATH 里的 makensis。
输出：dist\\AntiCapV2_Setup_2.0.exe（单文件安装程序，可直接发给别人双击安装）
"""
import os
import shutil
import subprocess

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


def main():
    app_exe = os.path.join(HERE, "dist", "AntiCapV2.exe")
    if not os.path.exists(app_exe):
        raise SystemExit("未找到 " + app_exe + "，请先运行 build_exe.py 生成主程序")

    makensis = find_makensis()
    cmd = [makensis, "/INPUTCHARSET", "UTF8", "/V3", "/OUTPUTCHARSET", "UTF8", "installer.nsi"]
    print("运行 NSIS 打包安装程序:", " ".join(cmd), flush=True)
    r = subprocess.run(cmd, cwd=HERE, capture_output=True)
    out_log = (r.stdout or b"").decode("utf-8", errors="replace")
    err_log = (r.stderr or b"").decode("utf-8", errors="replace")
    print(out_log, flush=True)
    if err_log:
        print(err_log, flush=True)
    if r.returncode != 0:
        raise SystemExit(f"NSIS 编译失败，返回码={r.returncode}")

    out = os.path.join(HERE, "dist", "AntiCapV2_Setup_2.0.exe")
    if not os.path.exists(out):
        raise SystemExit("编译报告成功但未找到输出文件: " + out)
    print(f"安装包已生成: {out}（{os.path.getsize(out) / 1024 / 1024:.2f} MB）", flush=True)


if __name__ == "__main__":
    main()
