# -*- coding: utf-8 -*-
"""build_exe.py —— 一键把 anticap-v2 全部模块 + GUI + hook DLL 打包成单个 EXE

推荐用装有 PyInstaller 的 Python 3.13 运行：
  C:\\Users\\lei\\AppData\\Local\\Programs\\Python\\Python313\\python.exe build_exe.py

流程：
  1. 若找到 MinGW gcc 则重新编译 evasion_hook.c -> evasion_hook.dll（找不到 gcc 则用目录里已有的 dll）
  2. 生成多分辨率 anticap.ico（若不存在）
  3. 调用 PyInstaller --clean --noconfirm AntiCapV2.spec 打包单文件
  4. 输出 dist\\AntiCapV2.exe（单个可独立分发的 EXE）
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def find_gcc():
    g = shutil.which("gcc")
    if g:
        return g
    cand = r"D:\tools\winlibs\mingw64\bin\gcc.exe"
    return cand if os.path.exists(cand) else None


def build_dll():
    dll = os.path.join(HERE, "evasion_hook.dll")
    src = os.path.join(HERE, "evasion_hook.c")
    gcc = find_gcc()
    if gcc:
        cmd = [gcc, "-shared", "-O2", "-static", "-Wall", "-o", dll, src,
               "-ladvapi32", "-luser32", "-lkernel32"]
        print("[1/4] 编译 hook DLL:", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=HERE, check=True)
    elif not os.path.exists(dll):
        raise SystemExit("[x] 未找到 gcc 且目录下没有 evasion_hook.dll，请先编译 DLL")
    else:
        print("[1/4] 未找到 gcc，使用现有 evasion_hook.dll", flush=True)


def ensure_icon():
    ico = os.path.join(HERE, "anticap.ico")
    if os.path.exists(ico):
        print("[2/4] 图标已存在:", ico, flush=True)
        return
    try:
        from PIL import Image, ImageDraw
    except Exception:
        print("[2/4] 未装 Pillow 且无 anticap.ico，跳过图标（不影响运行）", flush=True)
        return
    S = 1024
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([32, 32, S - 32, S - 32], radius=200, fill=(13, 21, 38, 255))
    pts = [(512, 120), (850, 230), (830, 520), (760, 710), (512, 905),
           (264, 710), (194, 520), (174, 230)]
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).polygon(pts, fill=255)
    grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        t = y / S
        col = (int(103 + (14 - 103) * t), int(232 + (165 - 232) * t), int(249 + (233 - 249) * t), 255)
        gd.line([(0, y), (S, y)], fill=col)
    im.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(im)
    d.line([(345, 505), (465, 630), (685, 385)], fill=(9, 30, 46, 255), width=78, joint="curve")
    for cx, cy in [(345, 505), (465, 630), (685, 385)]:
        rr = 39
        d.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], fill=(9, 30, 46, 255))
    im.save(ico, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print("[2/4] 已生成图标:", ico, flush=True)


def main():
    os.chdir(HERE)
    build_dll()
    ensure_icon()

    import PyInstaller.__main__
    spec = os.path.join(HERE, "AntiCapV2.spec")
    print("[3/4] 运行 PyInstaller 打包单文件 EXE…", flush=True)
    PyInstaller.__main__.run([
        spec,
        "--clean",
        "--noconfirm",
        "--distpath", os.path.join(HERE, "dist"),
        "--workpath", os.path.join(HERE, "build"),
    ])
    out = os.path.join(HERE, "dist", "AntiCapV2.exe")
    if not os.path.exists(out):
        raise SystemExit("[x] 未找到输出 EXE: " + out)
    size_mb = os.path.getsize(out) / (1024 * 1024)
    print(f"[4/4] 打包完成！单个可执行文件: {out}（{size_mb:.1f} MB）", flush=True)


if __name__ == "__main__":
    main()
