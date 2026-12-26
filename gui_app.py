# -*- coding: utf-8 -*-
"""gui_app.py —— AntiCap V2 反采集防护控制台（纯 tkinter 暗色主题 GUI）"""
import ctypes
from ctypes import wintypes
import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import rt
import util_proc
from gui_widgets import (
    FONT_UI, FONT_MONO, C_BG, C_SIDE, C_PANEL, C_CARD, C_CARD_ALT, C_INPUT,
    C_BORDER, C_BORDER_SOFT, C_TEXT, C_MUTED, C_DIM, C_ACCENT, C_GREEN, C_AMBER,
    C_RED, C_BLUE, C_GREEN_BG, C_AMBER_BG, C_RED_BG,
    S, init_scale, fnt, setup_ttk_styles, make_btn, make_entry, entry_value,
    make_label, make_combo, Card, ToggleSwitch, toggle_row, rounded_poly,
    NavItem, TreeTable,
)

import gui_widgets as gw

PAGE_META = [
    ("dashboard", "总览与护盾", "一键防护方案、运行中守护任务与全局状态一览", "shield"),
    ("tia", "白名单排除模式", "只让指定软件被录屏看到，其余窗口实时注入隐藏（事件驱动）", "target"),
    ("patch", "API 打桩与注入", "远程 patch 采集 API、注入内嵌 Hook DLL 隐藏 PID 与吞日志", "code"),
    ("privacy", "隐私与切屏反制", "标题迷雾、剪贴板防护、全窗护盾、全局热键与切屏日志反制", "lock"),
    ("desktop", "虚拟屏与总控", "独立桌面隔离、诱饵窗口、进程基线快照与七阶段一键总控", "desktop"),
    ("tools", "检测与自检工具", "环境自检、穿透测试、驱动扫描、监控面审计与 10 项回归自检", "scan"),
]


class ScrollFrame:
    """自适应宽度的纵向滚动页面容器，body 为内容放置区（滚轮由 GUI 全局路由统一分发）"""

    def __init__(self, master):
        self.outer = tk.Frame(master, bg=C_BG)
        self.canvas = tk.Canvas(self.outer, bg=C_BG, highlightthickness=0, bd=0)
        self.sb = ttk.Scrollbar(self.outer, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.sb.set)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.sb.grid(row=0, column=1, sticky="ns")
        self.outer.rowconfigure(0, weight=1)
        self.outer.columnconfigure(0, weight=1)

        self.body = tk.Frame(self.canvas, bg=C_BG)
        for w in (self.outer, self.canvas, self.body):
            w._anticap_sf = self
        self.win_id = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.body.bind("<Configure>", self._on_body_cfg)
        self.canvas.bind("<Configure>", self._on_canvas_cfg)

    def _on_body_cfg(self, _e=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_cfg(self, e):
        self.canvas.itemconfigure(self.win_id, width=e.width)

    def scroll_units(self, delta):
        try:
            first, last = self.canvas.yview()
            if (delta < 0 and first <= 0.0) or (delta > 0 and last >= 1.0):
                return False
            self.canvas.yview_scroll(delta * 3, "units")
            return True
        except Exception:
            return False


def sync_tree(tree, rows, ids, tag_lists=None):
    """增量同步 Treeview，保持选中项/滚动位置，不闪烁"""
    tag_lists = tag_lists or [()] * len(rows)
    existing = set(tree.get_children())
    wanted = set(ids)
    for iid in existing - wanted:
        tree.delete(iid)
    for i, (iid, vals, ttags) in enumerate(zip(ids, rows, tag_lists)):
        parity = "odd" if i % 2 else "even"
        all_tags = (parity,) + tuple(ttags)
        if iid in existing:
            cur = tree.item(iid, "values")
            if tuple(str(v) for v in cur) != tuple(str(v) for v in vals) or tuple(tree.item(iid, "tags")) != all_tags:
                tree.item(iid, values=vals, tags=all_tags)
            if tree.index(iid) != i:
                tree.move(iid, "", i)
        else:
            tree.insert("", i, iid=iid, values=vals, tags=all_tags)


def classify_log_tag(text):
    low = text.lower()
    if any(k in text for k in ("[x]", "FAIL", "失败", "错误", "Traceback", "拒绝：", "异常")) or "error" in low:
        return "ERR"
    if any(k in text for k in ("[ok]", "PASS", "成功", "受保护", "生效", "已启动", "已恢复", "已注册")):
        return "OK"
    if any(k in text for k in ("WARN", "skip", "跳过", "[--]", "未运行", "未保护", "请确认")):
        return "WARN"
    return "INFO"


class TaskManager:
    """管理由 GUI 启动的 worker 子进程：stdout/stderr 合并管道实时读取到 GUI 队列"""

    def __init__(self, event_queue):
        self.q = event_queue
        self.items = {}
        self._lock = threading.Lock()

    def is_running(self, key):
        with self._lock:
            info = self.items.get(key)
            if info and info["proc"].poll() is None:
                return True
            return False

    def get(self, key):
        with self._lock:
            return self.items.get(key)

    def pop_if_match(self, key, pid):
        with self._lock:
            info = self.items.get(key)
            if info and info["proc"].pid == pid:
                del self.items[key]

    def start(self, key, title, script, args, kind="daemon", unique=True, timeout=None):
        with self._lock:
            if unique and key in self.items and self.items[key]["proc"].poll() is None:
                old_pid = self.items[key]["proc"].pid
                self.q.put(("log", f"[{title}] 任务已在运行中 (PID={old_pid})，无需重复启动。\n", "WARN"))
                return None
            self.items.pop(key, None)
        try:
            p = rt.spawn_script(script, *args, pipe=True)
        except Exception as e:
            self.q.put(("log", f"[{title}] 启动失败: {e}\n", "ERR"))
            return None
        info = {
            "proc": p, "title": title, "script": script,
            "start": time.time(), "kind": kind, "key": key, "args": list(args),
        }
        with self._lock:
            self.items[key] = info
        t = threading.Thread(target=self._reader, args=(key, p, title), daemon=True)
        t.start()
        self.q.put(("log", f"[{title}] 已启动 PID={p.pid}  cmd: {' '.join(rt.script_cmd(script, *args))}\n", "CMD"))
        self.q.put(("tasks_changed", None, None))
        return p

    def _reader(self, key, proc, title):
        try:
            while True:
                raw = proc.stdout.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace")
                self.q.put(("log", f"[{title}] {line}", None))
        except Exception as e:
            self.q.put(("log", f"[{title}] 日志读取结束: {e}\n", "DIM"))
        finally:
            rc = proc.poll()
            if rc is None:
                try:
                    rc = proc.wait(timeout=3)
                except Exception:
                    rc = proc.poll()
            try:
                proc.stdout.close()
            except Exception:
                pass
            self.q.put(("task_exit", (key, proc.pid, rc, title), None))

    def stop(self, key):
        with self._lock:
            info = self.items.get(key)
        if not info:
            return False
        p = info["proc"]
        if p.poll() is None:
            rt.stop_popen(p, timeout=3.0)
        self.pop_if_match(key, p.pid)
        self.q.put(("log", f"[{info['title']}] 已结束进程树 PID={p.pid}\n", "WARN"))
        self.q.put(("tasks_changed", None, None))
        return True

    def stop_script(self, script_basename):
        """结束所有指定脚本的运行实例（批量停止进程树，含内层 worker 与其子进程，去重 PID）"""
        sl = script_basename.lower()
        popens = []
        tracked_pids = set()
        with self._lock:
            for key, info in list(self.items.items()):
                if info["script"].lower() == sl and info["proc"].poll() is None:
                    popens.append((key, info["proc"]))
                    tracked_pids.add(info["proc"].pid)
        helper_pids = []
        try:
            for pid, script in util_proc.list_helpers():
                if script.lower() == sl and pid not in tracked_pids:
                    helper_pids.append(pid)
        except Exception:
            pass
        all_pids = list(tracked_pids) + helper_pids
        if all_pids:
            rt.stop_pids(all_pids, timeout=3.0)
        for key, p in popens:
            try:
                p.wait(timeout=1.0)
            except Exception:
                pass
            self.pop_if_match(key, p.pid)
        self.q.put(("tasks_changed", None, None))
        return all_pids


class AntiCapGUI:
    def __init__(self):
        import dpi_aware
        dpi_aware.ensure_dpi_aware()
        self.root = tk.Tk()
        init_scale(self.root)
        setup_ttk_styles(self.root)
        self.root.title("AntiCap V2 · 反采集防护控制台")
        self.root.configure(bg=C_BG)

        try:
            icon_path = rt.bundled_resource_path("anticap.ico")
            if icon_path:
                self.root.iconbitmap(icon_path)
        except Exception:
            pass

        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w, h = min(S(1240), int(sw * 0.92)), min(S(810), int(sh * 0.90))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.minsize(S(1060), S(680))

        self.q = queue.Queue()
        self.tasks = TaskManager(self.q)
        self.current_page = "dashboard"
        self.self_shield = False
        self.auto_scroll = True
        self.log_visible = True
        self.status_busy = False
        self.proc_busy = False
        self.tia_busy = False
        self.last_status = {}
        self.page_frames = {}
        self.navs = {}
        self.tia_rows_raw = []

        self._init_vars()
        self._build_shell()
        self._build_pages()
        self._build_log_console()
        self.show_page("dashboard")
        self.root.bind_all("<MouseWheel>", self._on_global_wheel)

        self.root.after(80, self._drain_queue)
        self.root.after(250, self._kick_status_poll)
        self.root.after(600, lambda: self.refresh_process_list(manual=False))
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        for idx, (pkey, *_rest) in enumerate(PAGE_META, 1):
            self.root.bind(f"<Control-Key-{idx}>", lambda e, k=pkey: self.show_page(k))

        self.log_line("[系统] 控制台初始化完成（单文件整合版，全部模块内置，无需外部 Python）。", "CMD")
        if not rt.is_admin():
            self.log_line("[提示] 当前为标准用户权限：基础护盾/同权限注入可用；跨高权限窗口注入、驱动检测、审计管理建议点击左侧「UAC 提权重启」。", "WARN")

    def _init_vars(self):
        # Dashboard
        self.pm_names = tk.StringVar(value="DeepSeek Harness,msedge,chrome")
        self.pm_fog = tk.BooleanVar(value=False)
        self.pm_decoy = tk.StringVar(value="系统空闲进程")
        self.pm_interval = tk.StringVar(value="2000")
        self.watch_kill = tk.BooleanVar(value=False)
        self.watch_noheal = tk.BooleanVar(value=False)
        self.watch_interval = tk.StringVar(value="2000")

        # TIA
        import tia_only
        self.tia_allow = tk.StringVar(value=",".join(tia_only.DEFAULT_ALLOW))
        self.tia_keep = tk.StringVar(value="")
        self.tia_decoy = tk.StringVar(value="系统空闲进程")
        self.tia_fog = tk.BooleanVar(value=False)
        self.tia_interval = tk.StringVar(value="3000")

        # Patch & Hook
        self.patch_pid = tk.StringVar(value="")
        self.patch_preset = tk.StringVar(value="capture")
        self.patch_proc_filter = tk.StringVar(value="")
        self.hook_target_pid = tk.StringVar(value="")
        self.hook_hide_pids = tk.StringVar(value="")
        self.hook_logdir = tk.StringVar(value="")
        self.custom_dll_path = tk.StringVar(value="")

        # Privacy
        self.fog_name = tk.StringVar(value="msedge,chrome")
        self.fog_pid = tk.StringVar(value="0")
        self.fog_decoy = tk.StringVar(value="系统空闲进程")
        self.fog_restore = tk.BooleanVar(value=True)
        self.fog_log = tk.StringVar(value="")
        self.fog_interval = tk.StringVar(value="400")

        self.clip_mode = tk.StringVar(value="watch")
        self.clip_interval = tk.StringVar(value="2000")
        self.clip_text = tk.StringVar(value="[clipboard blocked]")

        self.shield_name = tk.StringVar(value="")
        self.shield_pid = tk.StringVar(value="0")
        self.shield_cloak = tk.BooleanVar(value=False)
        self.shield_include_self = tk.BooleanVar(value=False)
        self.shield_interval = tk.StringVar(value="500")

        self.hotkey_mod = tk.StringVar(value="ctrl+alt+shift")

        # Desktop & master
        self.vs_launch_exe = tk.StringVar(value="")
        self.vs_launch_args = tk.StringVar(value="")
        self.master_path = tk.StringVar(value="")

        # Tools
        self.obf_path = tk.StringVar(value="")
        self.test_skip_patch = tk.BooleanVar(value=False)
        self.demo_restore = tk.BooleanVar(value=True)

    # ---------------------------------------------------------------- shell
    def _build_shell(self):
        outer = tk.Frame(self.root, bg=C_BG)
        outer.pack(fill="both", expand=True)

        # 左侧侧边栏
        side = tk.Frame(outer, bg=C_SIDE, width=S(220))
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        sep = tk.Frame(outer, bg=C_BORDER_SOFT, width=S(1))
        sep.pack(side="left", fill="y")

        # 品牌区
        brand = tk.Frame(side, bg=C_SIDE)
        brand.pack(fill="x", padx=S(16), pady=(S(20), S(14)))
        logo_cv = tk.Canvas(brand, width=S(34), height=S(34), bg=C_SIDE, highlightthickness=0, bd=0)
        logo_cv.pack(side="left")
        pts = [S(17), S(1), S(32), S(7), S(31), S(20), S(17), S(32), S(3), S(20), S(2), S(7)]
        logo_cv.create_polygon(pts, fill=C_ACCENT, outline="")
        logo_cv.create_line(S(10), S(16), S(15), S(22), S(25), S(11), fill="#062531", width=S(3), capstyle="round")

        bt = tk.Frame(brand, bg=C_SIDE)
        bt.pack(side="left", padx=(S(10), 0))
        make_label(bt, "ANTICAP", size=16, bold=True, color=C_TEXT, bg=C_SIDE).pack(anchor="w")
        make_label(bt, "V2 · 反采集控制台", size=9, color=C_MUTED, bg=C_SIDE).pack(anchor="w")

        # 分隔标题
        make_label(side, "  功能导航", size=8.5, color=C_DIM, bg=C_SIDE).pack(anchor="w", padx=S(12), pady=(S(4), S(6)))

        nav_wrap = tk.Frame(side, bg=C_SIDE)
        nav_wrap.pack(fill="x")
        for key, title, sub, icon in PAGE_META:
            nav = NavItem(nav_wrap, key, title, icon, self.show_page)
            nav.frame.pack(fill="x", pady=S(2))
            nav.canvas.configure(width=S(218))
            self.navs[key] = nav

        # 侧边栏底部状态与提权卡片
        bottom = tk.Frame(side, bg=C_SIDE)
        bottom.pack(side="bottom", fill="x", padx=S(14), pady=S(14))

        admin_card = tk.Frame(bottom, bg=C_PANEL, highlightthickness=1, highlightbackground=C_BORDER, bd=0)
        admin_card.pack(fill="x")
        make_label(admin_card, "运行权限", size=8.5, color=C_MUTED, bg=C_PANEL).pack(anchor="w", padx=S(10), pady=(S(8), 0))
        self.admin_lbl = make_label(admin_card, "检测中…", size=10.5, bold=True, color=C_AMBER, bg=C_PANEL)
        self.admin_lbl.pack(anchor="w", padx=S(10), pady=(S(2), S(6)))
        self.btn_elevate = make_btn(admin_card, "UAC 提权重启（获取完整能力）", self.do_elevate, kind="amber", size=9, padx=8, pady=5)
        self.btn_elevate.pack(fill="x", padx=S(10), pady=(0, S(10)))

        tk.Label(bottom, text="数据目录\n" + rt.DATA_DIR, wraplength=S(188), justify="left", anchor="w",
                 fg=C_DIM, bg=C_SIDE, font=fnt(8), bd=0).pack(fill="x", anchor="w", pady=(S(8), S(4)))
        make_btn(bottom, "打开数据目录", self.open_data_dir, kind="subtle", size=8.5, padx=8, pady=4).pack(fill="x")

        # 右侧主区域（上：顶栏；中：页面容器；下：共享日志控制台）
        right = tk.Frame(outer, bg=C_BG)
        right.pack(side="left", fill="both", expand=True)

        header = tk.Frame(right, bg=C_PANEL, height=S(68))
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Frame(right, bg=C_BORDER_SOFT, height=S(1)).pack(fill="x")

        ht = tk.Frame(header, bg=C_PANEL)
        ht.pack(side="left", fill="y", padx=S(20), pady=S(12))
        self.page_title_lbl = make_label(ht, "总览与护盾", size=14, bold=True, color=C_TEXT, bg=C_PANEL)
        self.page_title_lbl.pack(anchor="w")
        self.page_sub_lbl = make_label(ht, "", size=9, color=C_MUTED, bg=C_PANEL)
        self.page_sub_lbl.pack(anchor="w")

        hr = tk.Frame(header, bg=C_PANEL)
        hr.pack(side="right", padx=S(18))
        self.btn_self_shield = make_btn(hr, "本窗防截屏: 关", self.toggle_self_shield, kind="subtle", size=9, padx=10, pady=6)
        self.btn_self_shield.pack(side="left", padx=(0, S(10)), pady=S(12))
        self.btn_toggle_log = make_btn(hr, "收起控制台", self.toggle_log_panel, kind="subtle", size=9, padx=10, pady=6)
        self.btn_toggle_log.pack(side="left", padx=(0, S(10)), pady=S(12))
        make_btn(hr, "一键全部恢复 (Undo)", self.confirm_undo_all, kind="danger", size=9.5, padx=12, pady=6).pack(side="left", pady=S(12))

        self.mid_paned = tk.PanedWindow(
            right, orient="vertical", bg=C_BG, bd=0, sashwidth=S(5),
            sashrelief="flat", sashpad=0, handlesize=0, showhandle=False,
        )
        self.mid_paned.pack(fill="both", expand=True)

        self.page_host = tk.Frame(self.mid_paned, bg=C_BG)
        self.mid_paned.add(self.page_host, stretch="always", minsize=S(300))

    # ------------------------------------------------------------- pages
    def _new_scroll_page(self, key):
        sf = ScrollFrame(self.page_host)
        self.page_frames[key] = sf
        sf.outer.place(relx=0, rely=0, relwidth=1, relheight=1)
        return sf.body

    def _build_pages(self):
        self._build_dashboard_page()
        self._build_tia_page()
        self._build_patch_page()
        self._build_privacy_page()
        self._build_desktop_page()
        self._build_tools_page()

    def _build_log_console(self):
        log_panel = self.log_panel_widget = tk.Frame(self.mid_paned, bg=C_PANEL, highlightthickness=1, highlightbackground=C_BORDER_SOFT, bd=0)
        self.mid_paned.add(log_panel, stretch="never", minsize=S(110))
        self.root.after(300, self._init_sash_pos)

        lh = tk.Frame(log_panel, bg=C_PANEL)
        lh.pack(fill="x", padx=S(12), pady=(S(6), S(4)))
        dot = tk.Canvas(lh, width=S(10), height=S(10), bg=C_PANEL, highlightthickness=0)
        dot.create_oval(1, 1, S(9), S(9), fill=C_GREEN, outline="")
        dot.pack(side="left", padx=(0, S(6)))
        make_label(lh, "实时输出控制台", size=9.5, bold=True, color=C_TEXT, bg=C_PANEL).pack(side="left")
        self.log_hint = make_label(lh, "所有任务日志实时汇入此处", size=8.5, color=C_DIM, bg=C_PANEL)
        self.log_hint.pack(side="left", padx=S(12))

        lr = tk.Frame(lh, bg=C_PANEL)
        lr.pack(side="right")
        self.btn_autoscroll = make_btn(lr, "自动滚动: 开", self.toggle_autoscroll, kind="subtle", size=8.5, padx=8, pady=2)
        self.btn_autoscroll.pack(side="left", padx=(0, S(6)))
        make_btn(lr, "清空", self.clear_log, kind="subtle", size=8.5, padx=8, pady=2).pack(side="left", padx=(0, S(6)))
        make_btn(lr, "保存日志…", self.save_log, kind="subtle", size=8.5, padx=8, pady=2).pack(side="left")

        lb = tk.Frame(log_panel, bg=C_INPUT)
        lb.pack(fill="both", expand=True, padx=S(10), pady=(0, S(8)))
        self.log_text = tk.Text(
            lb, bg=C_INPUT, fg=C_TEXT, font=(FONT_MONO, 10), relief="flat", bd=0,
            wrap="word", insertbackground=C_ACCENT, state="disabled",
            padx=S(8), pady=S(6), highlightthickness=0,
        )
        lsb = ttk.Scrollbar(lb, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=lsb.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")

        for tag, color in (("INFO", C_TEXT), ("OK", C_GREEN), ("ERR", C_RED), ("WARN", C_AMBER),
                           ("CMD", C_ACCENT), ("DIM", C_MUTED), ("TS", C_DIM)):
            self.log_text.tag_configure(tag, foreground=color)

    def _init_sash_pos(self):
        try:
            self.root.update_idletasks()
            th = self.mid_paned.winfo_height()
            if th > S(300) and self.log_visible:
                pos = max(S(320), int(th * 0.80))
                self.mid_paned.sash_place(0, 0, pos)
        except Exception:
            pass

    def toggle_log_panel(self):
        self.log_panel_widget.pack_forget()
        try:
            self.mid_paned.forget(self.log_panel_widget)
        except Exception:
            pass
        if self.log_visible:
            self.log_visible = False
            self.btn_toggle_log.configure(text="展开控制台")
        else:
            self.log_visible = True
            self.btn_toggle_log.configure(text="收起控制台")
            self.mid_paned.add(self.log_panel_widget, stretch="never", minsize=S(110))
            self.root.after(50, self._init_sash_pos)

    def _on_global_wheel(self, e):
        """滚轮全局路由：页面任意子控件（卡片/标签/按钮/输入框）上方都能滚页面；日志框/表格上方只滚控件自身"""
        cur = getattr(e, "widget", None)
        target_sf = None
        for _ in range(80):
            if cur is None:
                break
            try:
                if cur is self.log_text or cur.winfo_class() == "Treeview":
                    return None
            except Exception:
                pass
            sf = getattr(cur, "_anticap_sf", None)
            if sf is not None:
                target_sf = sf
                break
            try:
                cur = cur.master
            except Exception:
                cur = None
        if target_sf is None:
            return None
        delta = e.delta or 0
        if delta == 0:
            return None
        target_sf.scroll_units(-1 * int(delta / 120) if abs(delta) >= 120 else (-1 if delta > 0 else 1))
        return "break"

    # ---------------------------------------------------------- log utils
    def log_line(self, a, b=None, c=None):
        valid_tags = {"INFO", "OK", "ERR", "WARN", "CMD", "DIM"}
        if b is not None and b in valid_tags and c is None:
            line = a if a.endswith("\n") else a + "\n"
            self._append_log("", line, b)
        else:
            msg = (a + " " + b) if (a and b) else (a or b or "")
            line = msg if msg.endswith("\n") else msg + "\n"
            self._append_log("", line, c or classify_log_tag(line))

    def _append_log(self, prefix, line, tag):
        t = self.log_text
        t.configure(state="normal")
        if prefix:
            t.insert("end", f"{prefix} ", "DIM")
        t.insert("end", line, tag or classify_log_tag(line))
        try:
            nlines = int(t.index("end-1c").split(".")[0])
            if nlines > 5000:
                t.delete("1.0", "800.0")
        except Exception:
            pass
        t.configure(state="disabled")
        if self.auto_scroll:
            t.see("end")

    def clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def toggle_autoscroll(self):
        self.auto_scroll = not self.auto_scroll
        self.btn_autoscroll.configure(text=f"自动滚动: {'开' if self.auto_scroll else '关'}")

    def save_log(self):
        p = filedialog.asksaveasfilename(
            title="保存控制台日志",
            initialdir=rt.DATA_DIR,
            defaultextension=".txt",
            filetypes=[("文本文件", "*.txt"), ("日志文件", "*.log"), ("所有文件", "*.*")],
        )
        if not p:
            return
        try:
            with open(p, "w", encoding="utf-8") as f:
                f.write(self.log_text.get("1.0", "end-1c"))
            self.log_line("[日志]", f"日志已保存到 {p}", "OK")
        except Exception as e:
            messagebox.showerror("保存失败", str(e))

    # ---------------------------------------------------------- navigation
    def show_page(self, key):
        self.current_page = key
        for k, nav in self.navs.items():
            nav.set_selected(k == key)
        sf = self.page_frames.get(key)
        if sf:
            sf.outer.lift()
        for k, title, sub, _ in PAGE_META:
            if k == key:
                self.page_title_lbl.configure(text=title)
                self.page_sub_lbl.configure(text=sub)
        if key == "tia":
            self.refresh_tia_preview()
        elif key == "patch":
            self.refresh_process_list(manual=False)

    def open_data_dir(self):
        try:
            os.makedirs(rt.DATA_DIR, exist_ok=True)
            os.startfile(rt.DATA_DIR)
        except Exception as e:
            self.log_line("[系统]", f"打开目录失败: {e}", "ERR")

    # -------------------------------------------------------- self shield
    def toggle_self_shield(self):
        self._sync_self_shield_state()
        self.root.update_idletasks()
        hwnd = ctypes.windll.user32.GetAncestor(self.root.winfo_id(), 2)
        if not hwnd:
            hwnd = self.root.winfo_id()
        target = 0 if self.self_shield else 0x11
        ctypes.set_last_error(0)
        ok = ctypes.windll.user32.SetWindowDisplayAffinity(wintypes.HWND(hwnd), wintypes.DWORD(target))
        if ok:
            self._sync_self_shield_state()
            self.log_line("[本窗护盾]", f"控制台窗口 WDA={hex(target)} 设置成功（对截图/录屏呈黑）" if self.self_shield else "本窗防截屏已关闭", "OK")
        else:
            err = ctypes.get_last_error()
            self.log_line("[本窗护盾]", f"SetWindowDisplayAffinity 失败 err={err}（hwnd={hwnd}）", "ERR")

    # --------------------------------------------------------- task ops
    def stop_script_group(self, script, label):
        self.log_line(f"[{label}]", "正在后台停止匹配进程树…", "INFO")

        def work():
            killed = self.tasks.stop_script(script)
            msg = f"已停止 {len(killed)} 个进程{f' (PID: {killed})' if killed else '（当前没有运行中的该守护）'}"
            self.q.put(("log", f"[{label}] {msg}\n", "WARN" if killed else "INFO"))

        threading.Thread(target=work, daemon=True).start()

    def stop_all_helpers(self):
        self.log_line("[任务中心]", "正在后台停止守护与托管后台任务…", "INFO")

        def work():
            pids = set()
            try:
                pids.update(pid for pid, _ in util_proc.stop_helpers(daemons_only=True, timeout=3.0))
            except Exception as e:
                self.q.put(("log", f"[任务中心] 停止守护异常: {e}\n", "ERR"))
            tracked = []
            with self.tasks._lock:
                for key, info in list(self.tasks.items.items()):
                    if info["proc"].poll() is None:
                        tracked.append((key, info["proc"]))
            t_pids = [p.pid for _, p in tracked]
            if t_pids:
                rt.stop_pids(t_pids, timeout=3.0)
                pids.update(t_pids)
            for key, p in tracked:
                try:
                    p.wait(timeout=1.0)
                except Exception:
                    pass
                self.tasks.pop_if_match(key, p.pid)
            self.q.put(("log", f"[任务中心] 已结束 {len(pids)} 个守护/后台进程树"
                              "（目标进程内已注入的常驻线程/API 打桩请用「一键全部恢复」还原）\n", "WARN"))
            self.q.put(("tasks_changed", None, None))

        threading.Thread(target=work, daemon=True).start()

    def confirm_undo_all(self):
        ok = messagebox.askyesno(
            "一键全部恢复确认",
            "将执行完整撤销（自动还原现场，保留你的基线快照文件）：\n"
            "1. 切回 Default 桌面并结束防护/守护 worker（不杀本控制台与调用方祖先）\n"
            "2. 安全通知常驻护盾线程退出、确认退出后释放远程内存\n"
            "3. 还原所有已打桩采集 API 的原始字节\n"
            "4. 恢复 fog 与白名单迷雾改过的全部原始窗口标题\n"
            "5. 取消窗口护盾并解除 DWM 隐藏（含不可见窗口，按首次记录还原）\n"
            "6. 清空 Hook DLL 过滤配置并清理临时状态记录\n\n确定执行吗？",
            parent=self.root,
        )
        if not ok:
            return
        self.log_line("[一键恢复]", "开始执行完整撤销流程…", "CMD")

        def worker():
            try:
                r = rt.run_script("undo.py", timeout=150, capture=True)
                for ln in (r.stdout or "").splitlines():
                    self.q.put(("log", f"[undo] {ln}\n", None))
                if r.stderr:
                    self.q.put(("log", f"[undo stderr] {r.stderr[:500]}\n", "WARN"))
                self.q.put(("log", f"[一键恢复] 完成，返回码={r.returncode}\n",
                            "OK" if r.returncode == 0 else "WARN"))
                self.q.put(("undo_done", r.returncode, None))
            except Exception as e:
                self.q.put(("log", f"[一键恢复] 执行异常: {e}\n", "ERR"))
                self.q.put(("undo_done", -1, None))

        threading.Thread(target=worker, daemon=True).start()

    def _sync_self_shield_state(self):
        try:
            hwnd = ctypes.windll.user32.GetAncestor(self.root.winfo_id(), 2) or self.root.winfo_id()
            a = wintypes.DWORD()
            got = ctypes.windll.user32.GetWindowDisplayAffinity(wintypes.HWND(hwnd), ctypes.byref(a))
            self.self_shield = bool(got and a.value == 0x11)
            self.btn_self_shield.configure(
                text=f"本窗防截屏: {'开' if self.self_shield else '关'}",
                bg=C_GREEN_BG if self.self_shield else "#131E33",
                fg=C_GREEN if self.self_shield else "#AFC1DE",
            )
        except Exception:
            pass

    def do_elevate(self):
        if rt.is_admin():
            self.log_line("[提权]", "当前已经是管理员权限，无需提权。", "INFO")
            return
        if not messagebox.askokcancel(
            "UAC 提权重启",
            "将请求 Windows 管理员权限（弹出 UAC 授权框）重新启动本控制台。\n"
            "授权后当前窗口自动关闭，新打开的管理员控制台会继续接管已有的守护进程。\n\n是否继续？",
            parent=self.root,
        ):
            return
        if rt.relaunch_elevated(["--replace-gui"]):
            self.root.destroy()
        else:
            messagebox.showwarning("提权未完成", "UAC 授权被取消或提权失败。", parent=self.root)

    # ------------------------------------------------------ form helpers
    def _row(self, parent, pady=(0, 6)):
        r = tk.Frame(parent, bg=parent["bg"])
        r.pack(fill="x", pady=pady)
        return r

    def _field(self, parent, label, var, width=26, hint="", label_w=12):
        r = self._row(parent, pady=(0, S(5)))
        make_label(r, label, size=9.5, color=C_MUTED, bg=parent["bg"]).pack(side="left", padx=(0, S(8)))
        e = make_entry(r, var=var, width=width)
        e.pack(side="left", ipady=S(4), padx=(0, S(8)))
        if hint:
            make_label(r, hint, size=8.5, color=C_DIM, bg=parent["bg"]).pack(side="left")
        return e

    # ------------------------------------------------------- dashboard
    def _build_dashboard_page(self):
        body = self._new_scroll_page("dashboard")

        # KPI 卡片行
        kpi_row = tk.Frame(body, bg=C_BG)
        kpi_row.pack(fill="x", padx=S(14), pady=(S(14), S(4)))
        self.kpi_vars = []
        self.kpi_sub_vars = []
        defs = [
            ("受保护窗口", C_GREEN),
            ("运行中守护", C_ACCENT),
            ("已打桩 API", C_BLUE),
            ("监控面 / Sysmon", C_AMBER),
        ]
        for i, (label, color) in enumerate(defs):
            card = tk.Frame(kpi_row, bg=C_CARD, highlightthickness=1, highlightbackground=C_BORDER, bd=0)
            card.pack(side="left", fill="both", expand=True, padx=(0 if i == 0 else S(5), 0 if i == 3 else S(5)))
            head = tk.Frame(card, bg=C_CARD)
            head.pack(fill="x", padx=S(14), pady=(S(10), 0))
            bar = tk.Canvas(head, width=S(4), height=S(12), bg=C_CARD, highlightthickness=0)
            bar.create_rectangle(0, 0, S(4), S(12), fill=color, outline="")
            bar.pack(side="left", padx=(0, S(6)))
            make_label(head, label, size=9.5, color=C_MUTED, bg=C_CARD).pack(side="left")

            vvar = tk.StringVar(value="—")
            svar = tk.StringVar(value="加载中…")
            self.kpi_vars.append(vvar)
            self.kpi_sub_vars.append(svar)
            num_lbl = tk.Label(card, textvariable=vvar, fg=color, bg=C_CARD, font=fnt(20, True), anchor="w", bd=0)
            num_lbl.pack(fill="x", padx=S(14), pady=(S(4), 0))
            tk.Label(card, textvariable=svar, fg=C_MUTED, bg=C_CARD, font=fnt(8.5), anchor="w", bd=0).pack(fill="x", padx=S(14), pady=(0, S(10)))

        # 主护盾卡
        c1 = Card(body, "AI + 浏览器定向护盾", "protect_mine.py · 常驻线程自维持 WDA_EXCLUDEFROMCAPTURE，每窗口只注入一次")
        c1.frame.pack(fill="x", padx=S(14), pady=(S(10), S(5)))
        self._field(c1.body, "目标进程关键字", self.pm_names, width=36, hint="按进程名包含匹配，逗号分隔")
        r2 = self._row(c1.body, pady=(S(2), S(8)))
        toggle_row(r2, "开启标题迷雾", self.pm_fog, hint="额外启动 fog.py 改窗口标题", bg=C_CARD).pack(side="left", padx=(0, S(18)))
        make_label(r2, "诱饵标题", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(r2, var=self.pm_decoy, width=16).pack(side="left", ipady=S(3), padx=(0, S(14)))
        make_label(r2, "检查间隔(ms)", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(r2, var=self.pm_interval, width=8).pack(side="left", ipady=S(3))
        r3 = self._row(c1.body, pady=(0, 0))
        make_btn(r3, "启动定向护盾守护", self.start_protect_mine, kind="primary", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "立即施加一次", self.protect_mine_once, kind="normal", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "查看护盾状态", lambda: self.tasks.start("pm_status", "护盾状态", "protect_mine.py", ["--status", "--names", self.pm_names.get()], kind="once"), kind="normal", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "停止定向守护", lambda: self.stop_script_group("protect_mine.py", "定向护盾"), kind="danger", size=9.5).pack(side="left")
        make_label(c1.body, "提示：常驻线程装进目标进程后由目标自己维持护盾（关面板也不失效）；要彻底取消请点右上角「一键全部恢复」。",
                   size=8.5, color=C_DIM, bg=C_CARD).pack(anchor="w", pady=(S(8), 0))

        # Watch 守护卡
        c2 = Card(body, "自愈守护与可疑监控", "watch.py · 护盾掉了自动补装、helper 挂掉自动重启、监控可疑采集进程")
        c2.frame.pack(fill="x", padx=S(14), pady=S(5))
        rw1 = self._row(c2.body, pady=(0, S(6)))
        toggle_row(rw1, "可疑进程直接结束 (--kill)", self.watch_kill, hint="默认只记录", bg=C_CARD).pack(side="left", padx=(0, S(20)))
        toggle_row(rw1, "禁用自愈 (--no-heal)", self.watch_noheal, bg=C_CARD).pack(side="left", padx=(0, S(20)))
        make_label(rw1, "间隔(ms)", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(rw1, var=self.watch_interval, width=8).pack(side="left", ipady=S(3))
        rw2 = self._row(c2.body, pady=(S(4), 0))
        make_btn(rw2, "启动自愈守护", self.start_watch, kind="success", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(rw2, "停止自愈守护", lambda: self.stop_script_group("watch.py", "自愈守护"), kind="danger", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(rw2, "可疑进程扫描 (scan)", lambda: self.tasks.start("harden_scan", "可疑扫描", "harden.py", ["scan"], kind="once"), kind="normal", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(rw2, "进程嗅探 (sniff)", lambda: self.tasks.start("sniff", "进程嗅探", "sentinel.py", ["sniff"], kind="once"), kind="normal", size=9.5).pack(side="left")

        # 任务中心卡
        c3 = Card(body, "任务中心 · 运行中的守护与后台任务", "含面板托管任务与系统内已运行的套件 worker，可单独结束")
        c3.frame.pack(fill="x", padx=S(14), pady=(S(5), S(14)))
        tt = TreeTable(c3.body, ("name", "pid", "src", "state"),
                       ("任务 / 脚本", "PID", "来源", "运行时长 / 状态"), (260, 90, 150, 170), height=6)
        self.tasks_tree = tt.tree
        tt.wrap.pack(fill="x")
        self.tasks_tree.bind("<Double-1>", lambda e: self.stop_selected_task())
        rb = self._row(c3.body, pady=(S(8), 0))
        make_btn(rb, "刷新列表", self.refresh_tasks_table, kind="normal", size=9, padx=10, pady=4).pack(side="left", padx=(0, S(8)))
        make_btn(rb, "停止选中任务", self.stop_selected_task, kind="danger", size=9, padx=10, pady=4).pack(side="left", padx=(0, S(8)))
        make_btn(rb, "停止全部守护进程", self.stop_all_helpers, kind="danger", size=9, padx=10, pady=4).pack(side="left", padx=(0, S(8)))

    def start_protect_mine(self):
        names = self.pm_names.get().strip()
        args = ["--names", names, "--interval", self.pm_interval.get().strip() or "2000"]
        if self.pm_fog.get():
            args += ["--fog", "--decoy", self.pm_decoy.get().strip() or "系统空闲进程"]
        self.tasks.start("protect_mine", "定向护盾", "protect_mine.py", args, kind="daemon", unique=True)

    def protect_mine_once(self):
        self.tasks.start("pm_once", "护盾施加一次", "protect_mine.py",
                         ["--names", self.pm_names.get().strip(), "--once"], kind="once", unique=True)

    def start_watch(self):
        args = ["--interval", self.watch_interval.get().strip() or "2000"]
        if self.watch_kill.get():
            args.append("--kill")
        if self.watch_noheal.get():
            args.append("--no-heal")
        self.tasks.start("watch", "自愈守护", "watch.py", args, kind="daemon", unique=True)

    # ----------------------------------------------------------- TIA page
    def _build_tia_page(self):
        body = self._new_scroll_page("tia")
        c = Card(body, "白名单排除 · 反向防护模式", "tia_only.py · 白名单内窗口保持正常可见，其余窗口全部注入 WDA 隐藏", accent=C_GREEN)
        c.frame.pack(fill="x", padx=S(14), pady=(S(14), S(6)))

        self._field(c.body, "白名单关键字", self.tia_allow, width=55, hint="进程名包含匹配")
        self._field(c.body, "额外保留 (--keep)", self.tia_keep, width=46, hint="可选，逗号分隔")
        qr = self._row(c.body, pady=(0, S(8)))
        make_label(qr, "快捷保留：", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_btn(qr, "+ 浏览器 (Edge/Chrome)", lambda: self._append_keep("msedge,chrome"), kind="subtle", size=8.5, padx=8, pady=3).pack(side="left", padx=(0, S(6)))
        make_btn(qr, "+ 常用 IM/办公", lambda: self._append_keep("WeChat,wxwork,QQ"), kind="subtle", size=8.5, padx=8, pady=3).pack(side="left", padx=(0, S(6)))
        make_btn(qr, "恢复博途默认白名单", self._reset_tia_default, kind="subtle", size=8.5, padx=8, pady=3).pack(side="left")

        r2 = self._row(c.body, pady=(0, S(8)))
        toggle_row(r2, "同时改标题为诱饵 (--fog)", self.tia_fog, bg=C_CARD).pack(side="left", padx=(0, S(18)))
        make_label(r2, "诱饵标题", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(r2, var=self.tia_decoy, width=16).pack(side="left", ipady=S(3), padx=(0, S(16)))
        make_label(r2, "兜底轮询(ms)", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(r2, var=self.tia_interval, width=8).pack(side="left", ipady=S(3))

        r3 = self._row(c.body, pady=(0, 0))
        make_btn(r3, "启动事件驱动守护", self.tia_start_event, kind="primary", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "纯轮询守护", self.tia_start_poll, kind="normal", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "立即施加一次", self.tia_apply_once, kind="normal", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "恢复本模式隐藏的窗口", self.tia_restore, kind="amber", size=9.5).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "停止白名单守护进程", lambda: self.stop_script_group("tia_only.py", "白名单排除"), kind="danger", size=9.5).pack(side="left")
        make_label(c.body, "事件驱动约 0.1s 补新窗口护盾，自动跳过系统外壳与本面板；恢复只动非白名单窗口。",
                   size=8.5, color=C_DIM, bg=C_CARD).pack(anchor="w", pady=(S(8), 0))

        c2 = Card(body, "实时窗口分类预览", "只读扫描，不修改窗口状态；进入本页后每 3 秒自动刷新")
        c2.frame.pack(fill="both", expand=True, padx=S(14), pady=(S(6), S(14)))
        tt = TreeTable(c2.body, ("cat", "pid", "name", "aff", "state", "title"),
                       ("分类", "PID", "进程名", "affinity", "当前状态", "窗口标题"),
                       (100, 70, 160, 90, 140, 340), height=8)
        self.tia_tree = tt.tree
        tt.wrap.pack(fill="x")
        rb = self._row(c2.body, pady=(S(8), 0))
        make_btn(rb, "立即刷新预览", self.refresh_tia_preview, kind="normal", size=9, padx=10, pady=4).pack(side="left", padx=(0, S(10)))
        self.tia_summary_lbl = make_label(rb, "", size=9, color=C_MUTED, bg=C_CARD)
        self.tia_summary_lbl.pack(side="left")

    def _append_keep(self, extra):
        cur = self.tia_keep.get().strip()
        parts = [p.strip() for p in (cur + "," + extra).split(",") if p.strip()]
        dedup = []
        for p in parts:
            if p not in dedup:
                dedup.append(p)
        self.tia_keep.set(",".join(dedup))

    def _reset_tia_default(self):
        import tia_only
        self.tia_allow.set(",".join(tia_only.DEFAULT_ALLOW))
        self.tia_keep.set("")

    def _tia_base_args(self, include_fog=True):
        args = ["--allow", self.tia_allow.get().strip()]
        keep = self.tia_keep.get().strip()
        if keep:
            args += ["--keep", keep]
        args += ["--interval", self.tia_interval.get().strip() or "3000"]
        if include_fog and self.tia_fog.get():
            args += ["--fog", "--decoy", self.tia_decoy.get().strip() or "系统空闲进程"]
        return args

    def tia_start_event(self):
        self.tasks.start("tia_only", "白名单守护", "tia_only.py", self._tia_base_args(), kind="daemon", unique=True)

    def tia_start_poll(self):
        self.tasks.start("tia_only", "白名单守护", "tia_only.py", self._tia_base_args() + ["--no-watch"], kind="daemon", unique=True)

    def tia_apply_once(self):
        self.tasks.start("tia_once", "白名单施加一次", "tia_only.py", self._tia_base_args() + ["--once"], kind="once", unique=True)

    def tia_restore(self):
        args = ["--allow", self.tia_allow.get().strip()]
        keep = self.tia_keep.get().strip()
        if keep:
            args += ["--keep", keep]
        self.tasks.start("tia_restore", "白名单恢复", "tia_only.py", args + ["--restore"], kind="once", unique=True)

    def refresh_tia_preview(self):
        if self.tia_busy:
            return
        self.tia_busy = True
        allow = tuple(k.strip().lower() for k in self.tia_allow.get().split(",") if k.strip())
        extra = tuple(k.strip().lower() for k in self.tia_keep.get().split(",") if k.strip())

        def work():
            try:
                import tia_only
                rows = tia_only.scan(allow, extra)
                self.q.put(("tia_rows", rows, None))
            except Exception as e:
                self.q.put(("log", f"[白名单预览] 扫描失败: {e}\n", "ERR"))
            finally:
                self.q.put(("tia_done", None, None))

        threading.Thread(target=work, daemon=True).start()

    # --------------------------------------------------------- patch page
    PRESET_DESCS = {
        "capture": "capture：打桩 BitBlt/StretchBlt/GetDIBits/PrintWindow/GetWindowText/GetDC（不含 GetForegroundWindow，防 API Set 跳转崩溃）",
        "enum": "enum：打桩 EnumWindows/EnumDesktopWindows（返回 TRUE 表示未找到下一窗口）与 CreateToolhelp32Snapshot（返回 INVALID_HANDLE_VALUE）",
        "keys": "keys：打桩 GetAsyncKeyState / GetKeyState / GetKeyboardState（让键盘状态查询返回 0）",
        "clip": "clip：打桩 GetClipboardData / OpenClipboard（无法读取剪贴板内容）",
        "all": "all：以上全部采集/枚举/键盘/剪贴板 API 一起打桩（影响面大，请只针对采集监控进程使用）",
    }

    def _build_patch_page(self):
        body = self._new_scroll_page("patch")
        wrap = tk.Frame(body, bg=C_BG)
        wrap.pack(fill="x", expand=True, padx=S(14), pady=S(12))
        wrap.columnconfigure(0, weight=6)
        wrap.columnconfigure(1, weight=4)
        wrap.rowconfigure(0, weight=1)

        left = tk.Frame(wrap, bg=C_BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, S(6)))
        right = tk.Frame(wrap, bg=C_BG)
        right.grid(row=0, column=1, sticky="nsew", padx=(S(6), 0))

        # 左：进程列表
        cp = Card(left, "目标进程选择", "双击进程行自动填入下方 PID")
        cp.frame.pack(fill="x", pady=(0, S(10)))
        fr = self._row(cp.body, pady=(0, S(8)))
        make_label(fr, "过滤关键字", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        fe = make_entry(fr, var=self.patch_proc_filter, width=22)
        fe.pack(side="left", ipady=S(3), padx=(0, S(8)))
        fe.bind("<KeyRelease>", lambda e: self._apply_proc_filter())
        make_btn(fr, "刷新进程列表", lambda: self.refresh_process_list(manual=True), kind="normal", size=9, padx=10, pady=3).pack(side="left")
        self.proc_count_lbl = make_label(fr, "", size=8.5, color=C_MUTED, bg=C_CARD)
        self.proc_count_lbl.pack(side="left", padx=S(10))

        tt = TreeTable(cp.body, ("pid", "name", "title"),
                       ("PID", "进程名", "主窗口标题"), (90, 180, 300), height=4)
        self.proc_tree = tt.tree
        tt.wrap.pack(fill="x")
        self.proc_tree.bind("<Double-1>", lambda e: self.pick_selected_process())
        pr = self._row(cp.body, pady=(S(8), 0))
        make_btn(pr, "填入所选进程到 PID 框", self.pick_selected_process, kind="normal", size=9, padx=10, pady=4).pack(side="left", padx=(0, S(8)))
        make_btn(pr, "填入到「被注入检测方」PID", self.pick_selected_as_hook_target, kind="normal", size=9, padx=10, pady=4).pack(side="left")

        # 左：patch_api
        cpa = Card(left, "远程打桩采集 API", "patch_api.py · 首字节写入 ret 桩，直接废掉采集函数，可原样还原")
        cpa.frame.pack(fill="x", pady=(0, S(10)))
        r1 = self._row(cpa.body, pady=(0, S(8)))
        make_label(r1, "目标 PID", size=9.5, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        make_entry(r1, var=self.patch_pid, width=12).pack(side="left", ipady=S(4), padx=(0, S(14)))
        make_label(r1, "预设组", size=9.5, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        cb = make_combo(r1, list(self.PRESET_DESCS.keys()), default="capture", width=12)
        cb.configure(textvariable=self.patch_preset)
        cb.pack(side="left", ipady=S(3), padx=(0, S(8)))
        cb.bind("<<ComboboxSelected>>", lambda e: self.preset_desc_lbl.configure(text=self.PRESET_DESCS.get(self.patch_preset.get(), "")))
        self.preset_desc_lbl = make_label(cpa.body, self.PRESET_DESCS["capture"], size=8.5, color=C_DIM, bg=C_CARD)
        self.preset_desc_lbl.pack(anchor="w", pady=(0, S(8)))

        r2 = self._row(cpa.body, pady=(0, 0))
        make_btn(r2, "预览 (dry-run)", self.patch_dry_run, kind="subtle", size=9).pack(side="left", padx=(0, S(7)))
        make_btn(r2, "执行打桩", self.patch_apply, kind="primary", size=9).pack(side="left", padx=(0, S(7)))
        make_btn(r2, "列出可打桩函数", self.patch_list, kind="normal", size=9).pack(side="left", padx=(0, S(7)))
        make_btn(r2, "还原此 PID", self.patch_restore_pid, kind="amber", size=9).pack(side="left", padx=(0, S(7)))
        make_btn(r2, "还原全部打桩", lambda: self.tasks.start("patch_restore_all", "还原全部打桩", "patch_api.py", ["--restore"], kind="once"), kind="amber", size=9).pack(side="left")

        # 左：已打桩记录
        cr = Card(left, "当前已打桩记录", "来自 _patch_state.json，随顶部状态刷新")
        cr.frame.pack(fill="x")
        rtt = TreeTable(cr.body, ("pid", "name", "func", "orig"),
                        ("PID", "进程", "模块!函数", "原字节(hex 前缀)"), (80, 130, 220, 130), height=4)
        self.patch_tree = rtt.tree
        rtt.wrap.pack(fill="x")

        # 右：Hook DLL 注入
        ch = Card(right, "Hook DLL 反枚举隐藏", "")
        ch.frame.pack(fill="x", pady=(0, S(10)))
        make_label(ch.body, "注入监控软件进程，隐藏指定 PID 的窗口与进程项。",
                   size=8.5, color=C_MUTED, bg=C_CARD).pack(anchor="w", pady=(0, S(8)))
        r_ht = self._row(ch.body, pady=(0, S(6)))
        make_label(r_ht, "检测方 PID", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        make_entry(r_ht, var=self.hook_target_pid, width=12).pack(side="left", ipady=S(4))
        make_label(r_ht, "（被注入方）", size=8.5, color=C_DIM, bg=C_CARD).pack(side="left", padx=S(6))

        self._field(ch.body, "隐藏 PID 列表", self.hook_hide_pids, width=20, hint="逗号分隔")
        self._field(ch.body, "吞日志目录", self.hook_logdir, width=20, hint="可选")

        rb1 = self._row(ch.body, pady=(S(2), S(8)))
        make_btn(rb1, "自动填入受保护窗口 PID", self.fill_protected_pids, kind="subtle", size=8.5, padx=8, pady=3).pack(side="left", padx=(0, S(6)))
        make_btn(rb1, "浏览目录…", self.browse_logdir, kind="subtle", size=8.5, padx=8, pady=3).pack(side="left")

        rb2 = self._row(ch.body, pady=(0, 0))
        make_btn(rb2, "写入并注入 DLL", self.inject_hook_now, kind="primary", size=9, padx=9).pack(side="left", padx=(0, S(7)))
        make_btn(rb2, "仅更新配置(热重载)", self.update_hook_ini_only, kind="normal", size=9, padx=9).pack(side="left")

        # 右：自定义 DLL 注入
        cd = Card(right, "自定义 DLL 注入", "inject_shield.py --dll")
        cd.frame.pack(fill="x")
        dr = self._row(cd.body, pady=(0, S(6)))
        make_label(dr, "目标 PID", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        self.custom_dll_pid = tk.StringVar(value="")
        make_entry(dr, var=self.custom_dll_pid, width=12).pack(side="left", ipady=S(4))
        dr2 = self._row(cd.body, pady=(0, S(8)))
        make_label(dr2, "DLL 路径", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        make_entry(dr2, var=self.custom_dll_path, width=30).pack(side="left", ipady=S(4), padx=(0, S(6)))
        make_btn(dr2, "浏览…", self.browse_dll, kind="subtle", size=8.5, padx=8, pady=3).pack(side="left")
        make_btn(cd.body, "注入指定 DLL", self.inject_custom_dll, kind="normal", size=9).pack(anchor="w")

    def pick_selected_process(self):
        sel = self.proc_tree.selection()
        if not sel:
            return
        vals = self.proc_tree.item(sel[0], "values")
        if vals:
            self.patch_pid.set(str(vals[0]))
            self.log_line("[选窗]", f"已选择目标 PID={vals[0]} ({vals[1]}) {vals[2]}", "INFO")

    def pick_selected_as_hook_target(self):
        sel = self.proc_tree.selection()
        if not sel:
            return
        vals = self.proc_tree.item(sel[0], "values")
        if vals:
            self.hook_target_pid.set(str(vals[0]))
            self.log_line("[选窗]", f"已把 PID={vals[0]} ({vals[1]}) 设为被注入的检测方 PID", "INFO")

    def _apply_proc_filter(self):
        self._populate_proc_tree()

    def _populate_proc_tree(self):
        kw = self.patch_proc_filter.get().strip().lower()
        rows, ids, tags = [], [], []
        for p, t in self.proc_cache:
            disp = t or ""
            if kw and kw not in p["name"].lower() and kw not in disp.lower() and kw not in str(p["pid"]):
                continue
            rows.append((p["pid"], p["name"], disp[:60]))
            ids.append(f"p_{p['pid']}")
            tags.append(("ok",) if t else ("muted",))
        sync_tree(self.proc_tree, rows, ids, tags)
        self.proc_count_lbl.configure(text=f"{len(rows)}/{len(self.proc_cache)}")

    def refresh_process_list(self, manual=False):
        if self.proc_busy:
            return
        self.proc_busy = True

        def work():
            try:
                import psutil
                import win32gui
                import win32process
                titles = {}

                def cb(hwnd, _):
                    if win32gui.IsWindowVisible(hwnd):
                        t = win32gui.GetWindowText(hwnd)
                        if t and t.strip():
                            _, pid = win32process.GetWindowThreadProcessId(hwnd)
                            titles.setdefault(pid, t)
                    return True

                win32gui.EnumWindows(cb, None)
                procs = []
                for p in psutil.process_iter(["pid", "name"]):
                    try:
                        pid = p.info["pid"]
                        name = p.info["name"] or "?"
                        procs.append({"pid": pid, "name": name})
                    except Exception:
                        pass
                procs.sort(key=lambda x: (0 if x["pid"] in titles else 1, x["name"].lower(), x["pid"]))
                self.q.put(("proc_list", (procs, titles, manual), None))
            except Exception as e:
                self.q.put(("log", f"[进程列表] 获取失败: {e}\n", "ERR"))
                self.q.put(("proc_done", None, None))

        threading.Thread(target=work, daemon=True).start()

    def _get_patch_pid(self):
        v = self.patch_pid.get().strip()
        if not v.isdigit() or int(v) <= 0:
            self.log_line("[patch_api]", "请先填写有效的目标 PID（或双击上方进程列表选择）", "WARN")
            return None
        return int(v)

    def patch_dry_run(self):
        pid = self._get_patch_pid()
        if pid:
            self.tasks.start("patch_dry", "打桩预览", "patch_api.py",
                             ["--pid", str(pid), "--preset", self.patch_preset.get(), "--dry-run"], kind="once", unique=True)

    def patch_apply(self):
        pid = self._get_patch_pid()
        if not pid:
            return
        if not rt.is_admin():
            self.log_line("[patch_api]", "提示：非管理员打桩高权限进程可能 OpenProcess 失败（err=5）", "WARN")
        self.tasks.start("patch_apply", "执行打桩", "patch_api.py",
                         ["--pid", str(pid), "--preset", self.patch_preset.get()], kind="once", unique=True)

    def patch_list(self):
        pid = self._get_patch_pid()
        if pid:
            self.tasks.start("patch_list", "可打桩函数", "patch_api.py", ["--pid", str(pid), "--list"], kind="once", unique=True)

    def patch_restore_pid(self):
        pid = self._get_patch_pid()
        if pid:
            self.tasks.start("patch_restore_pid", "还原 PID 打桩", "patch_api.py", ["--pid", str(pid), "--restore"], kind="once", unique=True)

    def fill_protected_pids(self):
        pids = []
        try:
            import win32gui
            u = ctypes.WinDLL("user32")

            def cb(hwnd, _):
                if win32gui.IsWindowVisible(hwnd):
                    a = wintypes.DWORD()
                    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)) and a.value == 0x11:
                        _, pid = win32gui.GetWindowThreadProcessId(hwnd)
                        if pid not in pids and pid != os.getpid():
                            pids.append(pid)
                return True

            win32gui.EnumWindows(cb, None)
        except Exception:
            pass
        self.hook_hide_pids.set(",".join(str(p) for p in pids))
        self.log_line("[Hook]", f"已填入 {len(pids)} 个当前带护盾窗口的进程 PID: {pids}", "INFO")

    def browse_logdir(self):
        d = filedialog.askdirectory(title="选择要吞掉日志写入的目录")
        if d:
            self.hook_logdir.set(d)

    def _write_hook_ini(self):
        hide = ",".join(p.strip() for p in self.hook_hide_pids.get().replace("，", ",").split(",") if p.strip().isdigit())
        logdir = self.hook_logdir.get().strip().replace("/", "\\")
        import evasion
        ini, hook_dll, ok, pids_clean, ld_clean = evasion.write_hook_config(
            hide, logdir, replace=True)
        if not hook_dll or not ok:
            raise IOError(f"内嵌 evasion_hook.dll 部署或配置写入失败: {ini or rt.DATA_DIR}")
        return hook_dll, ini, pids_clean, ld_clean

    def update_hook_ini_only(self):
        try:
            dll, ini, hide, logdir = self._write_hook_ini()
            self.log_line("[Hook]", f"已更新配置 {ini}\npids={hide}  logdir={logdir or '(未设)'}（已注入的 DLL 将在 5 秒内自动热重载）", "OK")
        except Exception as e:
            self.log_line("[Hook]", f"写入配置失败: {e}", "ERR")

    def inject_hook_now(self):
        v = self.hook_target_pid.get().strip()
        if not v.isdigit() or int(v) <= 0:
            self.log_line("[Hook]", "请填写「检测方 PID」（要把 DLL 注入进去的那个监控进程 PID）", "WARN")
            return
        try:
            dll, ini, hide, logdir = self._write_hook_ini()
            self.log_line("[Hook]", f"配置已写入 {ini}（pids={hide}, logdir={logdir or '无'}）", "INFO")
        except Exception as e:
            self.log_line("[Hook]", f"释放/写入配置失败: {e}", "ERR")
            return
        self.tasks.start("hook_inject", "Hook DLL 注入", "evasion.py",
                         ["hide", v, "--pids", hide, "--logdir", logdir, "--replace"], kind="once", unique=True)

    def browse_dll(self):
        p = filedialog.askopenfilename(title="选择 DLL 文件", filetypes=[("DLL 文件", "*.dll"), ("所有文件", "*.*")])
        if p:
            self.custom_dll_path.set(p)

    def inject_custom_dll(self):
        pid = self.custom_dll_pid.get().strip() or self.patch_pid.get().strip()
        path = self.custom_dll_path.get().strip()
        if not pid.isdigit() or not path or not os.path.exists(path):
            self.log_line("[DLL 注入]", "请填写有效目标 PID 并选择存在的 DLL 文件", "WARN")
            return
        self.tasks.start("custom_dll", "自定义 DLL 注入", "inject_shield.py",
                         ["--dll", path, "--target-pid", str(int(pid))], kind="once", unique=True)

    # ------------------------------------------------------- privacy page
    def _build_privacy_page(self):
        body = self._new_scroll_page("privacy")
        wrap = tk.Frame(body, bg=C_BG)
        wrap.pack(fill="x", expand=True, padx=S(14), pady=S(12))
        wrap.columnconfigure(0, weight=1)
        wrap.columnconfigure(1, weight=1)

        # 1. 标题迷雾 fog.py
        cf = Card(wrap, "窗口切换标题迷雾", "fog.py")
        cf.frame.grid(row=0, column=0, sticky="nsew", padx=(0, S(6)), pady=(0, S(12)))
        self._field(cf.body, "按进程名", self.fog_name, width=16, hint="空=全部")
        self._field(cf.body, "指定 PID", self.fog_pid, width=10, hint="0=不限 PID")
        self._field(cf.body, "诱饵标题", self.fog_decoy, width=16, hint="空=随机诱饵")
        r = self._row(cf.body, pady=(0, S(6)))
        toggle_row(r, "切走恢复真标题 (--restore)", self.fog_restore, bg=C_CARD).pack(side="left", padx=(0, S(16)))
        make_label(r, "间隔(ms)", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(r, var=self.fog_interval, width=8).pack(side="left", ipady=S(3))
        self._field(cf.body, "切换日志文件", self.fog_log, width=22, hint="可选")
        fb = self._row(cf.body, pady=(S(2), 0))
        make_btn(fb, "启动迷雾", self.start_fog, kind="primary", size=9, padx=9).pack(side="left", padx=(0, S(6)))
        make_btn(fb, "停止迷雾", lambda: self.stop_script_group("fog.py", "标题迷雾"), kind="danger", size=9, padx=9).pack(side="left", padx=(0, S(6)))
        make_btn(fb, "恢复被改标题", lambda: self.tasks.start("fog_restore_all", "恢复窗口标题", "fog.py", ["--restore-all"], kind="once"), kind="amber", size=9, padx=9).pack(side="left")

        # 2. 剪贴板 clipguard.py
        cc = Card(wrap, "剪贴板防护", "clipguard.py")
        cc.frame.grid(row=0, column=1, sticky="nsew", padx=(S(6), 0), pady=(0, S(12)))
        cr1 = self._row(cc.body, pady=(0, S(8)))
        make_label(cr1, "防护模式", size=9.5, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        cmode = make_combo(cr1, ["watch", "scrub", "lock"], default="watch", width=12)
        cmode.configure(textvariable=self.clip_mode)
        cmode.pack(side="left", ipady=S(3), padx=(0, S(14)))
        make_label(cr1, "间隔(ms)", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(cr1, var=self.clip_interval, width=8).pack(side="left", ipady=S(3))
        self._field(cc.body, "诱饵文本", self.clip_text, width=22, hint="lock 模式用")
        tk.Label(cc.body, text="watch 看谁读剪贴板 / scrub 定时清空 / lock 锁定诱饵\n注意：后两种会覆盖剪贴板内容",
                 fg=C_MUTED, bg=C_CARD, font=fnt(8.5), justify="left", anchor="w", bd=0).pack(anchor="w", fill="x", pady=(S(4), S(10)))
        cb = self._row(cc.body, pady=(0, 0))
        make_btn(cb, "启动剪贴板防护", self.start_clipguard, kind="primary", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(cb, "停止剪贴板守护", lambda: self.stop_script_group("clipguard.py", "剪贴板防护"), kind="danger", size=9).pack(side="left")

        # 3. 全窗护盾 shield.py
        cs = Card(wrap, "全窗护盾", "shield.py")
        cs.frame.grid(row=1, column=0, sticky="nsew", padx=(0, S(6)), pady=(0, S(12)))
        self._field(cs.body, "进程名过滤", self.shield_name, width=16, hint="空=所有窗口")
        self._field(cs.body, "指定 PID", self.shield_pid, width=10, hint="0=不限 PID")
        r2 = self._row(cs.body, pady=(0, S(6)))
        toggle_row(r2, "叠加 DWM 隐藏", self.shield_cloak, size=9.5, bg=C_CARD).pack(side="left", padx=(0, S(12)))
        toggle_row(r2, "也隐藏面板", self.shield_include_self, size=9.5, bg=C_CARD).pack(side="left")
        r2b = self._row(cs.body, pady=(0, S(8)))
        make_label(r2b, "重设周期(ms)", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(r2b, var=self.shield_interval, width=8).pack(side="left", ipady=S(3))
        sb = self._row(cs.body, pady=(S(2), S(6)))
        make_btn(sb, "启动全窗护盾守护", self.start_shield_all, kind="primary", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(sb, "停止护盾守护", lambda: self.stop_script_group("shield.py", "全窗护盾"), kind="danger", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(sb, "立即施加一次", self.shield_once, kind="normal", size=9).pack(side="left")
        make_label(cs.body, "「立即施加一次」只设置一遍后退出；停止守护后取消护盾请点顶部「一键全部恢复」（含解除 DWM 隐藏与标题还原）。",
                   size=8.5, color=C_DIM, bg=C_CARD).pack(anchor="w", pady=(S(2), 0))

        # 4. 全局热键 + 切屏日志
        ch = Card(wrap, "全局热键与切屏日志", "hotkey.py / switch_guard.py")
        ch.frame.grid(row=1, column=1, sticky="nsew", padx=(S(6), 0), pady=(0, S(12)))
        hk = self._row(ch.body, pady=(0, S(6)))
        make_label(hk, "修饰键组合", size=9.5, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        hmc = make_combo(hk, ["ctrl+alt+shift", "ctrl+alt", "ctrl+shift"], default="ctrl+alt+shift", width=16)
        hmc.configure(textvariable=self.hotkey_mod)
        hmc.pack(side="left", ipady=S(3))
        make_label(ch.body, "注册后热键：+S 切换护盾  /  +D 打印护盾状态  /  +Q 退出热键监听",
                   size=8.5, color=C_MUTED, bg=C_CARD).pack(anchor="w", pady=(0, S(8)))
        hb = self._row(ch.body, pady=(0, S(10)))
        make_btn(hb, "启动热键监听", lambda: self.tasks.start("hotkey", "全局热键", "hotkey.py", ["--mod", self.hotkey_mod.get()], kind="daemon"), kind="primary", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(hb, "停止热键监听", lambda: self.stop_script_group("hotkey.py", "全局热键"), kind="danger", size=9).pack(side="left")

        sg_sep = tk.Frame(ch.body, bg=C_BORDER_SOFT, height=S(1))
        sg_sep.pack(fill="x", pady=(0, S(10)))
        make_label(ch.body, "切屏日志反制 (switch_guard.py)", size=9.5, bold=True, color=C_TEXT, bg=C_CARD).pack(anchor="w", pady=(0, S(6)))
        sb2 = self._row(ch.body, pady=(0, 0))
        make_btn(sb2, "监听面状态", lambda: self.tasks.start("sg_status", "切屏监听面", "switch_guard.py", ["status"], kind="once"), kind="normal", size=9).pack(side="left", padx=(0, S(6)))
        make_btn(sb2, "切屏记录反制", self.sg_decoy, kind="normal", size=9).pack(side="left", padx=(0, S(6)))
        make_btn(sb2, "切回默认桌面", lambda: self.tasks.start("sg_back", "切回默认桌面", "switch_guard.py", ["back"], kind="once"), kind="normal", size=9).pack(side="left")

    def start_fog(self):
        args = ["--name", self.fog_name.get().strip(), "--interval", self.fog_interval.get().strip() or "400"]
        try:
            pid = int(self.fog_pid.get().strip() or "0")
        except ValueError:
            pid = 0
        if pid > 0:
            args += ["--pid", str(pid)]
        decoy = self.fog_decoy.get().strip()
        if decoy:
            args += ["--decoy", decoy]
        if self.fog_restore.get():
            args.append("--restore")
        flog = self.fog_log.get().strip()
        if flog:
            args += ["--log", flog]
        self.tasks.start("fog", "标题迷雾", "fog.py", args, kind="daemon", unique=True)

    def start_clipguard(self):
        m = self.clip_mode.get()
        if m == "scrub":
            args = ["scrub", "--interval", self.clip_interval.get().strip() or "2000"]
        elif m == "lock":
            args = ["lock", "--text", self.clip_text.get()]
        else:
            args = ["watch"]
        self.tasks.start("clipguard", "剪贴板防护", "clipguard.py", args, kind="daemon", unique=True)

    def _shield_base_args(self):
        args = ["--interval", self.shield_interval.get().strip() or "500"]
        name = self.shield_name.get().strip()
        if name:
            args += ["--name", name]
        try:
            pid = int(self.shield_pid.get().strip() or "0")
        except ValueError:
            pid = 0
        if pid > 0:
            args += ["--pid", str(pid)]
        if self.shield_cloak.get():
            args.append("--cloak")
        if self.shield_include_self.get():
            args.append("--include-self")
        return args

    def start_shield_all(self):
        self.tasks.start("shield_all", "全窗护盾", "shield.py", self._shield_base_args(), kind="daemon", unique=True)

    def shield_once(self):
        self.tasks.start("shield_once", "全窗护盾(一次)", "shield.py", self._shield_base_args() + ["--once"], kind="once", unique=True)

    def sg_decoy(self):
        if messagebox.askokcancel(
            "切屏日志反制（独立桌面+诱饵）",
            "将在后台启动 vscreen_host（默认桌面放诱饵窗口并切换到 AntiSpyVirtual 独立桌面）。\n"
            "宿主进程会保持虚拟桌面存活；若要返回默认桌面可点击「切回默认桌面」或重启 explorer。\n\n是否继续？",
            parent=self.root,
        ):
            self.tasks.start("vscreen_host_sg", "虚拟屏切屏宿主", "vscreen_host.py", ["--decoy", "--switch"], kind="daemon", unique=True)

    # -------------------------------------------------------- desktop page
    def _build_desktop_page(self):
        body = self._new_scroll_page("desktop")

        cv = Card(body, "独立桌面隔离", "virtual_screen.py / vscreen_host.py · 跨桌面枚举、抓屏与 WinEvent 互不可见")
        cv.frame.pack(fill="x", padx=S(14), pady=(S(14), S(6)))
        make_label(cv.body, "原理：监控软件留在 Default 桌面（可放诱饵监控窗口），需要保密的程序放到 AntiSpyVirtual 桌面运行。对方只看得到诱饵。",
                   size=9, color=C_MUTED, bg=C_CARD).pack(anchor="w", pady=(0, S(10)))
        r1 = self._row(cv.body, pady=(0, S(8)))
        make_btn(r1, "后台持有虚拟桌面", lambda: self.tasks.start("vscreen_host", "虚拟桌面宿主", "vscreen_host.py", [], kind="daemon"), kind="primary", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(r1, "持有并放默认桌面诱饵", lambda: self.tasks.start("vscreen_host", "虚拟桌面宿主", "vscreen_host.py", ["--decoy"], kind="daemon"), kind="normal", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(r1, "单独放诱饵窗口", lambda: self.tasks.start("vs_decoy", "放诱饵窗口", "virtual_screen.py", ["decoy"], kind="once"), kind="normal", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(r1, "停止桌面宿主", lambda: self.stop_script_group("vscreen_host.py", "虚拟桌面宿主"), kind="danger", size=9).pack(side="left")

        r2 = self._row(cv.body, pady=(0, S(8)))
        self.vs_visit_secs = tk.StringVar(value="15")
        make_label(r2, "预览停留秒数", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(r2, var=self.vs_visit_secs, width=6).pack(side="left", ipady=S(4), padx=(0, S(10)))
        make_btn(r2, "前往独立桌面预览（到期自动切回）", self.vs_visit, kind="amber", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(r2, "立即切回默认桌面", lambda: self.tasks.start("vs_back", "切回默认桌面", "virtual_screen.py", ["back"], kind="once"), kind="normal", size=9).pack(side="left")

        lr = self._row(cv.body, pady=(0, S(8)))
        make_label(lr, "桌面内程序", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        make_entry(lr, var=self.vs_launch_exe, width=36).pack(side="left", ipady=S(4), padx=(0, S(6)))
        make_btn(lr, "选择 exe…", self._browse_vs_exe, kind="subtle", size=8.5, padx=8, pady=3).pack(side="left", padx=(0, S(12)))
        make_label(lr, "参数", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(6)))
        make_entry(lr, var=self.vs_launch_args, width=18).pack(side="left", ipady=S(4))

        r3 = self._row(cv.body, pady=(0, 0))
        make_btn(r3, "在独立桌面启动程序（不切屏，最推荐）", self.vs_launch, kind="success", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "查看各桌面窗口分布", lambda: self.tasks.start("vs_status", "桌面窗口状态", "virtual_screen.py", ["status"], kind="once"), kind="normal", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(r3, "校验隔离效果", lambda: self.tasks.start("vs_verify", "桌面隔离校验", "virtual_screen.py", ["verify"], kind="once"), kind="normal", size=9).pack(side="left")

        # 快照对比
        cs = Card(body, "进程基线快照与对比", "sentinel.py · 装软件前存基线，装完后对比新增/变化进程")
        cs.frame.pack(fill="x", padx=S(14), pady=S(6))
        sb = self._row(cs.body, pady=(0, 0))
        make_btn(sb, "1. 保存基线快照 (before)", self.snap_before, kind="normal", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(sb, "2. 保存当前快照 (after)", self.snap_after, kind="normal", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(sb, "3. 对比差异 (diff)", self.snap_diff, kind="primary", size=9).pack(side="left", padx=(0, S(8)))
        make_label(sb, "快照保存在数据目录，重启不丢", size=8.5, color=C_DIM, bg=C_CARD).pack(side="left", padx=S(8))

        # master.py
        cm = Card(body, "目标软件一键总控与静态分析", "master.py · 静态 PE/字符串/可疑 API 分析或七阶段自动反制流程")
        cm.frame.pack(fill="x", padx=S(14), pady=(S(6), S(14)))
        mr = self._row(cm.body, pady=(0, S(8)))
        make_label(mr, "软件路径", size=9, color=C_MUTED, bg=C_CARD).pack(side="left", padx=(0, S(8)))
        make_entry(mr, var=self.master_path, width=46).pack(side="left", ipady=S(4), padx=(0, S(6)))
        make_btn(mr, "浏览目标软件…", self._browse_master_exe, kind="subtle", size=8.5, padx=8, pady=3).pack(side="left")
        mb = self._row(cm.body, pady=(0, 0))
        make_btn(mb, "静态分析 (analyze)", self.master_analyze, kind="primary", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(mb, "七阶段全自动 (run)", self.master_run, kind="success", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(mb, "当前防护报告 (report)", lambda: self.tasks.start("master_report", "防护报告", "master.py", ["report"], kind="once"), kind="normal", size=9).pack(side="left", padx=(0, S(8)))
        make_btn(mb, "停止防护 (master stop)", lambda: self.tasks.start("master_stop", "master stop", "master.py", ["stop"], kind="once"), kind="danger", size=9).pack(side="left")

    def _browse_vs_exe(self):
        p = filedialog.askopenfilename(title="选择要在独立桌面运行的 GUI 程序", filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")])
        if p:
            self.vs_launch_exe.set(p)

    def _browse_master_exe(self):
        p = filedialog.askopenfilename(title="选择目标软件", filetypes=[("可执行程序", "*.exe;*.bat;*.py"), ("所有文件", "*.*")])
        if p:
            self.master_path.set(p)

    def vs_visit(self):
        try:
            secs = max(5, min(120, int(self.vs_visit_secs.get().strip() or "15")))
        except ValueError:
            secs = 15
        self.vs_visit_secs.set(str(secs))
        # 确保独立桌面存在（虚拟桌面宿主若未运行，visit 会创建并持有桌面句柄直到倒计时结束）
        if messagebox.askokcancel(
            "前往独立桌面预览",
            f"屏幕输入桌面将切换到 AntiSpyVirtual（当前桌面上的窗口会暂时消失，属正常现象）。\n"
            f"{secs} 秒后由独立守护进程自动切回 Default 桌面。\n\n是否继续？",
            parent=self.root,
        ):
            self.tasks.start("vs_visit", f"独立桌面预览({secs}s)", "virtual_screen.py",
                             ["visit", "--seconds", str(secs)], kind="once", unique=True)

    def vs_launch(self):
        exe = self.vs_launch_exe.get().strip()
        if not exe or not os.path.exists(exe):
            self.log_line("[虚拟桌面]", "请先选择存在的程序路径", "WARN")
            return
        # 用 CommandLineToArgvW 解析参数串，带空格的路径/参数不会被简单空格切分切坏
        extra_args = rt.split_cmdline(self.vs_launch_args.get())
        args = [exe] + extra_args

        def do_launch():
            self.tasks.start("vs_launch_once", "桌面内启动程序", "virtual_screen.py", ["launch"] + args, kind="once", unique=True)

        # 若虚拟桌面宿主未在运行，先在后台持有桌面句柄，避免程序被放到意外桌面
        if not self.tasks.is_running("vscreen_host"):
            self.tasks.start("vscreen_host", "虚拟桌面宿主", "vscreen_host.py", [], kind="daemon", unique=True)
            self.root.after(1200, do_launch)
        else:
            do_launch()

    def _before_path(self):
        return rt.state_path("_before.json")

    def _after_path(self):
        return rt.state_path("_after.json")

    def snap_before(self):
        self.tasks.start("snap_b", "基线快照", "sentinel.py", ["snapshot", self._before_path()], kind="once", unique=True)

    def snap_after(self):
        self.tasks.start("snap_a", "当前快照", "sentinel.py", ["snapshot", self._after_path()], kind="once", unique=True)

    def snap_diff(self):
        self.tasks.start("snap_d", "快照对比", "sentinel.py", ["diff", self._before_path(), self._after_path()], kind="once", unique=True)

    def master_analyze(self):
        p = self.master_path.get().strip()
        if not p:
            self.log_line("[master]", "请先选择要分析的软件路径", "WARN")
            return
        self.tasks.start("master_analyze", "静态分析", "master.py", ["analyze", p], kind="once", unique=False)

    def master_run(self):
        p = self.master_path.get().strip()
        if not p or not os.path.exists(p):
            self.log_line("[master]", "请先选择存在的目标软件路径", "WARN")
            return
        if messagebox.askokcancel(
            "七阶段全自动运行",
            f"将执行 master.py run：\n1) 环境自检 → 2) 进程基线快照 → 3) 静态分析 → 4) 启动护盾+虚拟屏 →\n"
            f"5) 启动该软件 → 6) 抓新进程并嗅探/扫描 → 7) 生成报告。\n\n目标软件: {p}\n\n确定执行吗？",
            parent=self.root,
        ):
            self.tasks.start("master_run", "七阶段总控", "master.py", ["run", p], kind="once", unique=True)

    # --------------------------------------------------------- tools page
    def _build_tools_page(self):
        body = self._new_scroll_page("tools")
        wrap = tk.Frame(body, bg=C_BG)
        wrap.pack(fill="x", expand=True, padx=S(14), pady=S(12))
        wrap.columnconfigure(0, weight=1)
        wrap.columnconfigure(1, weight=1)

        c1 = Card(wrap, "自检与护盾验证", "环境、全黑验证、穿透检测、效果演示")
        c1.frame.grid(row=0, column=0, sticky="nsew", padx=(0, S(6)), pady=(0, S(12)))

        def row_btn(parent, items):
            r = self._row(parent, pady=(0, S(8)))
            for text, cmd, kind in items:
                make_btn(r, text, cmd, kind=kind, size=9, padx=10, pady=5).pack(side="left", padx=(0, S(8)))
            return r

        row_btn(c1.body, [
            ("环境自检", lambda: self.tasks.start("preflight", "环境自检", "preflight.py", [], kind="once"), "primary"),
            ("反制自检", lambda: self.tasks.start("check", "反制效果自检", "check.py", [], kind="once"), "normal"),
            ("穿透检测 probe", lambda: self.tasks.start("probe", "护盾穿透检测", "harden.py", ["probe"], kind="once"), "normal"),
        ])
        row_btn(c1.body, [
            ("护盾状态", lambda: self.tasks.start("pm_st2", "护盾状态", "protect_mine.py", ["--status"], kind="once"), "normal"),
            ("一键状态面板", lambda: self.tasks.start("status_panel", "状态面板", "status.py", [], kind="once"), "normal"),
            ("主窗口打分 winpick", lambda: self.tasks.start("winpick", "自适应选窗", "winpick.py", [], kind="once"), "normal"),
        ])
        dr = self._row(c1.body, pady=(0, 0))
        toggle_row(dr, "演示后自动恢复 (--restore)", self.demo_restore, bg=C_CARD).pack(side="left", padx=(0, S(12)))
        make_btn(dr, "运行效果演示 demo", self.run_demo, kind="success", size=9, padx=9, pady=5).pack(side="left")

        c2 = Card(wrap, "进程 / 驱动 / 样本分析", "harden / drvscan")
        c2.frame.grid(row=0, column=1, sticky="nsew", padx=(S(6), 0), pady=(0, S(12)))
        row_btn(c2.body, [
            ("可疑进程扫描", lambda: self.tasks.start("scan2", "可疑进程扫描", "harden.py", ["scan"], kind="once"), "primary"),
            ("驱动抓屏检测", lambda: self.tasks.start("drvscan", "驱动检测", "drvscan.py", [], kind="once"), "normal"),
            ("进程嗅探", lambda: self.tasks.start("sniff2", "进程嗅探", "sentinel.py", ["sniff"], kind="once"), "normal"),
        ])
        make_label(c2.body, "混淆分析：熵 / base64 / PyInstaller / marshal+zlib / exec 链",
                   size=8.5, color=C_MUTED, bg=C_CARD).pack(anchor="w", pady=(S(4), S(6)))
        orow = self._row(c2.body, pady=(0, 0))
        make_entry(orow, var=self.obf_path, width=20).pack(side="left", ipady=S(4), padx=(0, S(5)))
        make_btn(orow, "浏览…", self._browse_obf, kind="subtle", size=8.5, padx=8, pady=4).pack(side="left", padx=(0, S(6)))
        make_btn(orow, "混淆分析", self.run_obf, kind="normal", size=9, padx=8, pady=4).pack(side="left")

        c3 = Card(wrap, "监控面与系统审计", "evasion.py · 需管理员", accent=C_AMBER)
        c3.frame.grid(row=1, column=0, sticky="nsew", padx=(0, S(6)), pady=(0, S(12)))
        row_btn(c3.body, [
            ("监控面状态 check", lambda: self.tasks.start("eva_check", "监控面状态", "evasion.py", ["check"], kind="once"), "primary"),
            ("日志通道列表 logs", lambda: self.tasks.start("eva_logs", "日志通道", "evasion.py", ["logs"], kind="once"), "normal"),
        ])
        row_btn(c3.body, [
            ("关进程审计 disable-audit", lambda: self.eva_confirm("disable-audit", "关闭进程创建审计与 PS 脚本块日志"), "normal"),
            ("停用 Sysmon", lambda: self.eva_confirm("sysmon-off", "停止并禁用/删除 Sysmon 服务与驱动"), "normal"),
        ])
        rb3 = self._row(c3.body, pady=(0, 0))
        for label, key, desc in [
            ("停用 ETW", "etw-off", "停止关键 ETW 会话并压缩事件日志缓冲"),
            ("清空日志痕迹", "clear", "清空安全/系统/应用日志、PS 历史、Prefetch、USN 与临时文件"),
            ("一键全套 all", "all", "关审计 + 停 Sysmon + 停 ETW + 清空日志痕迹全套组合"),
        ]:
            make_btn(rb3, label, (lambda k=key, d=desc: self.eva_confirm(k, d, strong=(k != "etw-off"))), kind=("normal" if key == "etw-off" else "danger"), size=9, padx=8, pady=5).pack(side="left", padx=(0, S(6)))

        c4 = Card(wrap, "一键回归自检 (10 项)", "test_all.py · 自包含隔离自检，不打扰现有防护", accent=C_GREEN)
        c4.frame.grid(row=1, column=1, sticky="nsew", padx=(S(6), 0), pady=(0, S(12)))
        tk.Label(
            c4.body,
            text="自动测试（T1~T10）：环境自检、自建红窗抓图基线、护盾全黑、屏幕差分、主动清零验证常驻自维持、窗口级撤销恢复、状态面板、API 打桩防污染/跨 PID 独立还原、诱饵窗口非黑画面与关窗干净退出。\n使用独立测试窗口与测试进程，无需打开浏览器，不会撤销或停止你当前已有的护盾与守护。",
            fg=C_MUTED, bg=C_CARD, font=fnt(9), justify="left", anchor="w", wraplength=S(370), bd=0,
        ).pack(anchor="w", fill="x", pady=(0, S(10)))
        tb = self._row(c4.body, pady=(0, 0))
        toggle_row(tb, "跳过 T9 (--skip-patch)", self.test_skip_patch, bg=C_CARD).pack(side="left", padx=(0, S(14)))
        make_btn(tb, "开始 10 项回归自检", self.run_test_all, kind="success", size=9.5).pack(side="left")

    def run_demo(self):
        args = ["--restore"] if self.demo_restore.get() else []
        self.tasks.start("demo", "护盾效果演示", "demo.py", args, kind="once", unique=True)

    def _browse_obf(self):
        p = filedialog.askopenfilename(title="选择要分析的样本文件", filetypes=[("可执行/脚本", "*.exe;*.py;*.dll;*.bat;*.ps1"), ("所有文件", "*.*")])
        if p:
            self.obf_path.set(p)

    def run_obf(self):
        p = self.obf_path.get().strip()
        if not p or not os.path.exists(p):
            self.log_line("[obf]", "请先选择存在的样本文件", "WARN")
            return
        self.tasks.start("obf", "混淆样本分析", "harden.py", ["obf", p], kind="once", unique=True)

    def eva_confirm(self, cmd, desc, strong=False):
        if not rt.is_admin():
            if not messagebox.askokcancel("需要管理员权限", f"{desc} 通常需要管理员权限。\n\n仍然尝试执行吗？（失败会在控制台输出原因）", parent=self.root):
                return
        else:
            title = "高风险操作确认" if strong else "确认执行"
            if not messagebox.askyesno(title, f"即将执行：{desc}\n命令：evasion.py {cmd}\n\n确定执行吗？", parent=self.root):
                return
        self.tasks.start(f"eva_{cmd}", f"evasion {cmd}", "evasion.py", [cmd], kind="once", unique=True)

    def run_test_all(self):
        args = ["--skip-patch"] if self.test_skip_patch.get() else []
        self.log_line("[回归自检]", "开始运行 test_all.py，实时日志见下方控制台（结束自动还原现场）…", "CMD")
        self.tasks.start("test_all", "10 项回归自检", "test_all.py", args, kind="once", unique=True)

    # ------------------------------------------------- polling & queue
    def _drain_queue(self):
        try:
            count = 0
            while count < 400:
                try:
                    item = self.q.get_nowait()
                except queue.Empty:
                    break
                count += 1
                kind, data, tag = item
                try:
                    if kind == "log":
                        self._append_log("", data, tag)
                    elif kind == "tasks_changed":
                        self.refresh_tasks_table()
                    elif kind == "task_exit":
                        tkey, pid, rc, title = data
                        cur = self.tasks.get(tkey)
                        # 仅当退出的是当前该 key 对应的同一个进程时才更新，避免旧任务迟到事件干扰新任务
                        if cur is not None and cur["proc"].pid == pid:
                            self.tasks.pop_if_match(tkey, pid)
                            self.log_line("[任务结束]", f"{title} (PID={pid}) 已退出，返回码={rc}", "OK" if rc == 0 else "WARN")
                        elif cur is None:
                            self.log_line("[任务结束]", f"{title} (PID={pid}) 已退出，返回码={rc}", "OK" if rc == 0 else "WARN")
                        self.refresh_tasks_table()
                    elif kind == "undo_done":
                        self._sync_self_shield_state()
                        self.refresh_tasks_table()
                        self.status_busy = False
                    elif kind == "status":
                        self.last_status = data
                        self._apply_status(data)
                    elif kind == "status_done":
                        self.status_busy = False
                    elif kind == "proc_list":
                        procs, titles, manual = data
                        self.proc_cache = [(p, titles.get(p["pid"], "")) for p in procs]
                        self._populate_proc_tree()
                        if manual:
                            self.log_line("[进程列表]", f"已刷新进程列表，共 {len(procs)} 个进程", "INFO")
                    elif kind == "proc_done":
                        self.proc_busy = False
                    elif kind == "tia_rows":
                        self._render_tia_rows(data)
                    elif kind == "tia_done":
                        self.tia_busy = False
                except Exception as e:
                    # 单个事件处理异常不中断队列泵，但写入 stderr 便于诊断（自检模式下落 stderr.log）
                    try:
                        import traceback
                        print(f"[GUI queue error] kind={kind}: {e}", file=sys.stderr)
                        traceback.print_exc(file=sys.stderr)
                    except Exception:
                        pass
                    now_e = time.time()
                    if now_e - getattr(self, "_last_qerr_log", 0) > 5:
                        self._last_qerr_log = now_e
                        self._append_log("", f"[界面提示] 处理一条后台事件时出现异常（已忽略不影响主循环）: {e}\n", "WARN")
        finally:
            self.root.after(80, self._drain_queue)

    def _apply_status(self, d):
        self.kpi_vars[0].set(str(d.get("wda_count", 0)))
        self.kpi_sub_vars[0].set(f"当前可见窗口共 {d.get('visible_total', 0)} 个 (affinity=0x11)")
        helpers = d.get("helpers", [])
        self.kpi_vars[1].set(str(len(helpers)))
        self.kpi_sub_vars[1].set(f"面板跟踪任务 {len(self._running_tracked())} 个")
        pl = d.get("patch_state", [])
        self.kpi_vars[2].set(str(len(pl)))
        uniq_p = len({e.get("pid") for e in pl if isinstance(e, dict)})
        self.kpi_sub_vars[2].set(f"涉及 {uniq_p} 个目标进程")
        sysmon = d.get("sysmon", "?")
        self.kpi_vars[3].set("已安装" if sysmon == "installed" else ("未安装" if sysmon == "absent" else "?"))
        self.kpi_sub_vars[3].set(f"DPI {d.get('dpi', 100)}% · 事件日志服务 {d.get('eventlog', '?')}")

        is_admin = d.get("admin", False)
        self.admin_lbl.configure(text="管理员 ✔" if is_admin else "标准用户（未提权）",
                                 fg=C_GREEN if is_admin else C_AMBER)
        self.btn_elevate.configure(text="已是管理员权限" if is_admin else "UAC 提权重启（获取完整能力）")

        # patch 表
        prows, pids, ptags = [], [], []
        for e in pl[:80]:
            if not isinstance(e, dict):
                continue
            pid = e.get("pid", 0)
            addr = e.get("addr", 0)
            prows.append((pid, e.get("name", "?"), f"{e.get('module', '?')}!{e.get('func', '?')}", str(e.get("orig", ""))[:12]))
            pids.append(f"pa_{pid}_{addr}")
            ptags.append(("ok",))
        sync_tree(self.patch_tree, prows, pids, ptags)
        self.refresh_tasks_table()

    def _running_tracked(self):
        out = []
        with self.tasks._lock:
            for key, info in self.tasks.items.items():
                if info["proc"].poll() is None:
                    out.append((key, info))
        return out

    def refresh_tasks_table(self):
        rows, ids, tags = [], [], []
        covered_pids = set()
        for key, info in self._running_tracked():
            p = info["proc"]
            wpid = rt.worker_pid_of(p.pid) if rt.IS_FROZEN else p.pid
            covered_pids.add(wpid)
            covered_pids.add(p.pid)
            el = int(time.time() - info["start"])
            state = f"{el // 60:02d}:{el % 60:02d} 运行中"
            rows.append((f"{info['title']} ({info['script']})", wpid, f"面板托管 · {info['kind']}", state))
            ids.append(f"tk_{key}")
            tags.append(("ok",))
        for pid, script in self.last_status.get("helpers", []):
            if pid in covered_pids or pid == os.getpid():
                continue
            rows.append((script, pid, "系统发现（独立实例）", "运行中"))
            ids.append(f"ext_{pid}")
            tags.append(("warn",))
        sync_tree(self.tasks_tree, rows, ids, tags)

    def stop_selected_task(self):
        sel = self.tasks_tree.selection()
        if not sel:
            self.log_line("[任务中心]", "请先在任务列表里选中一行再点击停止", "WARN")
            return
        iid = sel[0]
        if iid.startswith("tk_"):
            key = iid[3:]
            self.tasks.stop(key)
            self.root.after(500, self.refresh_tasks_table)
        elif iid.startswith("ext_"):
            pid = int(iid[4:])
            vals = self.tasks_tree.item(iid, "values")
            if messagebox.askyesno("停止守护进程", f"确定结束 PID={pid} ({vals[0] if vals else ''}) 吗？", parent=self.root):
                try:
                    import psutil
                    psutil.Process(pid).kill()
                    self.log_line("[任务中心]", f"已结束 PID={pid}", "WARN")
                except Exception as e:
                    self.log_line("[任务中心]", f"结束 PID={pid} 失败: {e}", "ERR")
                self.root.after(500, self.refresh_tasks_table)

    def _render_tia_rows(self, raw_rows):
        # raw_rows: (hwnd, pid, name, title, rect, aff, is_allowed)
        rows, ids, tags = [], [], []
        allow_n = hid_n = unhid_n = 0
        for hwnd, pid, name, title, rect, aff, is_allowed in raw_rows:
            if is_allowed:
                cat = "白名单保留"
                st = "可见（白名单内）" if aff != 0x11 else "可见（原已有护盾）"
                tag = "ok"
                allow_n += 1
            else:
                cat = "应隐藏"
                if aff == 0x11:
                    st = "已隐藏 (0x11)"
                    tag = "ok"
                    hid_n += 1
                else:
                    st = "未处理"
                    tag = "bad"
                    unhid_n += 1
            rows.append((cat, pid, name, aff, st, (title or "")[:48]))
            ids.append(f"tw_{hwnd}")
            tags.append((tag,))
        sync_tree(self.tia_tree, rows, ids, tags)
        self.tia_summary_lbl.configure(text=f"白名单 {allow_n} · 已隐藏 {hid_n} · 待隐藏 {unhid_n}（本面板与系统外壳已跳过）")

    def _kick_status_poll(self):
        if not self.status_busy:
            self.status_busy = True
            tick_n = getattr(self, "_status_tick", 0) + 1
            self._status_tick = tick_n
            do_svc = (tick_n % 6 == 1)

            def work():
                data = {"time": time.strftime("%H:%M:%S")}
                try:
                    u = ctypes.WinDLL("user32")
                    u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
                    vis = [0]
                    prot = [0]

                    @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, ctypes.c_ssize_t)
                    def cb(hwnd, l):
                        if u.IsWindowVisible(wintypes.HWND(hwnd)):
                            vis[0] += 1
                            a = wintypes.DWORD()
                            if u.GetWindowDisplayAffinity(wintypes.HWND(hwnd), ctypes.byref(a)) and a.value == 0x11:
                                prot[0] += 1
                        return True

                    u.EnumWindows(cb, 0)
                    data["visible_total"] = vis[0]
                    data["wda_count"] = prot[0]
                except Exception:
                    data["visible_total"] = 0
                    data["wda_count"] = 0
                try:
                    data["helpers"] = list(util_proc.list_helpers())
                except Exception:
                    data["helpers"] = []
                data["patch_state"] = rt.load_json(rt.state_path("_patch_state.json"), [])
                if not isinstance(data["patch_state"], list):
                    data["patch_state"] = []
                data["admin"] = rt.is_admin()
                try:
                    data["dpi"] = int(round(ctypes.windll.user32.GetDpiForSystem() * 100.0 / 96.0))
                except Exception:
                    data["dpi"] = 100
                data["sysmon"] = self.last_status.get("sysmon", "?")
                data["eventlog"] = self.last_status.get("eventlog", "?")
                if do_svc or data["sysmon"] == "?":
                    try:
                        r = subprocess.run(["sc", "query", "Sysmon"], capture_output=True, text=True,
                                           timeout=5, encoding="utf-8", errors="ignore",
                                           creationflags=rt.CREATE_NO_WINDOW)
                        data["sysmon"] = "installed" if "SERVICE_NAME" in (r.stdout or "") else "absent"
                        r2 = subprocess.run(["sc", "query", "eventlog"], capture_output=True, text=True,
                                            timeout=5, encoding="utf-8", errors="ignore",
                                            creationflags=rt.CREATE_NO_WINDOW)
                        data["eventlog"] = "RUNNING" if "RUNNING" in (r2.stdout or "") else "STOPPED"
                    except Exception:
                        pass
                self.q.put(("status", data, None))
                self.q.put(("status_done", None, None))

            threading.Thread(target=work, daemon=True).start()

        # 周期页面自动刷新
        now = time.time()
        if self.current_page == "tia":
            self.refresh_tia_preview()
        if self.current_page == "patch" and now - getattr(self, "_last_proc_auto", 0) > 12:
            self._last_proc_auto = now
            self.refresh_process_list(manual=False)
        self.root.after(2500, self._kick_status_poll)

    def _on_close(self):
        if messagebox.askokcancel(
            "关闭控制台",
            "关闭本窗口只会关闭控制台面板：已在运行的后台守护、目标进程里的常驻护盾线程和已打桩的 API 都会继续生效，不会因此恢复原样。\n"
            "如需彻底恢复原样，请重新打开本控制台并点击右上角「一键全部恢复」。\n\n确定关闭控制台面板吗？",
            parent=self.root,
        ):
            self.root.destroy()


def _run_gui_selftest(app, out_dir):
    """仅在显式设置 ANTICAP_GUI_SELFTEST 环境变量时启用的内部自检流程"""
    os.makedirs(out_dir, exist_ok=True)
    state = {}

    def step1():
        print('[selftest] step1 enter', flush=True)
        app.tasks.start("pm_status", "护盾状态", "protect_mine.py",
                        ["--status", "--names", app.pm_names.get()], kind="once")

    def step2():
        print('[selftest] step2 enter', flush=True)
        txt = app.log_text.get("1.0", "end-1c")
        state["pm_status_in_log"] = ("[护盾状态]" in txt and "找到" in txt)
        state["log_text_len"] = len(txt)
        with open(os.path.join(out_dir, "console_snapshot.txt"), "w", encoding="utf-8") as f:
            f.write(txt)
        app.toggle_log_panel()
        state["log_hidden_ok"] = (app.log_visible is False)
        app.toggle_log_panel()
        state["log_restored_ok"] = (app.log_visible is True)
        app.snap_before()

    def step3():
        print('[selftest] step3 enter', flush=True)
        snap_file = app._before_path()
        state["snap_created"] = os.path.exists(snap_file) and os.path.getsize(snap_file) > 100
        app.toggle_self_shield()
        state["self_shield_on"] = app.self_shield is True
        app.toggle_self_shield()
        state["self_shield_off"] = app.self_shield is False

        # 1) ToggleSwitch command 回调测试（修复 command 从未被调用）
        from types import SimpleNamespace
        tv = tk.BooleanVar(value=False)
        calls = []
        tw = ToggleSwitch(app.root, tv, command=lambda v: calls.append(v))
        tw._toggle()
        state["toggle_switch_cb"] = (tv.get() is True and calls == [True])
        tw.destroy()

        # 2) 滚轮路由测试：子控件上滚页面，log_text 上不滚背景页
        dash_sf = app.page_frames["dashboard"]
        app.root.update_idletasks()
        dash_sf.canvas.yview_moveto(0.0)
        app.root.update_idletasks()
        r1 = app._on_global_wheel(SimpleNamespace(widget=dash_sf.body, delta=-120))
        y1 = dash_sf.canvas.yview()[0]
        y2_before = y1
        r2 = app._on_global_wheel(SimpleNamespace(widget=app.log_text, delta=120))
        y2_after = dash_sf.canvas.yview()[0]
        state["wheel_scrolls_child"] = (r1 == "break" and y1 > 0.0)
        state["wheel_not_steal_log"] = (r2 is None and y2_after == y2_before)
        dash_sf.canvas.yview_moveto(0.0)

        # 3) Windows 命令行参数解析
        state["split_cmdline_ok"] = rt.split_cmdline('--foo "D:\\a b\\c.txt" --bar') == ["--foo", "D:\\a b\\c.txt", "--bar"]
        with open(os.path.join(out_dir, "result.json"), "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        app.root.destroy()

    app.root.after(2500, step1)
    app.root.after(7500, step2)
    app.root.after(14000, step3)


def main():
    app = AntiCapGUI()
    st_dir = os.environ.get("ANTICAP_GUI_SELFTEST")
    if st_dir:
        os.makedirs(st_dir, exist_ok=True)
        err_f = open(os.path.join(st_dir, "stderr.log"), "w", encoding="utf-8", buffering=1)
        sys.stderr = err_f
        sys.stdout = err_f
        try:
            import faulthandler
            faulthandler.dump_traceback_later(18, repeat=True, file=err_f)
        except Exception:
            pass
        # 硬兜底：自检若因任何原因卡死，25 秒时写出当前状态并退出，绝不无限挂起
        def _hard_timeout():
            try:
                p = os.path.join(st_dir, "hard_timeout.txt")
                with open(p, "w", encoding="utf-8") as hf:
                    hf.write("hard_timeout reached\n")
            except Exception:
                pass
            os._exit(3)
        app.root.after(300, lambda: _run_gui_selftest(app, st_dir))
        # 用守护线程做硬超时，不依赖主线程消息泵
        def _wd():
            time.sleep(26)
            try:
                if not os.path.exists(os.path.join(st_dir, "result.json")):
                    _hard_timeout()
            except Exception:
                pass
        threading.Thread(target=_wd, daemon=True).start()
    app.root.mainloop()
    if st_dir:
        try:
            import faulthandler
            faulthandler.cancel_dump_traceback_later()
        except Exception:
            pass
