# -*- coding: utf-8 -*-
"""gui_widgets.py —— AntiCap V2 控制台自定义暗色主题与组件（纯 tkinter 实现，零外部依赖）"""
import tkinter as tk
from tkinter import ttk

FONT_UI = "Microsoft YaHei UI"
FONT_MONO = "Consolas"

C_BG = "#0B111E"
C_SIDE = "#0D1526"
C_PANEL = "#121C30"
C_CARD = "#162238"
C_CARD_ALT = "#1A2942"
C_INPUT = "#0C1524"
C_BORDER = "#24344F"
C_BORDER_SOFT = "#1B2940"

C_TEXT = "#E6EEFB"
C_MUTED = "#8B9EC0"
C_DIM = "#5F7192"

C_ACCENT = "#22D3EE"
C_ACCENT_HOVER = "#67E8F9"
C_ACCENT_DARK = "#062531"

C_GREEN = "#34D399"
C_GREEN_BG = "#0E2E26"
C_AMBER = "#FBBF24"
C_AMBER_BG = "#33260C"
C_RED = "#F87171"
C_RED_BG = "#351820"
C_BLUE = "#60A5FA"

_SCALE = 1.0


def init_scale(root):
    global _SCALE
    try:
        _SCALE = max(0.8, min(3.0, root.winfo_fpixels("1i") / 96.0))
    except Exception:
        _SCALE = 1.0
    return _SCALE


def S(v):
    return int(round(v * _SCALE))


def scale():
    return _SCALE


def fnt(size=10, bold=False, mono=False):
    family = FONT_MONO if mono else FONT_UI
    sz = max(6, int(round(float(size))))
    return (family, sz, "bold") if bold else (family, sz)


def setup_ttk_styles(root):
    st = ttk.Style(root)
    try:
        st.theme_use("clam")
    except Exception:
        pass

    st.configure(
        "TCombobox",
        fieldbackground=C_INPUT, background=C_CARD, foreground=C_TEXT,
        arrowcolor=C_ACCENT, bordercolor=C_BORDER, lightcolor=C_BORDER,
        darkcolor=C_BORDER, insertcolor=C_TEXT, padding=(S(6), S(4)),
    )
    st.map(
        "TCombobox",
        fieldbackground=[("readonly", C_INPUT), ("disabled", C_INPUT)],
        foreground=[("readonly", C_TEXT), ("disabled", C_MUTED)],
        bordercolor=[("focus", C_ACCENT)],
        arrowcolor=[("disabled", C_DIM), ("!disabled", C_ACCENT)],
    )
    root.option_add("*TCombobox*Listbox.background", C_INPUT)
    root.option_add("*TCombobox*Listbox.foreground", C_TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", "#1E3A5F")
    root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")
    root.option_add("*TCombobox*Listbox.font", (FONT_UI, 9))

    st.configure(
        "Treeview",
        background=C_INPUT, fieldbackground=C_INPUT, foreground=C_TEXT,
        rowheight=S(30), borderwidth=0, font=(FONT_UI, 9),
    )
    st.configure(
        "Treeview.Heading",
        background="#18253D", foreground=C_TEXT, font=(FONT_UI, 9, "bold"),
        relief="flat", borderwidth=0, padding=(S(8), S(7)),
    )
    st.map("Treeview", background=[("selected", "#1D3B63")], foreground=[("selected", "#FFFFFF")])
    st.map("Treeview.Heading", background=[("active", "#223556")])

    st.configure(
        "Vertical.TScrollbar",
        background="#20304B", troughcolor=C_INPUT, arrowcolor=C_MUTED,
        bordercolor=C_INPUT, darkcolor="#20304B", lightcolor="#20304B",
        gripcount=0, width=S(11),
    )
    st.map("Vertical.TScrollbar", background=[("active", "#314A73"), ("pressed", "#3D5C8F")])


BTN_KINDS = {
    "primary": dict(bg="#22D3EE", fg="#062531", hover_bg="#67E8F9", hover_fg="#062531", border="#22D3EE", bold=True),
    "normal": dict(bg="#1C2C47", fg="#E2ECFC", hover_bg="#293F64", hover_fg="#FFFFFF", border="#2E446B", bold=False),
    "subtle": dict(bg="#131E33", fg="#AFC1DE", hover_bg="#1E2E4B", hover_fg="#E6EEFB", border="#23334F", bold=False),
    "success": dict(bg="#059669", fg="#FFFFFF", hover_bg="#10B981", hover_fg="#FFFFFF", border="#10B981", bold=True),
    "danger": dict(bg="#2D1620", fg="#FCA5A5", hover_bg="#4A1C28", hover_fg="#FFFFFF", border="#6B2533", bold=True),
    "danger_solid": dict(bg="#DC2626", fg="#FFFFFF", hover_bg="#EF4444", hover_fg="#FFFFFF", border="#DC2626", bold=True),
    "amber": dict(bg="#2E240D", fg="#FCD34D", hover_bg="#45360F", hover_fg="#FEF3C7", border="#5E4918", bold=True),
}


def make_btn(parent, text, command=None, kind="normal", size=9.5, padx=12, pady=5, state="normal"):
    k = BTN_KINDS.get(kind, BTN_KINDS["normal"])
    b = tk.Button(
        parent, text=text, command=command,
        bg=k["bg"], fg=k["fg"], activebackground=k["hover_bg"], activeforeground=k["hover_fg"],
        disabledforeground=C_DIM, relief="flat", bd=0, cursor="hand2",
        font=fnt(size, k["bold"]), padx=S(padx), pady=S(pady),
        highlightthickness=1, highlightbackground=k["border"], highlightcolor=k["border"],
        takefocus=0, state=state,
    )

    def on_enter(_):
        if str(b["state"]) != "disabled":
            b.configure(bg=k["hover_bg"], fg=k["hover_fg"])

    def on_leave(_):
        b.configure(bg=k["bg"], fg=k["fg"])

    b.bind("<Enter>", on_enter)
    b.bind("<Leave>", on_leave)
    return b


def make_entry(parent, var=None, width=20, placeholder="", font_size=10):
    e = tk.Entry(
        parent, textvariable=var, width=width,
        bg=C_INPUT, fg=C_TEXT, insertbackground=C_ACCENT,
        relief="flat", bd=0, font=fnt(font_size),
        highlightthickness=1, highlightbackground=C_BORDER, highlightcolor=C_ACCENT,
        selectbackground="#1E3A5F", selectforeground="#FFFFFF",
    )
    e._placeholder = placeholder
    e._placeholder_on = False
    if placeholder and var is None and not e.get():
        _show_ph(e, placeholder)

    e.bind("<FocusIn>", lambda ev: _clear_ph(e) if e._placeholder_on else None)
    e.bind("<FocusOut>", lambda ev: _ensure_ph(e) if placeholder else None)
    return e


def _show_ph(e, text):
    e.configure(fg=C_DIM)
    e.delete(0, "end")
    e.insert(0, text)
    e._placeholder_on = True


def _clear_ph(e):
    e.delete(0, "end")
    e.configure(fg=C_TEXT)
    e._placeholder_on = False


def _ensure_ph(e):
    if not e.get().strip() and e._placeholder and not e._placeholder_on:
        _show_ph(e, e._placeholder)


def entry_value(e, var=None):
    if var is not None:
        v = var.get().strip()
        return "" if v == e._placeholder else v
    if e._placeholder_on:
        return ""
    return e.get().strip()


def make_label(parent, text="", size=10, color=C_TEXT, bold=False, bg=None, mono=False):
    return tk.Label(
        parent, text=text, fg=color, bg=(bg if bg is not None else C_CARD),
        font=fnt(size, bold, mono), bd=0, anchor="w",
    )


def make_combo(parent, values, default=None, width=18, state="readonly", font_size=9.5):
    cb = ttk.Combobox(parent, values=list(values), width=width, state=state, font=fnt(font_size))
    if default is not None:
        cb.set(default)
    return cb


class Card:
    """带边框与标题栏的面板卡片，内容放进 card.body"""

    def __init__(self, parent, title="", subtitle="", accent=C_ACCENT, bg=C_CARD, right_widgets=None):
        self.bg = bg
        self.frame = tk.Frame(parent, bg=bg, highlightthickness=1, highlightbackground=C_BORDER, bd=0)
        if title or right_widgets:
            head = tk.Frame(self.frame, bg=bg)
            head.pack(fill="x", padx=S(14), pady=(S(11), S(6)))
            if title:
                bar = tk.Canvas(head, width=S(4), height=S(16), bg=bg, highlightthickness=0, bd=0)
                bar.create_rectangle(0, 0, S(4), S(16), fill=accent, outline="", width=0)
                bar.pack(side="left", padx=(0, S(8)), pady=S(2))
                make_label(head, title, size=11, color=C_TEXT, bold=True, bg=bg).pack(side="left")
            if subtitle:
                make_label(head, subtitle, size=8.5, color=C_MUTED, bg=bg).pack(side="left", padx=(S(10), 0))
            self.right = tk.Frame(head, bg=bg)
            self.right.pack(side="right")
            if right_widgets:
                for w in right_widgets:
                    w.pack(side="left", padx=(S(6), 0))
        self.body = tk.Frame(self.frame, bg=bg)
        self.body.pack(fill="both", expand=True, padx=S(14), pady=(S(2), S(12)))


def rounded_poly(canvas, x1, y1, x2, y2, r, **kw):
    r = min(r, (x2 - x1) / 2, (y2 - y1) / 2)
    pts = [
        x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r,
        x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
        x1, y2, x1, y2 - r, x1, y1 + r, x1, y1,
    ]
    return canvas.create_polygon(pts, smooth=True, splinesteps=16, **kw)


class ToggleSwitch(tk.Canvas):
    def __init__(self, master, variable, bg=C_CARD, command=None, on_color=C_GREEN):
        self.w = S(40)
        self.h = S(22)
        super().__init__(master, width=self.w, height=self.h, bg=bg, highlightthickness=0, bd=0, cursor="hand2")
        self.var = variable
        self.command = command
        self.on_color = on_color
        self.off_color = "#2A3A57"
        self.configure(cursor="hand2")
        self.bind("<Button-1>", self._toggle)
        self._trace_id = variable.trace_add("write", lambda *_: self._redraw())
        self._redraw()

    def _toggle(self, _ev=None):
        new_val = not bool(self.var.get())
        self.var.set(new_val)
        if self.command is not None:
            self.command(new_val)

    def _redraw(self):
        self.delete("all")
        on = bool(self.var.get())
        track = self.on_color if on else self.off_color
        rounded_poly(self, 0, 0, self.w - 1, self.h - 1, self.h // 2 - 1, fill=track, outline="", width=0)
        pad = S(3)
        d = self.h - 2 * pad
        cx = self.w - pad - d / 2.0 if on else pad + d / 2.0
        cy = self.h / 2.0
        self.create_oval(cx - d / 2.0, cy - d / 2.0, cx + d / 2.0, cy + d / 2.0,
                         fill="#FFFFFF" if on else "#A7B7D4", outline="", width=0)


def toggle_row(parent, text, var, hint="", bg=C_CARD, command=None, size=10):
    row = tk.Frame(parent, bg=bg)
    sw = ToggleSwitch(row, var, bg=bg, command=(lambda v: command(v)) if command else None)
    sw.pack(side="left", padx=(0, S(8)), pady=S(2))
    lbl = make_label(row, text, size=size, color=C_TEXT, bg=bg)
    lbl.pack(side="left")
    lbl.bind("<Button-1>", lambda e: sw._toggle())
    if hint:
        make_label(row, hint, size=8.5, color=C_MUTED, bg=bg).pack(side="left", padx=(S(8), 0))
    return row


class NavItem:
    """侧边栏导航按钮：选中时左侧高亮条 + 蓝色半透明底 + 矢量图标着色"""

    def __init__(self, parent, key, label, icon_kind, command):
        self.key = key
        self.command = command
        self.bg = C_SIDE
        self.active_bg = "#152945"
        self.h = S(44)
        self.frame = tk.Frame(parent, bg=C_SIDE)
        self.canvas = tk.Canvas(self.frame, width=S(210), height=self.h, bg=self.bg,
                                highlightthickness=0, bd=0, cursor="hand2")
        self.canvas.pack(fill="x")
        self.icon_kind = icon_kind
        self.label = label
        self._selected = False
        self._hover = False
        self.canvas.bind("<Button-1>", lambda e: self.command(self.key))
        self.canvas.bind("<Enter>", lambda e: self._set_hover(True))
        self.canvas.bind("<Leave>", lambda e: self._set_hover(False))
        self.redraw()

    def set_selected(self, sel):
        self._selected = bool(sel)
        self.redraw()

    def _set_hover(self, h):
        self._hover = h
        self.redraw()

    def redraw(self):
        c = self.canvas
        c.delete("all")
        h = self.h
        bg = self.bg
        if self._selected:
            bg = self.active_bg
            c.create_rectangle(0, S(8), S(3), h - S(8), fill=C_ACCENT, outline="", width=0)
        elif self._hover:
            bg = "#111E33"
        c.configure(bg=bg)
        fg = C_ACCENT if self._selected else (C_TEXT if self._hover else "#B7C7E4")
        ic = C_ACCENT if self._selected else "#7E92B5"
        icon_size = S(18)
        _draw_icon_at(c, self.icon_kind, ic, S(16), (h - icon_size) / 2.0, icon_size)
        c.create_text(S(44), h / 2, text=self.label, anchor="w", fill=fg,
                      font=(FONT_UI, 10, "bold" if self._selected else "normal"))


def _draw_icon_at(c, kind, color, x, y, size):
    ox, oy = x, y
    s = size
    # 平移包装：把 draw_icon 的坐标整体加上 (ox, oy)
    orig_methods = {}

    def shift_coords(args):
        if len(args) == 1 and isinstance(args[0], (list, tuple)):
            seq = args[0]
            return (tuple(v + (ox if i % 2 == 0 else oy) if isinstance(v, (int, float)) else v for i, v in enumerate(seq)),)
        return tuple(v + (ox if i % 2 == 0 else oy) if isinstance(v, (int, float)) else v for i, v in enumerate(args))

    def wrap(name):
        fn = getattr(c, name)

        def call(*args, **kw):
            return fn(*shift_coords(args), **kw)
        return call

    from types import SimpleNamespace
    canvas_like = SimpleNamespace(
        create_polygon=wrap("create_polygon"),
        create_line=wrap("create_line"),
        create_oval=wrap("create_oval"),
        create_arc=wrap("create_arc"),
        create_rectangle=wrap("create_rectangle"),
    )
    pad = max(2.0, s * 0.12)
    w = max(2, int(round(s * 0.095)))
    if kind == "shield":
        cx = s / 2
        pts = [cx, pad, s - pad, pad + s * 0.16, s - pad, s * 0.55,
               cx, s - pad * 0.6, pad, s * 0.55, pad, pad + s * 0.16]
        canvas_like.create_polygon(pts, outline=color, fill="", width=w, joinstyle="round")
        canvas_like.create_line(cx * 0.72, s * 0.48, cx * 0.95, s * 0.62, cx * 1.38, s * 0.33,
                                fill=color, width=w, capstyle="round")
    elif kind == "target":
        cc = s / 2
        r1, r2 = s * 0.38, s * 0.18
        canvas_like.create_oval(cc - r1, cc - r1, cc + r1, cc + r1, outline=color, width=w)
        canvas_like.create_oval(cc - r2, cc - r2, cc + r2, cc + r2, outline=color, width=w)
        canvas_like.create_line(cc, 1, cc, pad * 0.9, fill=color, width=w)
        canvas_like.create_line(cc, s - 1, cc, s - pad * 0.9, fill=color, width=w)
        canvas_like.create_line(1, cc, pad * 0.9, cc, fill=color, width=w)
        canvas_like.create_line(s - 1, cc, s - pad * 0.9, cc, fill=color, width=w)
    elif kind == "code":
        canvas_like.create_line(s * 0.32, s * 0.26, s * 0.14, s * 0.5, s * 0.32, s * 0.74, fill=color, width=w, capstyle="round")
        canvas_like.create_line(s * 0.68, s * 0.26, s * 0.86, s * 0.5, s * 0.68, s * 0.74, fill=color, width=w, capstyle="round")
        canvas_like.create_line(s * 0.56, s * 0.2, s * 0.44, s * 0.8, fill=color, width=w, capstyle="round")
    elif kind == "lock":
        x1, y1, x2, y2 = s * 0.2, s * 0.42, s * 0.8, s * 0.86
        canvas_like.create_arc(s * 0.3, s * 0.14, s * 0.7, s * 0.56, start=0, extent=180, outline=color, width=w, style="arc")
        rounded_poly(canvas_like, x1, y1, x2, y2, s * 0.08, outline=color, fill="", width=w)
        canvas_like.create_line(s * 0.5, s * 0.58, s * 0.5, s * 0.72, fill=color, width=w, capstyle="round")
    elif kind == "desktop":
        canvas_like.create_rectangle(s * 0.12, s * 0.2, s * 0.82, s * 0.78, outline=color, width=w)
        canvas_like.create_line(s * 0.12, s * 0.33, s * 0.82, s * 0.33, fill=color, width=max(1, w - 1))
        canvas_like.create_rectangle(s * 0.3, s * 0.36, s * 0.9, s * 0.88, outline=color, fill=C_SIDE, width=w)
    elif kind == "scan":
        r = s * 0.27
        cx, cy = s * 0.43, s * 0.43
        canvas_like.create_oval(cx - r, cy - r, cx + r, cy + r, outline=color, width=w)
        canvas_like.create_line(cx + r * 0.72, cy + r * 0.72, s * 0.86, s * 0.86, fill=color, width=w + 1, capstyle="round")
        canvas_like.create_line(cx - r * 0.4, cy, cx + r * 0.4, cy, fill=color, width=max(1, w - 1))
        canvas_like.create_line(cx, cy - r * 0.4, cx, cy + r * 0.4, fill=color, width=max(1, w - 1))


class TreeTable:
    """带交替行颜色与状态着色的 ttk.Treeview 封装"""

    def __init__(self, parent, columns, headings, widths, height=7, show="headings"):
        self.wrap = tk.Frame(parent, bg=C_INPUT, highlightthickness=1, highlightbackground=C_BORDER, bd=0)
        self.tree = ttk.Treeview(self.wrap, columns=columns, show=show, height=height)
        sb = ttk.Scrollbar(self.wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        for col, head, w in zip(columns, headings, widths):
            self.tree.heading(col, text=head, anchor="w")
            self.tree.column(col, width=S(w), anchor="w", stretch=True)
        self.tree.tag_configure("odd", background="#0F192B")
        self.tree.tag_configure("even", background=C_INPUT)
        self.tree.tag_configure("ok", foreground=C_GREEN)
        self.tree.tag_configure("warn", foreground=C_AMBER)
        self.tree.tag_configure("bad", foreground=C_RED)
        self.tree.tag_configure("muted", foreground=C_MUTED)
        self.tree.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")
        self.wrap.rowconfigure(0, weight=1)
        self.wrap.columnconfigure(0, weight=1)

    def clear(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)

    def insert(self, values, tags=()):
        return self.tree.insert("", "end", values=values, tags=tags)
