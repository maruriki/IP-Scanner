import queue
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import tkinter as tk
from tkinter import ttk, messagebox

from constants import (
    MAC_VENDERS, BG, SURFACE, ACCENT, TEXT, SUBTEXT, SUCCESS, ERROR, BORDER
)
from network import check_ip, get_local_network, _resolve_hostname


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("IP Scanner")
        self.geometry("680x680")
        self.configure(bg=BG)
        self.resizable(True, True)

        self._q = queue.Queue()
        self._scanning = False
        self._total = 0
        self._completed = 0
        self._found = 0
        self._sort_state = {}
        self._ip_to_item = {}
        self._stop_requested = False
        self._executor = None
        self._hostname_resolved = 0
        self._prev_ips = set()
        self._prev_results = {}  # ip -> (mac, hostname)
        self._is_diff_scan = False

        self._setup_style()
        self._build_ui()

    def _setup_style(self):
        FONT = ("Yu Gothic UI", 10)
        FONT_BOLD = ("Yu Gothic UI", 10, "bold")
        FONT_H1 = ("Yu Gothic UI", 15, "bold")
        FONT_SUB = ("Yu Gothic UI", 9)
        FONT_MONO = ("Cascadia Code", 10)

        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=TEXT, font=FONT)
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=BG, foreground=TEXT, font=FONT)
        s.configure("H1.TLabel", background=BG, foreground=TEXT, font=FONT_H1)
        s.configure("Sub.TLabel", background=BG, foreground=SUBTEXT, font=FONT_SUB)
        s.configure("Count.TLabel", background=BG, foreground=ACCENT, font=FONT_MONO)
        s.configure("Found.TLabel", background=BG, foreground=SUCCESS, font=FONT_BOLD)
        s.configure(
            "TEntry",
            fieldbackground=SURFACE,
            foreground=TEXT,
            insertcolor=TEXT,
            font=FONT_MONO,
            bordercolor=ACCENT,
            lightcolor=BORDER,
            darkcolor=BORDER,
        )
        s.configure(
            "TButton",
            background=ACCENT,
            foreground=BG,
            font=FONT_BOLD,
            borderwidth=0,
            padding=(18, 9),
        )
        s.map(
            "TButton",
            background=[("active", "#4f6bbf"), ("disabled", BORDER)],
            foreground=[("disabled", SUBTEXT)],
        )
        s.configure(
            "Stop.TButton",
            background="#f7768e",
            foreground=BG,
            font=FONT_BOLD,
            borderwidth=0,
            padding=(18, 9),
        )
        s.map(
            "Stop.TButton",
            background=[("active", "#c85070"), ("disabled", BORDER)],
            foreground=[("disabled", SUBTEXT)],
        )
        s.configure(
            "TProgressbar",
            background=ACCENT,
            troughcolor=SURFACE,
            bordercolor=SURFACE,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
            thickness=6,
        )
        s.configure(
            "Treeview",
            background=SURFACE,
            foreground=TEXT,
            fieldbackground=SURFACE,
            bordercolor=BORDER,
            font=FONT,
            rowheight=32,
        )
        s.configure(
            "Treeview.Heading",
            background=BORDER,
            foreground=SUBTEXT,
            font=FONT_BOLD,
            relief="flat",
            padding=(0, 6),
        )
        s.map(
            "Treeview",
            background=[("selected", ACCENT)],
            foreground=[("selected", "#1a1b26")],
        )
        s.configure(
            "TScale",
            background=BG,
            troughcolor=SURFACE,
            sliderrelief="flat",
            sliderlength=18,
        )
        s.configure(
            "Vertical.TScrollbar",
            background=SURFACE,
            troughcolor=BG,
            arrowcolor=SUBTEXT,
            bordercolor=BG,
            width=10,
        )
        s.configure(
            "TCheckbutton",
            background=BG,
            foreground=TEXT,
            font=FONT,
        )
        s.map(
            "TCheckbutton",
            background=[("active", BG), ("hover", BG)],
            foreground=[("active", TEXT), ("hover", TEXT)],
        )

        self._FONT_MONO = FONT_MONO

    def _build_ui(self):
        # Header
        hdr = ttk.Frame(self, padding=(24, 20, 24, 0))
        hdr.pack(fill="x")
        ttk.Label(hdr, text="IP Scanner", style="H1.TLabel").pack(anchor="w")
        ttk.Label(
            hdr, text="ネットワーク内のデバイスを検出します", style="Sub.TLabel"
        ).pack(anchor="w", pady=(2, 0))

        tk.Frame(self, height=1, bg=BORDER).pack(fill="x", padx=24, pady=14)

        # Settings
        cfg = ttk.Frame(self, padding=(24, 0))
        cfg.pack(fill="x")

        ttk.Label(cfg, text="IP 範囲", font=("Segoe UI", 10, "bold")).grid(
            row=0, column=0, columnspan=5, sticky="w", pady=(0, 6)
        )

        ip_start_default, ip_end_default = get_local_network()

        ttk.Label(cfg, text="開始").grid(row=1, column=0, sticky="w", padx=(0, 6))
        self._ip_start = ttk.Entry(cfg, width=17, font=self._FONT_MONO)
        self._ip_start.insert(0, ip_start_default)
        self._ip_start.grid(row=1, column=1, padx=(0, 20))

        ttk.Label(cfg, text="終了").grid(row=1, column=2, sticky="w", padx=(0, 6))
        self._ip_end = ttk.Entry(cfg, width=17, font=self._FONT_MONO)
        self._ip_end.insert(0, ip_end_default)
        self._ip_end.grid(row=1, column=3)

        ttk.Label(cfg, text="最大同時実行数", font=("Segoe UI", 10, "bold")).grid(
            row=2, column=0, columnspan=5, sticky="w", pady=(14, 6)
        )

        self._proc_var = tk.IntVar(value=100)
        self._proc_lbl = ttk.Label(cfg, text="100", style="Count.TLabel", width=4)
        self._proc_lbl.grid(row=3, column=4, sticky="e")

        ttk.Scale(
            cfg,
            from_=1,
            to=200,
            orient="horizontal",
            variable=self._proc_var,
            command=self._on_scale,
        ).grid(row=3, column=0, columnspan=4, sticky="ew", padx=(0, 8))
        cfg.columnconfigure(3, weight=1)

        self._raspi_only = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            cfg, text="Raspberry Pi のみ検出", variable=self._raspi_only
        ).grid(row=4, column=0, columnspan=5, sticky="w", pady=(14, 0))

        btn_row = ttk.Frame(cfg)
        btn_row.grid(row=5, column=0, columnspan=5, sticky="w", pady=(10, 0))
        self._btn = ttk.Button(btn_row, text="  スキャン開始  ", command=self._start)
        self._btn.pack(side="left")
        self._diff_btn = ttk.Button(
            btn_row, text="  差分スキャン  ", command=self._diff_scan, state="disabled"
        )
        self._diff_btn.pack(side="left", padx=(8, 0))

        tk.Frame(self, height=1, bg=BORDER).pack(fill="x", padx=24, pady=14)

        # Progress
        prg = ttk.Frame(self, padding=(24, 0))
        prg.pack(fill="x")

        row = ttk.Frame(prg)
        row.pack(fill="x", pady=(0, 6))
        self._status_lbl = ttk.Label(row, text="待機中", style="Sub.TLabel")
        self._status_lbl.pack(side="left")
        self._count_lbl = ttk.Label(row, text="", style="Count.TLabel")
        self._count_lbl.pack(side="right")

        self._bar = ttk.Progressbar(prg, mode="determinate")
        self._bar.pack(fill="x")

        tk.Frame(self, height=1, bg=BORDER).pack(fill="x", padx=24, pady=14)

        # Results
        rh = ttk.Frame(self, padding=(24, 0, 24, 6))
        rh.pack(fill="x")
        ttk.Label(rh, text="検出結果", font=("Segoe UI", 10, "bold")).pack(side="left")
        self._found_lbl = ttk.Label(rh, text="", style="Found.TLabel")
        self._found_lbl.pack(side="right")

        tf = ttk.Frame(self, padding=(24, 0, 24, 24))
        tf.pack(fill="both", expand=True)

        self._tree = ttk.Treeview(
            tf, columns=("ip", "mac", "hostname"), show="headings"
        )
        self._col_labels = {
            "ip": "IP アドレス",
            "mac": "MAC アドレス",
            "hostname": "ホスト名",
        }
        for col, label in self._col_labels.items():
            self._tree.heading(col, text=label, command=lambda c=col: self._sort_col(c))
        self._tree.column("ip", width=160, anchor="w")
        self._tree.column("mac", width=180, anchor="w")
        self._tree.column("hostname", width=220, anchor="w")
        self._tree.tag_configure("added", foreground=SUCCESS)
        self._tree.tag_configure("removed", foreground=ERROR)
        self._tree.bind("<Double-1>", self._on_double_click)

        sb = ttk.Scrollbar(tf, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=sb.set)
        self._tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    def _sort_col(self, col):
        reverse = self._sort_state.get(col, False)
        rows = [(self._tree.set(k, col), k) for k in self._tree.get_children("")]
        if col == "ip":
            rows.sort(
                key=lambda x: [int(p) for p in x[0].split(".")] if x[0] else [],
                reverse=reverse,
            )
        else:
            rows.sort(key=lambda x: x[0].lower(), reverse=reverse)
        for i, (_, k) in enumerate(rows):
            self._tree.move(k, "", i)
        self._sort_state[col] = not reverse
        for c, label in self._col_labels.items():
            arrow = (" ▲" if not reverse else " ▼") if c == col else ""
            self._tree.heading(c, text=label + arrow)

    def _on_scale(self, val):
        self._proc_lbl.config(text=f"{int(float(val))} ")

    def _on_double_click(self, event):
        item = self._tree.identify_row(event.y)
        col = self._tree.identify_column(event.x)  # "#1", "#2", "#3"
        if not item or not col:
            return
        col_index = int(col.lstrip("#")) - 1
        value = self._tree.item(item, "values")[col_index]
        self.clipboard_clear()
        self.clipboard_append(str(value))
        self._show_toast(f"コピー:  {value}")

    def _show_toast(self, msg):
        toast = tk.Toplevel(self)
        toast.overrideredirect(True)
        toast.attributes("-topmost", True)
        toast.configure(bg=SURFACE)
        tk.Label(
            toast,
            text=msg,
            bg=SURFACE,
            fg=TEXT,
            font=("Yu Gothic UI", 10),
            padx=18,
            pady=10,
        ).pack()
        toast.update_idletasks()
        w, h = toast.winfo_reqwidth(), toast.winfo_reqheight()
        x = self.winfo_rootx() + self.winfo_width() // 2 - w // 2
        y = self.winfo_rooty() + self.winfo_height() - h - 24
        toast.geometry(f"{w}x{h}+{x}+{y}")
        toast.after(2000, toast.destroy)

    def _stop(self):
        self._stop_requested = True
        self._btn.config(state="disabled", style="TButton")
        self._status_lbl.config(text="停止中...")
        self._bar.config(mode="indeterminate")
        self._bar.start(50)

    def _start(self, diff=False):
        if self._scanning:
            return
        if not diff and self._found > 0:
            if not messagebox.askyesno(
                "確認",
                "既存の検出結果が消去されます。\nスキャンを開始しますか？",
                parent=self,
            ):
                return
        if diff:
            self._prev_ips = set(self._ip_to_item.keys())
            self._prev_results = {
                ip: (self._tree.set(iid, "mac"), self._tree.set(iid, "hostname"))
                for ip, iid in self._ip_to_item.items()
            }
        else:
            self._prev_ips = set()
            self._prev_results = {}
        self._is_diff_scan = diff
        for item in self._tree.get_children():
            self._tree.delete(item)
        self._found_lbl.config(text="", foreground=SUCCESS)
        self._status_lbl.config(text="差分スキャン中..." if diff else "スキャン中...")
        self._scanning = True
        self._stop_requested = False
        self._total = self._completed = self._found = 0
        self._hostname_resolved = 0
        self._ip_to_item = {}
        self._diff_btn.config(state="disabled")
        self._btn.config(
            text="  停止  ", command=self._stop, state="normal", style="Stop.TButton"
        )

        threading.Thread(
            target=self._run_scan,
            args=(
                self._ip_start.get().strip(),
                self._ip_end.get().strip(),
                self._proc_var.get(),
                self._raspi_only.get(),
            ),
            daemon=True,
        ).start()
        self._poll()

    def _run_scan(self, ip_start, ip_end, processes, raspi_only=True):
        stopped = False
        try:
            rs = list(map(int, ip_start.split(".")))
            re_ip = list(map(int, ip_end.split(".")))
            targets = [
                (f"{rs[0]}.{rs[1]}.{i}.{j}", MAC_VENDERS, raspi_only)
                for i in range(rs[2], re_ip[2] + 1)
                for j in range(rs[3], re_ip[3] + 1)
            ]
            self._q.put(("total", len(targets)))
            ex = ThreadPoolExecutor(max_workers=processes)
            self._executor = ex
            try:
                futures = [ex.submit(check_ip, t) for t in targets]
                for future in as_completed(futures):
                    if self._stop_requested:
                        stopped = True
                        break
                    try:
                        self._q.put(("item", future.result()))
                    except Exception:
                        pass
            finally:
                try:
                    ex.shutdown(wait=False, cancel_futures=True)
                except Exception:
                    pass
                self._executor = None
        except Exception as e:
            self._q.put(("error", str(e)))
            return
        self._q.put(("stopped" if stopped else "done", None))

    def _poll(self):
        try:
            while True:
                kind, data = self._q.get_nowait()
                if kind == "total":
                    self._total = data
                    self._bar.config(maximum=data, value=0)
                elif kind == "item":
                    self._completed += 1
                    self._bar["value"] = self._completed
                    self._count_lbl.config(text=f"{self._completed} / {self._total}")
                    if data:
                        self._found += 1
                        ip, mac = data
                        item_id = self._tree.insert("", "end", values=(ip, mac, ""))
                        self._ip_to_item[ip] = item_id
                        self._found_lbl.config(text=f"{self._found} 台検出")
                elif kind == "done":
                    if self._found == 0:
                        self._found_lbl.config(text="検出なし", foreground=SUBTEXT)
                        self._status_lbl.config(text="スキャン完了")
                        self._btn.config(
                            text="  スキャン開始  ",
                            command=self._start,
                            state="normal",
                            style="TButton",
                        )
                        self._scanning = False
                        return
                    self._status_lbl.config(text="ホスト名を解決中...")
                    self._bar.config(maximum=self._found, value=0)
                    self._count_lbl.config(text=f"0 / {self._found}")
                    threading.Thread(
                        target=self._resolve_hostnames, daemon=True
                    ).start()
                elif kind == "stopped":
                    self._bar.stop()
                    self._bar.config(mode="determinate")
                    self._bar["value"] = self._completed
                    self._status_lbl.config(text="停止しました")
                    self._btn.config(
                        text="  スキャン開始  ",
                        command=self._start,
                        state="normal",
                        style="TButton",
                    )
                    self._scanning = False
                    if self._found > 0:
                        self._diff_btn.config(state="normal")
                    return
                elif kind == "hostname":
                    ip, hostname = data
                    item_id = self._ip_to_item.get(ip)
                    if item_id:
                        self._tree.set(item_id, "hostname", hostname)
                    self._hostname_resolved += 1
                    self._bar["value"] = self._hostname_resolved
                    self._count_lbl.config(
                        text=f"{self._hostname_resolved} / {self._found}"
                    )
                elif kind == "hostnames_done":
                    if self._is_diff_scan:
                        self._apply_diff()
                    self._bar.stop()
                    self._bar.config(mode="determinate")
                    self._status_lbl.config(
                        text="停止しました" if self._stop_requested else "完了"
                    )
                    self._btn.config(
                        text="  スキャン開始  ",
                        command=self._start,
                        state="normal",
                        style="TButton",
                    )
                    self._diff_btn.config(state="normal")
                    self._scanning = False
                    return
                elif kind == "error":
                    self._bar.stop()
                    self._bar.config(mode="determinate")
                    self._status_lbl.config(text=f"エラー: {data}")
                    self._btn.config(
                        text="  スキャン開始  ",
                        command=self._start,
                        state="normal",
                        style="TButton",
                    )
                    self._scanning = False
                    return
        except queue.Empty:
            pass

        if self._scanning:
            self.after(100, self._poll)

    def _resolve_hostnames(self):
        for ip in list(self._ip_to_item.keys()):
            if self._stop_requested:
                break
            prev = self._prev_results.get(ip)
            iid = self._ip_to_item.get(ip)
            cur_mac = self._tree.set(iid, "mac") if iid else ""
            if prev and prev[0] == cur_mac and prev[1]:
                hostname = prev[1]  # 同じIP+MAC → 前回のホスト名を再利用
            else:
                hostname = _resolve_hostname(ip)
            self._q.put(("hostname", (ip, hostname)))
        self._q.put(("hostnames_done", None))

    def _diff_scan(self):
        self._start(diff=True)

    def _apply_diff(self):
        new_ips = set(self._ip_to_item.keys())
        for ip in new_ips - self._prev_ips:
            item = self._ip_to_item.get(ip)
            if item:
                self._tree.item(item, tags=("added",))
        for ip in self._prev_ips - new_ips:
            self._tree.insert("", "end", values=(ip, "---", "---"), tags=("removed",))
