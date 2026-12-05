"""watch-bridge: one desktop app for the FIT 3 / Huawei lite wearable protocol.

Everything we reverse-engineered in one window: scan, pair (or reconnect), read
device info, list and install HAPs, read alarms and watchfaces, pull sleep /
stress / debug / GPS files, and watch the raw protocol log.

Signing is deliberately out of scope - point it at a HAP that is already signed
for the target watch.

    python app.py
"""

import asyncio
import json
import os
import queue
import re
import sys
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk
from urllib.parse import unquote

import device
import analysis
import udid
from autoinstall import find_watch

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(BASE, "app-config.json")
DOWNLOADS = os.path.join(BASE, "downloads")

DOWNLOAD_KINDS = [
    ("睡眠（状态+原始 PPG+RRI）", "health"),
    ("只问有哪些健康文件", "all2c"),
    ("调试日志（mcu/gpu）", "debug"),
    ("运动 GPS 轨迹", "gps"),
]


class Bridge:
    """Owns the asyncio loop and the current watch session."""

    def __init__(self, events):
        self.events = events
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self.session = None
        self.address = None

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def submit(self, coro, then=None):
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)

        def done(f):
            try:
                result = f.result()
            except Exception as exc:
                self.events.put(("error", f"{type(exc).__name__}: {exc}"))
                return
            if then:
                self.events.put((then, result))

        fut.add_done_callback(done)

    def emit(self, msg):
        self.events.put(("log", msg))


AGC_CONSOLE = ("https://developer.huawei.com/consumer/cn/service/josp/"
               "agc/index.html#/")


def parse_hwid(raw):
    """Pull the AGC team id out of a pasted cookie value or a bare number.

    The phone app reads the x-hd-grey cookie on developer.huawei.com, URL-decodes
    it, and matches agcTeamId-(\\d+). Users paste whatever they copied, so accept
    the whole cookie header as well.
    """
    if not raw:
        return ""
    text = unquote(raw)
    m = re.search(r"agcTeamId-(\d+)", text)
    if m:
        return m.group(1)
    bare = text.strip()
    if re.fullmatch(r"\d{5,20}", bare):
        return bare
    return ""


class App:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.bridge = Bridge(self.events)
        self.cfg = self._load_cfg()
        self.session = None
        self.busy = False

        root.title("watch-bridge  ·  FIT 3 / 华为轻智能手表")
        root.geometry("980x680")
        self._build()
        self.root.after(100, self._drain)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # -- config ------------------------------------------------------------

    def _load_cfg(self):
        try:
            with open(CONFIG, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save_cfg(self):
        try:
            with open(CONFIG, "w", encoding="utf-8") as f:
                json.dump(self.cfg, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    # -- layout ------------------------------------------------------------

    def _build(self):
        top = ttk.Frame(self.root, padding=(10, 8))
        top.pack(fill="x")
        ttk.Label(top, text="设备地址").pack(side="left")
        self.addr_var = tk.StringVar(value=self.cfg.get("address", ""))
        ttk.Entry(top, textvariable=self.addr_var, width=22).pack(side="left", padx=6)
        self.btn_scan = ttk.Button(top, text="扫描", command=self.on_scan)
        self.btn_scan.pack(side="left")
        self.btn_connect = ttk.Button(top, text="连接", command=self.on_connect)
        self.btn_connect.pack(side="left", padx=4)
        self.btn_pair = ttk.Button(top, text="首次配对", command=self.on_pair)
        self.btn_pair.pack(side="left")
        self.btn_disconnect = ttk.Button(top, text="断开", command=self.on_disconnect,
                                         state="disabled")
        self.btn_disconnect.pack(side="left", padx=4)
        ttk.Label(top, text="华为 ID").pack(side="left", padx=(12, 0))
        self.hwid_var = tk.StringVar(value=self.cfg.get("huawei_id", ""))
        ttk.Entry(top, textvariable=self.hwid_var, width=19).pack(side="left", padx=4)
        ttk.Button(top, text="从 cookie 提取…", command=self.on_extract_hwid).pack(side="left")
        self.state_var = tk.StringVar(value="未连接")
        ttk.Label(top, textvariable=self.state_var, foreground="#777").pack(side="right")

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self._tab_help()
        self._tab_info()
        self._tab_apps()
        self._tab_data()
        self._tab_alarms()
        self._tab_log()

        bar = ttk.Frame(self.root, padding=(10, 4))
        bar.pack(fill="x")
        self.progress = ttk.Progressbar(bar, length=260, mode="determinate")
        self.progress.pack(side="left")
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(bar, textvariable=self.status_var).pack(side="left", padx=10)

    def _tab_help(self):
        f = ttk.Frame(self.nb, padding=6)
        self.nb.add(f, text="快速开始")
        text = tk.Text(f, wrap="word", font=("Microsoft YaHei UI", 10), height=26,
                       padx=14, pady=10, relief="flat", cursor="arrow")
        text.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(f, command=text.yview)
        sb.pack(side="right", fill="y")
        text.configure(yscrollcommand=sb.set)
        text.tag_configure("h1", font=("Microsoft YaHei UI", 13, "bold"),
                           spacing1=10, spacing3=6)
        text.tag_configure("h2", font=("Microsoft YaHei UI", 10, "bold"),
                           spacing1=8, spacing3=3)
        text.tag_configure("code", font=("Consolas", 9), foreground="#3a5f8a")
        text.tag_configure("warn", foreground="#a33")

        blocks = [
            ("h1", "watch-bridge"),
            ("p", "在 Windows 上用蓝牙直连华为轻智能手表，装 HAP、读数据。不需要手机，"
                  "也不需要华为运动健康。"),
            ("h1", "三步开始"),
            ("h2", "① 让手表进入广播"),
            ("p", "手表平时不广播。用手机连上手表，然后在手机的蓝牙设置里点"
                  "「取消配对」——手表就开始广播了。"),
            ("p", "被电脑连过一次之后，它要停一两分钟才会重新广播。"),
            ("h2", "② 扫描 → 首次配对"),
            ("p", "点「扫描」，地址会自动填进来。第一次必须先点「首次配对」："
                  "手表上会弹一个确认框，30 秒内点确认。"),
            ("p", "配对成功后长期密钥会存在本目录的 watch-key.txt 里，"
                  "以后直接用「连接」，不再弹窗。"),
            ("h2", "③ 用起来的顺序"),
            ("p", "安装包：先在「应用」页点「安装已签名 HAP…」；进度条跟着手表回报走，"
                  "装完自动刷新列表。"),
            ("p", "取数据：在「数据」页选内容和天数，选保存位置，点「下载」。"
                  "下载完下面会自动解析显示，GPS 还会导出 .gpx。"),
            ("p", "看设备：「设备信息」是电量和固件，「闹钟 / 表盘」是两块列表，"
                  "「日志」是原始协议日志。"),
            ("h1", "几个坑，先知道"),
            ("h2", "安装卡在 10% 不动"),
            ("p", "覆盖安装同一版本号会这样：既不报错也不完成。把包里的 version.code "
                  "加一，重新签名再装。", "warn"),
            ("h2", "连上就断 / 一直连不上"),
            ("p", "如果给这台表在 Windows 设置里做过蓝牙配对，GATT 缓存会坏掉。"
                  "去 设置 → 蓝牙和设备，删掉这个设备，再回来重新扫。"
                  "不要给手表做 Windows 级配对。", "warn"),
            ("h2", "扫描不到"),
            ("p", "手表没在广播。回到第 ① 步。"),
            ("h2", "手表停在「配对设备」界面"),
            ("p", "这个状态下手表只开放三个标准服务，协议通道 FE86 根本不出现，"
                  "窗口会报 characteristic not found。让手机重新连一下手表，"
                  "或者等配对界面自己超时退出。", "warn"),
            ("h1", "华为 ID（建议填上）"),
            ("p", "**第一次配对建议先填上华为 ID**，也就是你平时用腕连连这块表时"
                  "用的那个账号。填法：点顶栏「从 cookie 提取…」，按窗口里的四步操作"
                  "（浏览器登录 AGC 控制台 → F12 → Application → Cookies → "
                  "复制 x-hd-grey 的 Value → 粘进来），工具会自动抠出 agcTeamId。"),
            ("h2", "不填会怎样"),
            ("p", "实测：手表停在「配对设备」界面时，不发账号虽然协议层能配对上，"
                  "但手表会判定配对失败；就算侥幸进去了，也会在配对完不久自动断开，"
                  "重新连接后手表卡在配对界面、进不了桌面。", "warn"),
            ("p", "填上对应的账号后，配对能正常收尾，手表直接回桌面。"),
            ("h2", "填错了会怎样"),
            ("p", "手表会拿这个值和它记住的账号比对，对不上就弹「删除数据」等你确认。"
                  "实测点取消后数据完好（应用、表盘、闹钟都还在）。", "warn"),
            ("p", "所以只能填**这块表已经认识的那个账号**。如果你从来没在这块表上"
                  "用过腕连、不知道是哪个：先留空试一次，只要配对后手表能正常回桌面，"
                  "就不用填；一旦出现上面那些症状，再来填。"),
            ("h2", "装上了但打不开"),
            ("p", "「装进手表」和「应用能跑」是两回事。后者取决于包本身"
                  "（API 版本、模块结构），跟这个工具无关。"),
            ("h1", "签名要自己做"),
            ("p", "本工具只接收已经签好名的 HAP，不提供签名服务。Lite Wearable 是双层签名，"
                  "而且调试 profile 里的 UDID 必须是这台手表的，否则装不上。"),
            ("p", "签名好的包直接选文件就行。"),
            ("h1", "命令行"),
            ("p", "界面之外还有脚本可以批处理："),
            ("code", "python autoinstall.py app.hap 45 --pair   守广播自动装"),
            ("code", "python applist.py 10 --sweep           只读探测设备能力"),
            ("code", "python applist.py 10 --download health --days 30"),
            ("code", "python analysis.py downloads\\sleepdata-0x0F.bin"),
            ("p", "完整说明见同目录的 README.md 和 NOTICE.md。"),
        ]
        for item in blocks:
            style = item[0]
            body = item[1]
            tag = item[2] if len(item) > 2 else style
            text.insert("end", body + "\n", tag)
        text.configure(state="disabled")

    def _tab_info(self):
        f = ttk.Frame(self.nb, padding=12)
        self.nb.add(f, text="设备信息")
        self.info_vars = {}
        rows = [("battery", "电量"), ("model", "型号"), ("firmware", "固件"),
                ("serial", "序列号"), ("mac", "蓝牙 MAC"), ("finger", "设备指纹"),
                ("udid", "签名 UDID")]
        for i, (key, label) in enumerate(rows):
            ttk.Label(f, text=label, width=10).grid(row=i, column=0, sticky="w", pady=4)
            var = tk.StringVar(value="-")
            ttk.Label(f, textvariable=var, font=("Consolas", 10)).grid(
                row=i, column=1, sticky="w")
            self.info_vars[key] = var
        btns = ttk.Frame(f)
        btns.grid(row=len(rows), column=1, sticky="w", pady=10)
        ttk.Button(btns, text="刷新", command=self.on_refresh_info).pack(side="left")
        ttk.Button(btns, text="从 profile 读取 UDID…",
                   command=self.on_read_udid).pack(side="left", padx=8)
        ttk.Label(f, text="签名 UDID 由「序列号 + 蓝牙地址」算出来；也可以从 profile 读出来核对",
                  foreground="#777").grid(row=len(rows) + 1, column=1, sticky="w")

    def _tab_apps(self):
        f = ttk.Frame(self.nb, padding=10)
        self.nb.add(f, text="应用")
        cols = ("pkg", "ver", "name")
        self.apps_tree = ttk.Treeview(f, columns=cols, show="headings", height=10)
        for c, t, w in (("pkg", "包名", 380), ("ver", "版本", 110), ("name", "名称", 220)):
            self.apps_tree.heading(c, text=t)
            self.apps_tree.column(c, width=w, anchor="w")
        self.apps_tree.pack(fill="both", expand=True)
        row = ttk.Frame(f)
        row.pack(fill="x", pady=8)
        ttk.Button(row, text="安装已签名 HAP...", command=self.on_install).pack(side="left")
        ttk.Button(row, text="卸载选中应用", command=self.on_uninstall).pack(side="left", padx=6)
        ttk.Button(row, text="刷新列表", command=self.on_refresh_info).pack(side="left", padx=6)
        ttk.Label(row, text="签名请自行完成，本工具只负责传和装",
                  foreground="#777").pack(side="left", padx=10)

    def _tab_data(self):
        f = ttk.Frame(self.nb, padding=10)
        self.nb.add(f, text="数据")

        row = ttk.Frame(f)
        row.pack(fill="x", pady=4)
        ttk.Label(row, text="内容").pack(side="left")
        self.kind_var = tk.StringVar(value=DOWNLOAD_KINDS[0][0])
        ttk.Combobox(row, textvariable=self.kind_var, width=28, state="readonly",
                     values=[k[0] for k in DOWNLOAD_KINDS]).pack(side="left", padx=6)
        ttk.Label(row, text="范围（天）").pack(side="left", padx=(10, 0))
        self.days_var = tk.StringVar(value="30")
        ttk.Spinbox(row, from_=1, to=180, textvariable=self.days_var,
                    width=6).pack(side="left", padx=6)
        ttk.Button(row, text="下载", command=self.on_download).pack(side="left", padx=6)

        row2 = ttk.Frame(f)
        row2.pack(fill="x", pady=4)
        ttk.Label(row2, text="保存到").pack(side="left")
        self.dir_var = tk.StringVar(value=self.cfg.get("download_dir", DOWNLOADS))
        ttk.Entry(row2, textvariable=self.dir_var, width=58).pack(side="left", padx=6)
        ttk.Button(row2, text="浏览…", command=self.on_pick_dir).pack(side="left")
        ttk.Button(row2, text="打开", command=self.on_open_dir).pack(side="left", padx=4)
        ttk.Button(row2, text="解析目录里的文件", command=self.on_parse_dir).pack(
            side="left", padx=6)

        rep = ttk.Frame(f)
        rep.pack(fill="both", expand=True, pady=(8, 0))
        self.report_text = tk.Text(rep, wrap="word", font=("Consolas", 9), height=16)
        self.report_text.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(rep, command=self.report_text.yview)
        sb.pack(side="right", fill="y")
        self.report_text.configure(yscrollcommand=sb.set)
        self.data_hint = tk.StringVar(value="下载完成后会自动解析并显示在这里；GPS 会额外导出 .gpx")
        ttk.Label(f, textvariable=self.data_hint, foreground="#777").pack(
            anchor="w", pady=(6, 0))

    def _tab_alarms(self):
        f = ttk.Frame(self.nb, padding=10)
        self.nb.add(f, text="闹钟 / 表盘")
        upper = ttk.Frame(f)
        upper.pack(fill="both", expand=True)
        self.alarms_tree = ttk.Treeview(upper, columns=("idx", "time", "on"),
                                        show="headings", height=8)
        for c, t, w in (("idx", "#", 40), ("time", "时间", 80), ("on", "开关", 60)):
            self.alarms_tree.heading(c, text=t)
            self.alarms_tree.column(c, width=w, anchor="w")
        self.alarms_tree.pack(side="left", fill="both", expand=True)
        self.faces_tree = ttk.Treeview(upper, columns=("id", "ver", "cur"),
                                       show="headings", height=8)
        for c, t, w in (("id", "表盘 ID", 130), ("ver", "版本", 100), ("cur", "当前", 50)):
            self.faces_tree.heading(c, text=t)
            self.faces_tree.column(c, width=w, anchor="w")
        self.faces_tree.pack(side="left", fill="both", expand=True, padx=(10, 0))
        ttk.Button(f, text="刷新", command=self.on_refresh_alarms).pack(
            anchor="w", pady=8)

    def _tab_log(self):
        f = ttk.Frame(self.nb, padding=6)
        self.nb.add(f, text="日志")
        self.log_text = tk.Text(f, wrap="none", font=("Consolas", 9), height=26)
        self.log_text.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(f, command=self.log_text.yview)
        sb.pack(side="right", fill="y")
        self.log_text.configure(yscrollcommand=sb.set)

    # -- helpers -----------------------------------------------------------

    def log(self, msg):
        self.log_text.insert("end", f"{msg}\n")
        self.log_text.see("end")

    def set_busy(self, busy, status=None):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for b in (self.btn_scan, self.btn_connect, self.btn_pair):
            b.configure(state=state)
        if status is not None:
            self.status_var.set(status)
        if not busy:
            self.progress.configure(value=0)
            self.btn_disconnect.configure(
                state="normal" if self.session and self.session.connected else "disabled")

    def need_session(self):
        if not self.session or not self.session.connected:
            messagebox.showwarning("还没连接", "先连接手表。")
            return False
        return True

    def _pick_kind(self):
        label = self.kind_var.get()
        for text, kind in DOWNLOAD_KINDS:
            if text == label:
                return kind
        return "health"

    # -- actions -----------------------------------------------------------

    def on_scan(self):
        if self.busy:
            return
        self.set_busy(True, "扫描中 ...")
        known = self.addr_var.get().strip() or None
        self.log(f"扫描 ...（优先认 {known}）" if known else "扫描 ...")

        async def job():
            return await find_watch(12.0, prefer=known)

        self.bridge.submit(job(), then="scanned")

    def _apply_scan(self, addr):
        if not addr:
            self.status_var.set("没找到手表（手表要先进入广播状态）")
            self.log("未发现手表。触发方式：手机连上手表 → 手机蓝牙设置里取消配对。")
            self.log("也可以直接把手表地址填进「设备地址」再点「连接」，"
                     "比如从扫描工具里看到的那串。")
            return
        self.addr_var.set(addr)
        self.cfg["address"] = addr
        self._save_cfg()
        self.status_var.set(f"找到 {addr}")

    def on_connect(self):
        if self.busy:
            return
        addr = self.addr_var.get().strip()
        if not addr:
            messagebox.showwarning("缺地址", "先扫描或手填手表地址。")
            return
        self.set_busy(True, "连接中 ...")
        self._start_session(addr, full_pair=False)

    def on_pair(self):
        if self.busy:
            return
        addr = self.addr_var.get().strip()
        if not addr:
            messagebox.showwarning("缺地址", "先扫描或手填手表地址。")
            return
        if not messagebox.askokcancel(
                "首次配对",
                "手表上会弹出确认框，30 秒内点确认。\n继续？"):
            return
        self.set_busy(True, "配对中 —— 请在手表上点确认")
        self._start_session(addr, full_pair=True)

    def _start_session(self, addr, full_pair):
        account = self.hwid_var.get().strip()
        self.cfg["huawei_id"] = account
        self._save_cfg()

        async def job():
            if self.session is not None:
                await self.session.close()
            s = device.WatchSession(addr, log=self.bridge.emit,
                                    progress=lambda f: self.events.put(("progress", f)))
            await s.open(full_pair=full_pair, account=account)
            self.session = s
            return await s.refresh()

        self.bridge.submit(job(), then="connected")

    def on_disconnect(self):
        if not self.session:
            return
        self.set_busy(True, "断开中 ...")

        async def job():
            await self.session.close()

        self.bridge.submit(job(), then="disconnected")

    def on_extract_hwid(self):
        """Pull the AGC team id out of a pasted x-hd-grey cookie."""
        win = tk.Toplevel(self.root)
        win.title("从 cookie 提取华为 ID")
        win.transient(self.root)
        win.minsize(620, 460)          # let it grow to fit the buttons

        # A label cannot be selected, and this text contains a URL people need to
        # copy, so use a read-only Text widget instead.
        steps = tk.Text(win, height=7, wrap="word", relief="flat", cursor="arrow",
                        font=("Microsoft YaHei UI", 9), padx=8, pady=6,
                        background=win.cget("background"))
        steps.insert("1.0",
                     "1. 打开并登录 AGC 控制台（点下面的按钮，或复制这个地址）：\n"
                     f"   {AGC_CONSOLE}\n"
                     "2. 按 F12 → Application（应用）→ Cookies → 选上面那个地址\n"
                     "3. 找到名为 x-hd-grey 的那一行，复制它的 Value\n"
                     "4. 粘到下面点「提取」\n\n"
                     "整段 Cookie 头也可以，直接填纯数字 ID 也可以。")
        steps.configure(state="disabled")
        steps.pack(fill="x", padx=10, pady=(10, 6))

        txt = tk.Text(win, height=9, wrap="char", font=("Consolas", 9))
        txt.pack(fill="both", expand=True, padx=10)
        result = tk.StringVar(value="")
        ttk.Label(win, textvariable=result, foreground="#2a6a2a").pack(
            anchor="w", padx=10, pady=6)

        def do():
            found = parse_hwid(txt.get("1.0", "end"))
            if not found:
                result.set("没找到 agcTeamId —— 确认粘的是 x-hd-grey 的 Value")
                return
            self.hwid_var.set(found)
            self.cfg["huawei_id"] = found
            self._save_cfg()
            result.set(f"提取到 {found}，已填入华为 ID")
            self.log(f"\n=== 从 cookie 提取到华为 ID: {found}")

        def open_console():
            webbrowser.open(AGC_CONSOLE)
            result.set("已在浏览器打开 AGC 控制台 —— 登录后按 F12 复制 x-hd-grey")

        row = ttk.Frame(win)
        row.pack(pady=(0, 10))
        ttk.Button(row, text="打开 AGC 控制台", command=open_console).pack(side="left")
        ttk.Button(row, text="提取", command=do).pack(side="left", padx=(12, 0))
        ttk.Button(row, text="关闭", command=win.destroy).pack(side="left", padx=8)

    def on_refresh_info(self):
        if not self.need_session():
            return
        self.set_busy(True, "读取中 ...")

        async def job():
            return await self.session.refresh()

        self.bridge.submit(job(), then="connected")

    def on_refresh_alarms(self):
        if not self.need_session():
            return
        self.set_busy(True, "读取闹钟和表盘 ...")

        async def job():
            alarms = await self.session.read_alarms()
            faces = await self.session.read_watchfaces()
            return {"alarms": alarms, "faces": faces}

        self.bridge.submit(job(), then="alarms")

    def on_install(self):
        if not self.need_session():
            return
        path = filedialog.askopenfilename(
            title="选择已签名的 HAP",
            filetypes=[("HarmonyOS 包", "*.hap"), ("所有文件", "*.*")])
        if not path:
            return
        self.set_busy(True, f"安装 {os.path.basename(path)} ...")
        self.log(f"\n=== 安装 {path}")

        async def job():
            ok = await self.session.install(path)
            apps = await self.session.p.step_app_list(None)
            return {"ok": ok, "apps": apps}

        self.bridge.submit(job(), then="installed")

    def on_uninstall(self):
        if not self.need_session():
            return
        sel = self.apps_tree.selection()
        if not sel:
            messagebox.showwarning("先选一个应用", "在列表里点一行，再点卸载。")
            return
        pkg = self.apps_tree.item(sel[0], "values")[0]
        if not messagebox.askokcancel("卸载", f"从手表上卸载\n\n{pkg}\n\n继续？"):
            return
        self.set_busy(True, f"卸载 {pkg} ...")
        self.log(f"\n=== 卸载 {pkg}")

        async def job():
            ok = await self.session.uninstall(pkg)
            return {"ok": ok, "apps": self.session.apps}

        self.bridge.submit(job(), then="uninstalled")

    def on_read_udid(self):
        path = filedialog.askopenfilename(
            title="选择调试 profile 或已签名的 HAP",
            filetypes=[("profile / HAP", "*.p7b *.hap *.pem"),
                       ("所有文件", "*.*")])
        if not path:
            return
        prof = udid.from_file(path)
        if not prof:
            messagebox.showwarning("没读到", "这个文件里没有 profile 内容。")
            return
        ids = prof.get("udids") or []
        self.log("\n" + udid.describe(path))
        if not ids:
            self.info_vars["udid"].set("（profile 无设备白名单）")
            return
        shown = ids[0] if len(ids) == 1 else f"{ids[0]}  …共 {len(ids)} 个"
        self.info_vars["udid"].set(shown)

    def on_download(self):
        if not self.need_session():
            return
        kind = self._pick_kind()
        try:
            days = int(self.days_var.get())
        except ValueError:
            days = 30
        outdir = self.dir_var.get().strip() or DOWNLOADS
        try:
            os.makedirs(outdir, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("目录不可用", str(exc))
            return
        self.cfg["download_dir"] = outdir
        self._save_cfg()
        self.set_busy(True, f"下载中（{kind}，{days} 天）...")
        self.log(f"\n=== 下载 {kind} -> {outdir}")

        async def job():
            return await self.session.download(kind, days, outdir)

        self.bridge.submit(job(), then="downloaded")

    def on_pick_dir(self):
        chosen = filedialog.askdirectory(initialdir=self.dir_var.get() or DOWNLOADS)
        if chosen:
            self.dir_var.set(chosen)
            self.cfg["download_dir"] = chosen
            self._save_cfg()

    def on_open_dir(self):
        d = self.dir_var.get().strip() or DOWNLOADS
        try:
            os.makedirs(d, exist_ok=True)
            os.startfile(d)          # Windows
        except Exception as exc:
            messagebox.showerror("打不开", str(exc))

    def on_parse_dir(self):
        d = self.dir_var.get().strip() or DOWNLOADS
        if not os.path.isdir(d):
            messagebox.showwarning("目录不存在", d)
            return
        wanted = ("sleepstate", "sleepdata", "rri", "gps")
        files = [os.path.join(d, n) for n in sorted(os.listdir(d))
                 if any(n.lower().startswith(w) for w in wanted)
                 or n.lower().endswith(".log")]
        self._show_reports(files, note=f"{d}")

    def _show_reports(self, files, note=""):
        self.report_text.delete("1.0", "end")
        if not files:
            self.report_text.insert("end", "没有可解析的文件（该范围内可能没有数据）。\n")
            return
        if note:
            self.report_text.insert("end", f"# {note}\n\n")
        for path in files:
            self.report_text.insert("end", analysis.analyse(path) + "\n\n")
        self.report_text.see("1.0")

    # -- event pump --------------------------------------------------------

    def _drain(self):
        try:
            while True:
                kind, payload = self.events.get_nowait()
                self._handle(kind, payload)
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _handle(self, kind, payload):
        if kind == "log":
            self.log(payload)
        elif kind == "progress":
            self.progress.configure(value=payload * 100)
            self.status_var.set(f"{payload * 100:.0f}%")
        elif kind == "error":
            self.log(f"!! {payload}")
            self.set_busy(False, f"出错：{payload}")
        elif kind == "scanned":
            self._apply_scan(payload)
            self.set_busy(False)
        elif kind == "connected":
            self._apply_refresh(payload)
            self.set_busy(False, "已连接")
            self.nb.select(1)          # 设备信息（0 是快速开始）
        elif kind == "disconnected":
            self.session = None
            self.state_var.set("未连接")
            self.set_busy(False, "已断开")
        elif kind == "alarms":
            self._apply_alarms(payload)
            self.set_busy(False, "已刷新")
        elif kind == "installed":
            self._apply_refresh({"apps": payload["apps"]})
            self.set_busy(False, "安装成功" if payload["ok"] else "安装失败")
            messagebox.showinfo("安装", "装好了。" if payload["ok"] else "手表拒绝了安装，看日志。")
        elif kind == "uninstalled":
            self._apply_refresh({"apps": payload["apps"]})
            self.set_busy(False, "已卸载" if payload["ok"] else "卸载失败")
            messagebox.showinfo("卸载", "卸载完成。" if payload["ok"] else "手表没确认卸载，看日志。")
        elif kind == "downloaded":
            files = payload or []
            self._show_reports(files)
            self.set_busy(False, "下载完成" if files else "没有数据")
            self.data_hint.set(
                f"下载完成：{len(files)} 个文件" if files
                else "该范围内没有数据（可能没有记录，或手表只保留最近一段）")

    def _apply_refresh(self, res):
        self.state_var.set(f"已连接 {self.session.address if self.session else ''}")
        info = res.get("info") or {}
        battery = (info.get("battery") or {}).get("0x01")
        product = info.get("product") or {}
        mapping = {
            "battery": f"{battery}%" if battery is not None else "-",
            "model": product.get(10, "-"),
            "firmware": product.get(7, "-"),
            "serial": product.get(9, "-"),
            "mac": product.get(34, "-"),
            "finger": (product.get(41, "-") or "-")[:24] + "…",
        }
        for k, v in mapping.items():
            if k in self.info_vars:
                self.info_vars[k].set(str(v))
        apps = res.get("apps")
        if apps is not None:
            for row in self.apps_tree.get_children():
                self.apps_tree.delete(row)
            for pkg, ver, name in apps:
                self.apps_tree.insert("", "end", values=(pkg, ver, name))
        computed = res.get("udid")
        if computed:
            self.info_vars["udid"].set(computed)

    def _apply_alarms(self, res):
        for row in self.alarms_tree.get_children():
            self.alarms_tree.delete(row)
        for a in res.get("alarms", []):
            self.alarms_tree.insert("", "end", values=(
                a["index"], f"{a['hour']:02d}:{a['minute']:02d}",
                "on" if a["enabled"] else "off"))
        for row in self.faces_tree.get_children():
            self.faces_tree.delete(row)
        for f in res.get("faces", []):
            self.faces_tree.insert("", "end", values=(
                f["id"], f["version"], "<- " if f["current"] else ""))

    def _on_close(self):
        try:
            if self.session:
                asyncio.run_coroutine_threadsafe(self.session.close(), self.bridge.loop)
        except Exception:
            pass
        self.root.destroy()


def main():
    os.makedirs(DOWNLOADS, exist_ok=True)
    if "--selftest" in sys.argv:
        # headless smoke test: builds every widget, then exits (used to verify the exe)
        root = tk.Tk()
        root.withdraw()
        a = App(root)
        root.update_idletasks()
        a._apply_refresh({
            "info": {"battery": {"0x01": 42},
                     "product": {7: "5.0.0.36", 9: "SN0", 10: "Solo-B19S",
                                 34: "AA:BB:CC:DD:EE:FF", 41: "fingerprint"}},
            "apps": [("com.example.demo", "1.0.0", "demo")]})
        root.update_idletasks()
        print(f"selftest ok: {len(a.apps_tree.get_children())} app row(s), "
              f"{len(a.nb.tabs())} tab(s)")
        root.destroy()
        return
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
