"""Build the GUI without showing it long enough for a human: catches layout errors."""

import os
import tkinter as tk

import app

root = tk.Tk()
root.withdraw()
a = app.App(root)
root.update_idletasks()

a._apply_refresh({
    "info": {"battery": {"0x01": 37},
             "product": {7: "5.0.0.36(C00M07)", 9: "SN0123456789", 10: "Solo-B19S",
                         34: "AA:BB:CC:DD:EE:FF", 41: "MEQCIEL42L9puHb"}},
    "apps": [("com.xqzs.nexusbox", "1.0.0", "tinyhap")],
})
a._apply_alarms({
    "alarms": [{"index": 1, "hour": 6, "minute": 5, "enabled": True}],
    "faces": [{"id": "2178244891", "version": "2.1.9006", "current": True}],
})
a.log("log line")
a._handle("progress", 0.5)

base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "downloads")
existing = []
for name in ("sleepstate-0x0E.bin", "sleepdata-0x0F.bin", "rri-0x10.bin"):
    path = os.path.join(base, name)
    if os.path.exists(path):
        existing.append(path)
a._show_reports(existing, note=base)
root.update_idletasks()

print("apps rows   :", len(a.apps_tree.get_children()))
print("alarms rows :", len(a.alarms_tree.get_children()))
print("battery     :", a.info_vars["battery"].get())
print("report chars:", len(a.report_text.get("1.0", "end")))
print("report head :", a.report_text.get("1.0", "3.0").strip().splitlines()[:3])
print("gui ok")
root.destroy()
