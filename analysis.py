"""Turn files downloaded from the watch into readable reports.

Used by the GUI (and usable from a shell):

    python analysis.py downloads\\sleepdata-0x0F.bin

Each analyser is pure stdlib and prints a short text report; the GPS one also
writes a .gpx next to the source file so the track can be opened on any map.
"""

import math
import os
import struct
import sys
from datetime import datetime, timezone

import rri
import sleep

DEG = 0.017453292519943295
EARTH = 6378245.0
GPS_ALT_FLAG = 0x03


def _fmt(ts):
    return datetime.fromtimestamp(ts, timezone.utc).astimezone().strftime("%m-%d %H:%M:%S")


# -- GPS -------------------------------------------------------------------

def parse_gps(data):
    """Ported from Gadgetbridge's HuaweiGpsParser.parseHuaweiGps."""
    if len(data) < 0x21:
        return [], False
    pos = 0x20
    file_type = data[pos]
    pos += 1
    alt_support = (file_type & 0x03) == 0x03
    timestamp = struct.unpack_from("<i", data, pos)[0]
    lon_start = struct.unpack_from("<d", data, pos + 4)[0]
    lat_start = struct.unpack_from("<d", data, pos + 12)[0]
    if alt_support:
        alt_start = struct.unpack_from("<d", data, pos + 20)[0]
        pos = 0x46
        step = 19
    else:
        alt_start = 0.0
        pos = 0x3E
        step = 15

    lat_rad = lat_start * DEG
    lon_rad = lon_start * DEG
    t = timestamp
    lat, lon, alt = lat_rad, lon_rad, alt_start
    points = []
    while len(data) - pos > step:
        dtime, _bearing = struct.unpack_from("<hh", data, pos)
        dlon, dlat = struct.unpack_from("<ff", data, pos + 4)
        pause = data[pos + 14]
        p = {"time": t + dtime}
        lat += dlat
        lon += dlon
        p["lat"] = (lat / EARTH + lat_rad) / DEG
        p["lon"] = (lon / EARTH / math.cos(lat_rad) + lon_rad) / DEG
        p["pause"] = pause == 1
        if alt_support:
            alt = struct.unpack_from("<h", data, pos + 15)[0]
            p["alt"] = alt
        points.append(p)
        t = p["time"]
        pos += step
    return points, alt_support


def _haversine(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians,
                                 (a["lat"], a["lon"], b["lat"], b["lon"]))
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    h = (math.sin(dlat / 2) ** 2
         + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2)
    return 2 * 6371000.0 * math.asin(math.sqrt(h))


def write_gpx(points, path):
    head = ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<gpx version="1.1" creator="watch-bridge" '
            'xmlns="http://www.topografix.com/GPX/1/1">\n<trk><name>watch-bridge</name>'
            '<trkseg>\n')
    body = []
    for p in points:
        stamp = datetime.fromtimestamp(p["time"], timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        ele = f"<ele>{p['alt']}</ele>" if "alt" in p else ""
        body.append(f'<trkpt lat="{p["lat"]:.8f}" lon="{p["lon"]:.8f}">'
                    f'{ele}<time>{stamp}</time></trkpt>\n')
    with open(path, "w", encoding="utf-8") as f:
        f.write(head + "".join(body) + "</trkseg></trk></gpx>\n")


def gps_report(path):
    data = open(path, "rb").read()
    points, alt = parse_gps(data)
    lines = [f"GPS 轨迹  {os.path.basename(path)}  ({len(data)} B)"]
    if not points:
        lines.append("  没有解析出轨迹点")
        return "\n".join(lines)
    dist = 0.0
    moves = 0
    for a, b in zip(points, points[1:]):
        if a["pause"] or b["pause"]:
            continue
        d = _haversine(a, b)
        if d < 200:      # drop obvious jumps
            dist += d
            moves += 1
    span = points[-1]["time"] - points[0]["time"]
    lines.append(f"  {len(points)} 个点，{_fmt(points[0]['time'])} → {_fmt(points[-1]['time'])}")
    lines.append(f"  时长 {span / 60:.1f} 分钟，距离约 {dist / 1000:.2f} km，"
                 f"平均配速 {span / 60 / (dist / 1000) if dist else 0:.2f} min/km")
    lines.append(f"  起点 {points[0]['lat']:.6f}, {points[0]['lon']:.6f}"
                 f"   终点 {points[-1]['lat']:.6f}, {points[-1]['lon']:.6f}")
    lines.append(f"  海拔字段：{'有' if alt else '无'}")
    if dist:
        lines.append(f"  (采样 {moves} 段，暂停点 {sum(1 for p in points if p['pause'])} 个)")
    gpx = os.path.splitext(path)[0] + ".gpx"
    write_gpx(points, gpx)
    lines.append(f"  已导出轨迹：{gpx}")
    return "\n".join(lines)


# -- sleep -----------------------------------------------------------------

def sleep_report(state_path, data_path=None):
    state = open(state_path, "rb").read()
    sessions = sleep.parse_state(state)
    lines = [f"睡眠  {os.path.basename(state_path)}  ({len(state)} B)"]
    lines.append(f"  {len(sessions)} 个睡眠段")
    for start, end in sessions[-10:]:
        lines.append(f"    {_fmt(start)[:11]} → {_fmt(end)[11:]}   "
                     f"{(end - start) / 3600:.1f} h")
    if not data_path or not os.path.exists(data_path):
        return "\n".join(lines)
    raw = open(data_path, "rb").read()
    acc, ppg, bad = sleep.parse_data(raw)
    lines.append(f"\n  原始流  {os.path.basename(data_path)}  ({len(raw)} B)")
    lines.append(f"    ACC {len(acc)} 条，心跳 {len(ppg)} 个，损坏包 {bad}")
    if ppg:
        lines.append(f"    覆盖 {_fmt(ppg[0][0] / 1000)} → {_fmt(ppg[-1][0] / 1000)}")
    for start, end in sessions:
        st = sleep.hr_stats(ppg, start * 1000, end * 1000)
        if not st:
            continue
        lines.append(f"    {_fmt(start)[:11]} 段：{st['beats']} 拍，"
                     f"心率 {st['hr']:.0f} bpm，RMSSD {st['rmssd']:.0f} ms")
    return "\n".join(lines)


# -- stress / RRI ----------------------------------------------------------

def rri_report(path):
    res = rri.parse(path)
    recs = res["records"]
    lines = [f"压力/HRV 特征  {os.path.basename(path)}  ({res['real_size']} B)"]
    lines.append(f"  version={res['version']}，{len(recs)} 条记录")
    if not recs:
        return "\n".join(lines)
    lines.append(f"  覆盖 {_fmt(recs[0]['start'])} → {_fmt(recs[-1]['end'])}")
    per_day = {}
    for r in recs:
        per_day.setdefault(_fmt(r["start"])[:5], []).append(r["score"])
    lines.append("  每天平均压力分：")
    for day in sorted(per_day):
        s = per_day[day]
        lines.append(f"    {day}  {len(s):3d} 次  均 {sum(s)/len(s):.0f}  最高 {max(s)}")
    f = recs[0]["features"]
    lines.append(f"  特征向量（12 float）：{', '.join(f'{v:.3f}' for v in f)}")
    return "\n".join(lines)


# -- debug logs ------------------------------------------------------------

def log_report(path):
    data = open(path, "rb").read()
    lines = [f"调试日志  {os.path.basename(path)}  ({len(data)} B)"]
    if not data:
        lines.append("  空文件")
        return "\n".join(lines)
    stamp = None
    for i in range(0, min(len(data) - 4, 64)):
        v = int.from_bytes(data[i:i + 4], "little")
        if 1700000000 < v < 1900000000:
            stamp = v
            break
    if stamp:
        lines.append(f"  文件内时间戳约 {_fmt(stamp)}")
    textish = sum(1 for b in data[:4000] if 32 <= b < 127) / max(1, len(data[:4000]))
    lines.append(f"  可打印字符比例 {textish:.0%}")
    lines.append(f"  头 32 字节：{data[:32].hex(' ').upper()}")
    return "\n".join(lines)


# -- dispatch --------------------------------------------------------------

def analyse(path):
    name = os.path.basename(path).lower()
    try:
        if name.startswith("sleepstate"):
            data = os.path.join(os.path.dirname(path), "sleepdata-0x0F.bin")
            return sleep_report(path, data if os.path.exists(data) else None)
        if name.startswith("sleepdata"):
            state = os.path.join(os.path.dirname(path), "sleepstate-0x0E.bin")
            if os.path.exists(state):
                return sleep_report(state, path)
            return sleep_report_orphan(path)
        if name.startswith("rri"):
            return rri_report(path)
        if "gps" in name or name.startswith("gps-"):
            return gps_report(path)
        if name.endswith(".log"):
            return log_report(path)
        return f"{name}: 未知类型，{os.path.getsize(path)} B"
    except Exception as exc:
        return f"{name}: 解析失败 {type(exc).__name__}: {exc}"


def sleep_report_orphan(path):
    raw = open(path, "rb").read()
    acc, ppg, bad = sleep.parse_data(raw)
    return (f"睡眠原始流  {os.path.basename(path)}  ({len(raw)} B)\n"
            f"  ACC {len(acc)} 条，心跳 {len(ppg)} 个，损坏包 {bad}")


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(analyse(arg))
        print()
