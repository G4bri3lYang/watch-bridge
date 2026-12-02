"""Decode the rrisqi_data.bin file pulled off the watch (0x2C file 0x10).

Layout, ported from Gadgetbridge's HuaweiStressParser.parseRri:

    header   8 bytes  file size (unused, echoes the file length)
             2 bytes  bitmap
             2 bytes  version   (3 is the only one known so far)
             ...      padding up to offset 48
    entries 66 bytes each, big-endian:
             4  startTime (epoch seconds)
             4  endTime   (epoch seconds)
             4  algorithm
             1  score     (stress score)
             1  level
             1  cFlag
             1  type
             1  accFlag
             1  ppgFlag
            48  12 floats = the feature vector the firmware derived

Despite the file name this is not raw beat-to-beat RRI: the firmware already
reduced each window to a stress feature vector. So this file gives stress
records, not HRV. Mapped from the Java, the field meanings beyond start/end/
score are guesses.
"""

import struct
import sys
from datetime import datetime, timezone

HEADER = 48
ENTRY = 66


def parse(path):
    data = open(path, "rb").read()
    if len(data) < HEADER:
        raise ValueError("file too short")
    size, bitmap, version = struct.unpack(">Qhh", data[:12])
    out = {"file_size": size & 0xFFFFFFFF, "real_size": len(data),
           "bitmap": bitmap, "version": version, "records": []}
    if version != 3:
        return out
    pos = HEADER
    while len(data) - pos >= ENTRY:
        e = data[pos:pos + ENTRY]
        pos += ENTRY
        start, end, algo = struct.unpack(">III", e[:12])
        score, level, cflag, rtype, acc, ppg = struct.unpack(">6B", e[12:18])
        feats = list(struct.unpack(">12f", e[18:66]))
        if not start or not end:
            continue
        out["records"].append({
            "start": start, "end": end, "algorithm": algo,
            "score": score, "level": level, "type": rtype,
            "c_flag": cflag, "acc_flag": acc, "ppg_flag": ppg,
            "features": feats,
        })
    out["records"].sort(key=lambda r: r["end"])
    return out


def fmt(ts):
    return datetime.fromtimestamp(ts, timezone.utc).astimezone().strftime("%m-%d %H:%M")


def main(path):
    res = parse(path)
    recs = res["records"]
    print(f"=== {path}")
    print(f"  header: size={res['file_size']} bitmap={res['bitmap']} version={res['version']}")
    print(f"  {len(recs)} record(s)")
    if not recs:
        return
    span = recs[-1]["end"] - recs[0]["start"]
    print(f"  covers {fmt(recs[0]['start'])} .. {fmt(recs[-1]['end'])} "
          f"({span / 86400:.1f} days)")
    per_day = {}
    for r in recs:
        day = fmt(r["start"])[:5]
        per_day.setdefault(day, []).append(r["score"])
    print(f"  {len(per_day)} day(s) with measurements")
    for day in sorted(per_day):
        scores = per_day[day]
        print(f"    {day}: {len(scores):3d} windows, score "
              f"{min(scores)}..{max(scores)} avg {sum(scores)/len(scores):.0f}")
    print("  first 5 records:")
    for r in recs[:5]:
        print(f"    {fmt(r['start'])} -> {fmt(r['end'])}  "
              f"score={r['score']} level={r['level']} type={r['type']} "
              f"algo={r['algorithm']}")
    r = recs[0]
    print(f"  first feature vector ({len(r['features'])} floats): "
          + ", ".join(f"{v:.3f}" for v in r["features"]))


if __name__ == "__main__":
    main(sys.argv[1])
