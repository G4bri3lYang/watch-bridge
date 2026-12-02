"""Build a synthetic Huawei GPS file and check our parser reads it back.

The real thing only exists after a workout, so this pins the format down now:
header at 0x20 with (fileType, timestamp, lon, lat) and 15-byte records of
(time delta, bearing, lon delta, lat delta, 2 unknown, pause), little-endian.
"""

import os
import struct
import tempfile

import analysis

LAT0, LON0 = 39.900000, 116.400000
T0 = 1796200000
SCALE = 111319.0          # the parser divides deltas by EARTH * DEG


def build(points):
    body = bytearray([0x00])                       # fileType: no altitude
    body += struct.pack("<i", T0)
    body += struct.pack("<d", LON0)
    body += struct.pack("<d", LAT0)
    body += bytes(0x3E - 0x20 - len(body))         # pad to the record area
    for dt, dlat_deg, dlon_deg, pause in points:
        dlat = dlat_deg * SCALE
        dlon = dlon_deg * SCALE * 0.7674           # cos(39.9 deg)
        body += struct.pack("<hh", dt, 0)
        body += struct.pack("<ff", dlon, dlat)
        body += bytes([0, 0, 1 if pause else 0])
    return bytes(bytearray(0x20) + body)


def main():
    pts = [(0, 0.0, 0.0, False)]
    for _ in range(5):
        pts.append((10, 0.001, 0.0, False))        # 10 s, ~111 m north
    data = build(pts)
    path = os.path.join(tempfile.gettempdir(), "gps-synthetic.bin")
    with open(path, "wb") as f:
        f.write(data)

    points, alt = analysis.parse_gps(data)
    print(f"built {len(data)} B -> parsed {len(points)} points, alt_support={alt}")
    for p in points:
        print(f"  t={p['time']}  {p['lat']:.6f}, {p['lon']:.6f}  pause={p['pause']}")
    print("count OK" if len(points) == len(pts) else "COUNT MISMATCH")
    if len(points) >= 2:
        moved = points[-1]["lat"] - points[0]["lat"]
        print(f"latitude moved {moved:.5f} deg (expected ~0.0050)")
    print()
    print(analysis.gps_report(path))


if __name__ == "__main__":
    main()
