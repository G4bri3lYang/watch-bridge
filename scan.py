"""Generic BLE scanner: list everything nearby, or dump one device's GATT tree.

Unlike find_watch.py this is not looking for the watch specifically - it just
shows what is around, which is what you want when testing an unrelated device.

    python scan.py                # 12 s scan, every device
    python scan.py 30             # longer window
    python scan.py --gatt AA:BB:CC:DD:EE:FF    # services + characteristics

Read-only: the scan never connects, and --gatt only browses, never writes.
"""

import asyncio
import sys
from datetime import datetime

from bleak import BleakClient, BleakScanner


def stamp():
    return datetime.now().strftime("%H:%M:%S")


async def scan(seconds):
    seen = {}

    def cb(dev, adv):
        seen[dev.address.upper()] = (dev, adv)

    print(f"scanning {seconds:.0f} s ...", flush=True)
    async with BleakScanner(detection_callback=cb, scanning_mode="active"):
        await asyncio.sleep(seconds)

    rows = sorted(seen.values(), key=lambda x: x[1].rssi or -999, reverse=True)
    print(f"\n{len(rows)} device(s):\n")
    print(f"{'RSSI':>5}  {'地址':<18} {'名称':<22} 服务 / 厂商数据")
    print("-" * 100)
    for dev, adv in rows:
        name = (dev.name or adv.local_name or "")[:22]
        uuids = ",".join(u.split("-")[0] for u in (adv.service_uuids or [])[:4])
        mfg = ""
        if adv.manufacturer_data:
            mfg = "mfg:" + ",".join(
                f"{k:04X}({len(v)}B)" for k, v in list(adv.manufacturer_data.items())[:2])
        extra = " ".join(x for x in (uuids, mfg) if x)
        print(f"{adv.rssi if adv.rssi is not None else 0:>5}  {dev.address:<18} "
              f"{name:<22} {extra}")
    return rows


async def gatt(address):
    print(f"connecting to {address} ...", flush=True)
    async with BleakClient(address, timeout=20.0) as client:
        print(f"connected, mtu={getattr(client, 'mtu_size', '?')}\n")
        for svc in client.services:
            print(f"[service] {svc.uuid}  {svc.description or ''}")
            for ch in svc.characteristics:
                props = ",".join(ch.properties)
                print(f"    char {ch.uuid}  [{props}]  handle=0x{ch.handle:04X}")
                for d in getattr(ch, "descriptors", []) or []:
                    print(f"      desc {d.uuid}  handle=0x{d.handle:04X}")
        print("\n(只读浏览，没有写入任何特征值)")


async def main():
    args = sys.argv[1:]
    if not args:
        await scan(12.0)
        return
    if args[0] == "--gatt":
        if len(args) < 2:
            print("用法: python scan.py --gatt <地址>")
            return
        await gatt(args[1])
        return
    try:
        await scan(float(args[0]))
    except ValueError:
        print("用法: python scan.py [秒数] | --gatt <地址>")


if __name__ == "__main__":
    asyncio.run(main())
