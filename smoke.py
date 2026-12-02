"""Headless check that device.WatchSession works against a real watch.

    python smoke.py

Connects, pulls device info / apps / alarms / watchfaces and prints a summary.
No GUI involved, so it isolates protocol problems from UI problems.
"""

import asyncio
import sys

import device
from autoinstall import find_watch


async def main():
    minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 6.0
    loops = 0
    while loops * 15 < minutes * 60:
        loops += 1
        addr = await find_watch()
        if not addr:
            await asyncio.sleep(3)
            continue
        print(f"watch found at {addr}")
        s = device.WatchSession(addr)
        try:
            await s.open(full_pair=False)
            print("session up")
            res = await s.refresh()
            print("\n--- device info")
            for k, v in res["info"].items():
                print(f"  {k}: {v}")
            print(f"\n--- apps ({len(res['apps'])})")
            for pkg, ver, name in res["apps"]:
                print(f"  {pkg:45} v{ver:<10} {name}")
            alarms = await s.read_alarms()
            print(f"\n--- alarms ({len(alarms)})")
            for a in alarms:
                print(f"  #{a['index']} {a['hour']:02d}:{a['minute']:02d} "
                      f"{'on' if a['enabled'] else 'off'}")
            faces = await s.read_watchfaces()
            print(f"\n--- watchfaces ({len(faces)})")
            for w in faces[:10]:
                print(f"  {w['id']:>12} v{w['version']}")
            print("\nsmoke OK")
            return 0
        except Exception as exc:
            print(f"failed: {type(exc).__name__}: {exc}")
            return 1
        finally:
            await s.close()
    print("watch never showed up")
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
