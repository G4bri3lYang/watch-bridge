"""Exercise the uninstall path: remove a package, then put it back.

    python test_uninstall.py com.xqzs.nexusbox [C:\\path\\to\\signed.hap]
"""

import asyncio
import sys
import time

import device
from autoinstall import find_watch

MINUTES = 10.0


async def wait_for_watch(prefer="AA:BB:CC:DD:EE:FF"):
    deadline = time.monotonic() + MINUTES * 60
    while time.monotonic() < deadline:
        addr = await find_watch(10.0, prefer=prefer)
        if addr:
            return addr
        await asyncio.sleep(3)
    return None


async def main():
    pkg = sys.argv[1] if len(sys.argv) > 1 else "com.xqzs.nexusbox"
    hap = sys.argv[2] if len(sys.argv) > 2 else None

    addr = await wait_for_watch()
    if not addr:
        print("watch never showed up")
        return 1
    s = device.WatchSession(addr)
    try:
        await s.open(full_pair=False)
        await s.refresh()
        before = {a[0] for a in s.apps}
        print(f"\napps before: {len(before)}  ({pkg} present: {pkg in before})")

        ok = await s.uninstall(pkg)
        print(f"uninstall result: {ok}")
        after = {a[0] for a in s.apps}
        print(f"apps after : {len(after)}  ({pkg} present: {pkg in after})")

        if hap:
            print(f"\nreinstalling {hap} ...")
            back = await s.install(hap)
            print(f"reinstall result: {back}, apps now: {len(s.apps)}")
        return 0
    finally:
        await s.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
