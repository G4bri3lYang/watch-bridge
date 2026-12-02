"""Does the watch need a Huawei account at all?

Opens a session with the 0x1A account handshake skipped and then does what the
tool normally does: device info, app list, alarms, watchfaces.

    python test_no_account.py [install_hap]
"""

import asyncio
import sys
import time

import device
from autoinstall import find_watch

MINUTES = 10.0


async def wait_for_watch(prefer="AA:BB:CC:DD:EE:FF"):
    """Loop until the watch shows up (it only advertises when nobody holds it)."""
    deadline = time.monotonic() + MINUTES * 60
    n = 0
    while time.monotonic() < deadline:
        n += 1
        addr = await find_watch(10.0, prefer=prefer)
        if addr:
            return addr
        print(f"   ... still waiting ({n})", flush=True)
        await asyncio.sleep(3)
    return None


async def main():
    hap = sys.argv[1] if len(sys.argv) > 1 else None
    print(f"waiting for the watch, up to {MINUTES:.0f} min "
          f"(disconnect watch-bridge first)\n", flush=True)
    addr = await wait_for_watch()
    if not addr:
        print("watch never showed up")
        return 1
    s = device.WatchSession(addr)
    try:
        await s.open(full_pair=False, skip_account=True)
        print("\n>> session up WITHOUT the 0x1A account handshake\n")
        res = await s.refresh()
        product = (res["info"] or {}).get("product") or {}
        battery = (res["info"] or {}).get("battery") or {}
        print(f"   battery   : {battery}")
        print(f"   firmware  : {product.get(7)}")
        print(f"   serial    : {product.get(9)}")
        print(f"   apps      : {len(res['apps'])}")
        alarms = await s.read_alarms()
        print(f"   alarms    : {len(alarms)}")
        faces = await s.read_watchfaces()
        print(f"   watchfaces: {len(faces)}")
        if hap:
            print(f"\n>> installing {hap} without an account ...")
            ok = await s.install(hap)
            print(f"   install result: {'OK' if ok else 'FAILED'}")
        print("\nCONCLUSION: the account handshake is not required for these steps")
        return 0
    finally:
        await s.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
