#!/usr/bin/env python3
"""
Wait for the watch to start advertising, then install the HAP the moment it does.

The watch does not advertise all the time - it seems to need a while after the
phone lets go of it, and it stops again when the screen sleeps. So instead of
firing one attempt and giving up, this keeps scanning and installs on sight.

    python autoinstall.py <file.hap> [max_minutes] [--pair]

--pair does a full pairing (watch shows its confirm dialog) instead of reusing
watch-key.txt.  Use it when the phone's "unpair" also dropped our bond, which is
the usual way to make the watch advertise again.
"""

import asyncio
import os
import sys
import time
from datetime import datetime

from bleak import BleakScanner

import pair

# Set WATCH_ADDRESS to pin one device; otherwise the first 0xFE86 advertiser wins.
TARGET = os.environ.get("WATCH_ADDRESS", "").upper()
HUAWEI_SERVICE = "0000fe86-0000-1000-8000-00805f9b34fb"


def stamp():
    return time.strftime("%H:%M:%S")


async def find_watch(seconds=12.0):
    """One scan window. Returns the address to use, or None."""
    seen = {}

    def cb(dev, adv):
        seen[dev.address.upper()] = (dev, adv)

    try:
        async with BleakScanner(detection_callback=cb, scanning_mode="active"):
            await asyncio.sleep(seconds)
    except Exception as e:
        print(f"[{stamp()}] scanner error: {type(e).__name__}: {e}", flush=True)
        return None

    if TARGET and TARGET in seen:
        adv = seen[TARGET][1]
        print(f"[{stamp()}] target visible, rssi={adv.rssi}", flush=True)
        return seen[TARGET][0].address

    for addr, (dev, adv) in seen.items():
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        if any(u.startswith(HUAWEI_SERVICE) for u in uuids):
            print(f"[{stamp()}] found a 0xFE86 device at {addr}, rssi={adv.rssi}", flush=True)
            return addr

    print(f"[{stamp()}] not visible ({len(seen)} devices around)", flush=True)
    return None


async def main():
    full_pair = "--pair" in sys.argv
    rest = [a for a in sys.argv[1:] if not a.startswith("--")]
    path = rest[0]
    minutes = float(rest[1]) if len(rest) > 1 else 40.0
    if not os.path.exists(path):
        print(f"no such file: {path}")
        return 1

    base = os.path.dirname(os.path.abspath(__file__))
    log = os.path.join(base, f"autoinstall-{datetime.now():%Y%m%d-%H%M%S}.log")
    print(f"watching for the watch for up to {minutes:.0f} min")
    print(f"package: {path}")
    print(f"log    : {log}\n", flush=True)

    deadline = time.monotonic() + minutes * 60
    attempt = 0

    while time.monotonic() < deadline:
        attempt += 1
        addr = await find_watch()
        if addr is None:
            await asyncio.sleep(3)
            continue

        print(f"[{stamp()}] starting install (attempt {attempt}, "
              f"{'full pairing' if full_pair else 'reconnect'})", flush=True)
        try:
            rc = await pair.Pairer(addr, None, log, reconnect=not full_pair,
                                   install_path=path).run()
        except Exception as e:
            print(f"[{stamp()}] install raised {type(e).__name__}: {e}", flush=True)
            rc = -1

        print(f"[{stamp()}] install finished rc={rc}", flush=True)
        if rc == 0:
            print("\nDONE - installed.", flush=True)
            return 0
        if rc == 9:
            # the watch actually answered "install failed": the package is bad
            print("\nthe watch refused this package (install status failed).", flush=True)
            return 1
        # rc 7/8/-1: the link or the upload died. The watch probably went back to
        # sleep; keep waiting so the next trigger starts a fresh attempt.
        print(f"[{stamp()}] attempt failed for transport reasons, still watching", flush=True)
        await asyncio.sleep(5)

    print("\ngave up: the watch never showed up in time.", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
