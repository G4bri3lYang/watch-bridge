#!/usr/bin/env python3
"""
Scan until the watch shows up, then print its installed app list and exit.

The watch only advertises for a couple of minutes after a session, so this keeps
looking instead of firing one attempt.

    python applist.py [max_minutes] [--pair]
"""

import asyncio
import os
import sys
import time
from datetime import datetime

from bleak import BleakScanner

import pair
from autoinstall import find_watch, stamp


async def main():
    argv = sys.argv[1:]
    full_pair = "--pair" in argv
    services = "--services" in argv
    sweep = "--sweep" in argv
    mode = "sweep" if sweep else ("services" if services else None)
    download = None
    days = 7
    positional = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--download", "--days") and i + 1 < len(argv):
            if a == "--download":
                download = argv[i + 1]
            else:
                days = int(argv[i + 1])
            i += 2
            continue
        if a.startswith("--"):
            i += 1
            continue
        positional.append(a)
        i += 1
    minutes = float(positional[0]) if positional else 10.0

    base = os.path.dirname(os.path.abspath(__file__))
    log = os.path.join(base, f"applist-{datetime.now():%Y%m%d-%H%M%S}.log")
    print(f"watching for the watch for up to {minutes:.0f} min", flush=True)

    deadline = time.monotonic() + minutes * 60
    while time.monotonic() < deadline:
        addr = await find_watch()
        if addr is None:
            await asyncio.sleep(3)
            continue
        print(f"[{stamp()}] connecting to {addr}", flush=True)
        try:
            rc = await pair.Pairer(addr, mode, log, reconnect=not full_pair,
                                   list_apps=not mode and not download,
                                   download=download, days=days).run()
        except Exception as exc:
            print(f"[{stamp()}] raised {type(exc).__name__}: {exc}", flush=True)
            rc = -1
        print(f"[{stamp()}] done rc={rc}", flush=True)
        return 0 if rc == 0 else 1

    print("\ngave up: the watch never showed up in time.", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
