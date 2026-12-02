"""Read every readable characteristic on the watch.

The protocol we reverse-engineered only uses fe01/fe02, but the device exposes
fe05/fe06 and a vendor service with a readable characteristic. A device id could
live in one of those, so dump them all.

    python read_chars.py [address]
"""

import asyncio
import sys

from bleak import BleakClient

ADDR = sys.argv[1] if len(sys.argv) > 1 else "AA:BB:CC:DD:EE:FF"


async def main():
    async with BleakClient(ADDR, timeout=20.0) as c:
        print(f"connected, mtu={getattr(c, 'mtu_size', '?')}\n")
        for svc in c.services:
            for ch in svc.characteristics:
                if "read" not in ch.properties:
                    continue
                try:
                    val = await c.read_gatt_char(ch)
                except Exception as exc:
                    print(f"{ch.uuid}  read failed: {type(exc).__name__} {exc}")
                    continue
                hexs = val.hex(" ").upper() if val else "(empty)"
                try:
                    text = val.decode("utf-8")
                    text = repr(text) if text.isprintable() else ""
                except Exception:
                    text = ""
                flag = "  <== 32 bytes" if len(val) == 32 else ""
                print(f"[{svc.uuid.split('-')[0]}] {ch.uuid}")
                print(f"   {len(val):3d} B  {hexs}  {text}{flag}")


if __name__ == "__main__":
    asyncio.run(main())
