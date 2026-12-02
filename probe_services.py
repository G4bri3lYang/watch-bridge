"""Sweep every other service for a 32-byte (64 hex) reply.

The UDID is 64 hex chars and the phone app reads it live, so some service must
return it. 0x01 has been swept already; this tries cmd 0x01/0x02 on the rest,
skipping the services that do dangerous things (OTA, upload, app install,
account, pincode/file transfer).

    python probe_services.py
"""

import asyncio
import time

import device
from probe import build_frame, tlv_build, tlv_parse
from autoinstall import find_watch

SKIP = {0x01, 0x09, 0x1A, 0x28, 0x2A, 0x2C}
SERVICES = [s for s in range(0x02, 0x36) if s not in SKIP]
CMDS = (0x01, 0x02)


async def wait_for_watch(prefer="AA:BB:CC:DD:EE:FF", minutes=10.0):
    deadline = time.monotonic() + minutes * 60
    while time.monotonic() < deadline:
        addr = await find_watch(10.0, prefer=prefer)
        if addr:
            return addr
        await asyncio.sleep(3)
    return None


async def main():
    addr = await wait_for_watch()
    if not addr:
        print("watch never showed up")
        return 1
    s = device.WatchSession(addr)
    try:
        await s.open(full_pair=False)
        p = s.p
        payload = tlv_build([(0x01, None)])
        print(f"\n# sweeping {len(SERVICES)} services x {len(CMDS)} commands\n")
        for sid in SERVICES:
            for cmd in CMDS:
                try:
                    await p._send(None, build_frame(sid, cmd, p._encrypt_inner(payload)),
                                  f"{sid:02X}/{cmd:02X}")
                except Exception as exc:
                    print(f"{sid:02X}/{cmd:02X}  send failed: {exc}")
                    continue
                frame = await p._wait(sid, cmd, 1.5)
                if frame is None:
                    continue
                try:
                    plain = p._decrypt_body(p._body(frame))
                except Exception:
                    plain = p._body(frame)
                items = tlv_parse(plain)
                tags = ", ".join(f"0x{t:02X}={'%dB' % len(v) if v else '-'}"
                                 for t, v in items)
                mark = ""
                for t, v in items:
                    if len(v) in (32, 64) and t != 0x7F:
                        mark += f"   <== 0x{t:02X} {len(v)}B {v.hex().upper()}"
                print(f"{sid:02X}/{cmd:02X}  {len(plain):3d}B  {tags}{mark}")
        print("\ndone - nothing marked means no 32/64-byte value came back")
        return 0
    finally:
        await s.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
