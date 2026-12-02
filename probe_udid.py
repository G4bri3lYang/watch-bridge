"""Hunt for the UDID read command.

The UDID is 64 hex chars = 32 bytes. The phone app can read it, so one of the
device-config sub-commands must return it. This walks 0x01/0x01..0x3F with an
empty payload and prints every reply, flagging any 32/64-byte blob or any string
that looks like a hex UDID.

    python probe_udid.py

Read-only-ish: empty payloads only. Some setters may answer with an error, which
is fine; nothing is sent that carries data.
"""

import asyncio
import re
import sys
import time

import device
from probe import build_frame, tlv_build, tlv_parse
from autoinstall import find_watch

HEX64 = re.compile(rb"^[0-9A-Fa-f]{64}$")


async def wait_for_watch(prefer="AA:BB:CC:DD:EE:FF", minutes=10.0):
    deadline = time.monotonic() + minutes * 60
    while time.monotonic() < deadline:
        addr = await find_watch(10.0, prefer=prefer)
        if addr:
            return addr
        await asyncio.sleep(3)
    return None


def interesting(payload):
    """Yield human hints for anything that could be a device identifier."""
    hits = []
    for tag, val in tlv_parse(payload):
        if not val:
            continue
        if len(val) in (16, 32, 64):
            hits.append(f"0x{tag:02X} len={len(val)} {val.hex().upper()}")
        elif HEX64.match(val.strip()):
            hits.append(f"0x{tag:02X} hex64 {val.decode(errors='replace')}")
        else:
            try:
                text = val.decode("ascii").strip("\x00")
                if len(text) >= 32 and re.fullmatch(r"[0-9A-Fa-f]+", text):
                    hits.append(f"0x{tag:02X} text-hex {text}")
            except Exception:
                pass
    return hits


async def main():
    full_pair = "--pair" in sys.argv
    addr = await wait_for_watch()
    if not addr:
        print("watch never showed up")
        return 1
    s = device.WatchSession(addr)
    try:
        if full_pair:
            print("\n>> 完整配对：手表会弹确认框，30 秒内点确认\n", flush=True)
        await s.open(full_pair=full_pair)
        p = s.p

        # ProductInfo is a "give me the tags I ask for" request. We normally ask
        # for 16 of them; ask for everything and see if a 32-byte id shows up.
        print("\n# ProductInfo (0x01/0x07) asking for tags 0x01..0x3F\n")
        wide = tlv_build([(t, None) for t in range(0x01, 0x40)])
        await p._send(None, build_frame(0x01, 0x07, p._encrypt_inner(wide)), "wide ProductInfo")
        frame = await p._wait(0x01, 0x07, 15.0)
        if frame is None:
            print("   no reply")
        else:
            try:
                plain = p._decrypt_body(p._body(frame))
            except Exception:
                plain = p._body(frame)
            print(f"   reply {len(plain)} B")
            for tag, val in tlv_parse(plain):
                mark = ""
                hits = interesting(tlv_build([(tag, val)]))
                if hits:
                    mark = "   <== " + " | ".join(hits)
                shown = val.hex(" ").upper()[:60] if val else "-"
                print(f"   0x{tag:02X} len={len(val):3d} {shown}{mark}")

        print("\n# sweeping 0x01/0x01..0x3F with a single empty tag\n")
        for cmd in range(0x01, 0x40):
            if cmd in (0x07, 0x2C):
                continue          # 0x07 done above; 0x2C would restart pairing
            try:
                await p._send(None, build_frame(0x01, cmd, p._encrypt_inner(tlv_build([(0x01, None)]))),
                              f"01/{cmd:02X}")
            except Exception as exc:
                print(f"01/{cmd:02X}  send failed: {exc}")
                continue
            frame = await p._wait(0x01, cmd, 3.0)
            if frame is None:
                continue
            try:
                plain = p._decrypt_body(p._body(frame))
            except Exception:
                plain = p._body(frame)
            tags = ", ".join(
                f"0x{t:02X}={'%dB' % len(v) if v else '-'}" for t, v in tlv_parse(plain))
            mark = ""
            hits = interesting(plain)
            if hits:
                mark = "   <== " + " | ".join(hits)
            print(f"01/{cmd:02X}  {len(plain):3d}B  {tags}{mark}")
        print("\ndone")
        return 0
    finally:
        await s.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
