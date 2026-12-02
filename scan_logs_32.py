"""Scan recorded session logs for any 32-byte TLV value.

The UDID is 32 bytes (64 hex chars). Instead of guessing commands, this walks
every frame we ever recorded and prints any TLV value of exactly 32 or 64 bytes,
plus any ASCII string that looks like a 64-char hex id. Frames are taken raw, so
it works for the pre-session-key part (HiChain) too.

    python scan_logs_32.py            # all logs in the project
"""

import glob
import os
import re
import sys

from probe import tlv_parse

FRAME = re.compile(r"(5A [0-9A-F]{2} [0-9A-F]{2} 00 [0-9A-F]{2} [0-9A-F]{2} (?:[0-9A-F]{2} ?)+)")
HEX64 = re.compile(r"^[0-9A-Fa-f]{64}$")
HEX64_B = re.compile(rb"^[0-9A-Fa-f]{64}$")


def frames(path):
    data = open(path, encoding="utf-8", errors="replace").read()
    for m in FRAME.finditer(data):
        try:
            raw = bytes.fromhex(m.group(1).replace(" ", ""))
        except ValueError:
            continue
        if len(raw) < 10 or raw[0] != 0x5A:
            continue
        yield raw[4], raw[5], raw[6:-2]


def scan(path):
    hits = []
    for sid, cmd, body in frames(path):
        try:
            items = tlv_parse(body)
        except Exception:
            continue
        for tag, val in items:
            if not val:
                continue
            if len(val) == 32:
                hits.append((sid, cmd, tag, "32B", val.hex().upper()))
            elif len(val) == 64 and HEX64_B.match(val.strip()):
                hits.append((sid, cmd, tag, "hex64", val.decode(errors="replace")))
            else:
                try:
                    text = val.decode("ascii").strip("\x00")
                except Exception:
                    continue
                if len(text) == 64 and HEX64.match(text.encode()):
                    hits.append((sid, cmd, tag, "ascii64", text))
    return hits


def main():
    base = os.path.dirname(os.path.abspath(__file__))
    files = sorted(glob.glob(os.path.join(base, "pair-log-*.txt"))
                   + glob.glob(os.path.join(base, "logs", "session-*.txt")))
    if len(sys.argv) > 1:
        files = sys.argv[1:]
    seen = {}
    for path in files:
        for sid, cmd, tag, kind, value in scan(path):
            key = (sid, cmd, tag, kind)
            seen.setdefault(key, set()).add(value)
    print(f"scanned {len(files)} log file(s)\n")
    if not seen:
        print("no 32/64-byte values at all")
        return
    for (sid, cmd, tag, kind), values in sorted(seen.items()):
        print(f"{sid:02X}/{cmd:02X} tag 0x{tag:02X}  {kind}  x{len(values)} distinct")
        for v in list(values)[:4]:
            print(f"    {v}")


if __name__ == "__main__":
    main()
