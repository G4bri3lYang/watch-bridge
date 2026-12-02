"""Decrypt the encrypted frames recorded in a pair-log file.

Every session writes its key into the log ("sessionKey (this connection only) =
<hex>"), and every frame is logged as hex, so a log is a complete transcript
that can be replayed offline.  This prints what the watch actually pushed on
services we do not implement yet (0x37 DataSync, 0x1F, 0x0F, ...).

    python decode_log.py pair-log-2026....txt
"""

import re
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from probe import tlv_parse

FRAME = re.compile(
    r"^\S+\s+(?:->\s+\S+\s+|<-\s+)(\d+) B\s+((?:[0-9A-F]{2} ?)+?)(?:\s*\.\.\.)?\s*$")
KEY = re.compile(r"sessionKey \(this connection only\) = ([0-9A-F]{64})")


def frames(path):
    data = open(path, encoding="utf-8", errors="replace").read()
    m = KEY.search(data)
    if not m:
        raise SystemExit("no session key in that log")
    key = bytes.fromhex(m.group(1))
    out = []
    skipped = 0
    for line in data.splitlines():
        f = FRAME.match(line.strip())
        if not f:
            continue
        declared = int(f.group(1))
        raw = bytes.fromhex(f.group(2).replace(" ", ""))
        if len(raw) != declared:
            skipped += 1          # the log truncates long frames with "..."
            continue
        if raw[:1] != b"\x5a" or len(raw) < 8:
            continue
        # 5A | len:u16 | 00 | sID | cID | TLV... | crc:u16
        out.append((line.split()[0], "<-" in line, raw[4], raw[5], raw[6:-2]))
    return key, out, skipped


def decrypt(key, body):
    items = dict(tlv_parse(body))
    if 0x7E not in items or 0x7D not in items:
        return items, body, None
    try:
        plain = AESGCM(key).decrypt(items[0x7D], items[0x7E], None)
    except Exception:
        return items, body, None
    return items, body, plain


def main(path):
    key, fr, skipped = frames(path)
    print(f"{len(fr)} complete frames ({skipped} truncated in the log), "
          f"key {key.hex().upper()[:16]}...")
    seen = {}
    for stamp, incoming, sid, cmd, body in fr:
        items, _, plain = decrypt(key, body)
        if plain is None or len(plain) < 2:
            continue
        seen[(incoming, sid, cmd)] = seen.get((incoming, sid, cmd), 0) + 1
        if seen[(incoming, sid, cmd)] > 1:
            continue
        tags = ", ".join(f"0x{k:02X}={len(v) if v else 0}B" for k, v in tlv_parse(plain)[:12])
        preview = plain[:64].hex(" ").upper()
        print(f"\n{stamp} {'<-' if incoming else '->'} {sid:02X}/{cmd:02X}"
              f"  plain={len(plain)}B  {preview}")
        print(f"   tags: {tags}")
        if len(sys.argv) > 2 and sys.argv[2] == "full":
            text = plain.decode("utf-8", "replace")
            print("   text: " + "".join(c if c.isprintable() or c in "\r\n\t" else "."
                                        for c in text))

    print("\n--- frame tally (direction service/command, count)")
    for (incoming, sid, cmd), n in sorted(seen.items()):
        arrow = "<-" if incoming else "->"
        print(f"   {arrow} {sid:02X}/{cmd:02X}  x{n}")


if __name__ == "__main__":
    main(sys.argv[1])
