"""Pretty-print the watch's replies from a recorded pair-log.

Groups every decrypted reply by service/command and renders the nested TLV tree
(0x81/0x82/0x83 containers), so a whole read sweep can be reviewed offline.

    python report_read.py applist-2026...log [--only 07/03]
"""

import sys

from decode_log import decrypt, frames
from probe import tlv_parse


def text_of(value):
    if not value:
        return "-"
    try:
        s = value.decode("utf-8")
        if s.isprintable():
            return repr(s)
    except UnicodeDecodeError:
        pass
    if len(value) <= 8:
        return int.from_bytes(value, "big").__repr__() + "  (" + value.hex(" ").upper() + ")"
    return value.hex(" ").upper()[:72]


def walk(blob, depth, out):
    try:
        items = tlv_parse(blob)
    except Exception:
        return False
    if not items:
        return False
    used = 0
    for tag, value in items:
        used += 1
    if used < 1:
        return False
    for tag, value in items:
        nested = False
        if tag >= 0x80 and value and len(value) >= 4:
            nested = walk(value, depth + 1, out)
        if nested:
            out.append("  " * depth + f"0x{tag:02X}:")
        else:
            out.append("  " * depth + f"0x{tag:02X} = {text_of(value)}")
    return True


def main(path):
    only = None
    if "--only" in sys.argv:
        only = sys.argv[sys.argv.index("--only") + 1]
    key, fr, skipped = frames(path)
    seen = set()
    for stamp, incoming, sid, cmd, body in fr:
        if not incoming:
            continue
        tag = f"{sid:02X}/{cmd:02X}"
        if only and tag != only:
            continue
        if tag in seen:
            continue
        _, _, plain = decrypt(key, body)
        if plain is None or len(plain) < 2:
            continue
        seen.add(tag)
        print(f"\n=== {tag}  ({len(plain)} B)   {stamp}")
        out = []
        if walk(plain, 0, out):
            print("\n".join(out[:40]))
        else:
            print("   " + plain.hex(" ").upper()[:120])


if __name__ == "__main__":
    main(sys.argv[1])
