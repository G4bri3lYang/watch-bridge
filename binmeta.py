"""Walk the length-prefixed string table at the start of a native HAP payload.

Layout (what the phone's k.g([B) reads): one magic byte, then a series of
[u32 big-endian length][bytes] blobs.  The first blob is the bundle name; a
later one is the module config JSON.  Comparing two packages here shows which
metadata differs between one the watch installs and one it stalls on.
"""

import sys

import hapinfo


def walk(payload, limit=12):
    pos = 1
    out = []
    for _ in range(limit):
        if pos + 4 > len(payload):
            break
        n = int.from_bytes(payload[pos:pos + 4], "big")
        if not (0 < n <= 65536) or pos + 4 + n > len(payload):
            out.append((pos, n, None))
            break
        blob = payload[pos + 4:pos + 4 + n]
        out.append((pos, n, blob))
        pos += 4 + n
    return out


def show(path):
    raw = open(path, "rb").read()
    payload, entry, _ = hapinfo.extract_payload(raw)
    print(f"=== {path}")
    print(f"  entry={entry}  payload={len(payload)}  head={payload[0]:#04x}")
    for pos, n, blob in walk(payload):
        if blob is None:
            print(f"  @{pos:6d} len={n} <chain ends>")
            continue
        text = blob.decode("utf-8", "replace")
        printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t") / max(1, len(text))
        kind = "text" if printable > 0.95 else "binary"
        preview = text if printable > 0.6 else blob[:48].hex(" ").upper()
        if len(preview) > 160:
            preview = preview[:160] + "..."
        print(f"  @{pos:6d} len={n:6d} {kind:6s} {preview}")
    print()


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        show(arg)
