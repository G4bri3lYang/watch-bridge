"""Pull our protocol frames out of an Android btsnoop capture.

Android's "Bluetooth HCI snoop log" writes btsnoop_hci.log. The link layer
encryption happens below HCI, so the ATT payloads in that file are already
plaintext - which means a capture of the phone app talking to the watch shows
every 0x5A frame it sends, without needing any session key.

This walks: btsnoop record -> HCI ACL -> L2CAP (ATT, cid 0x0004) -> ATT pdu,
concatenates both directions into byte streams, then splits 5A frames and prints
service/command + TLV tags. Any 64-hex value is flagged, which is what we are
looking for.

    python btsnoop.py btsnoop_hci.log [--hex] [--sid 0F]
"""

import struct
import sys

from probe import tlv_parse

MAGIC = b"btsnoop\x00"


def records(path):
    data = open(path, "rb").read()
    if not data.startswith(MAGIC):
        raise SystemExit("not a btsnoop file")
    version, datalink = struct.unpack_from(">II", data, 8)
    pos = 16
    print(f"# btsnoop version={version} datalink={datalink}")
    while pos + 24 <= len(data):
        orig, incl, flags, drops, ts = struct.unpack_from(">IIIIQ", data, pos)
        pos += 24
        pkt = data[pos:pos + incl]
        pos += incl
        yield flags, pkt


def att_payloads(path):
    """Yield (direction, payload) for every ATT write/notify payload."""
    out = []
    for flags, pkt in records(path):
        if not pkt:
            continue
        kind = pkt[0]
        if kind != 0x02:          # 0x02 = ACL data, one direction
            continue
        direction = "tx" if (flags & 0x01) else "rx"
        if len(pkt) < 5:
            continue
        l2len = struct.unpack_from("<H", pkt, 3)[0]
        cid = struct.unpack_from("<H", pkt, 5)[0] if len(pkt) >= 7 else 0
        if cid != 0x0004:         # ATT
            continue
        att = pkt[7:7 + l2len]
        if not att:
            continue
        op = att[0]
        # write cmd 0x52, write req 0x12, notify 0x1b, indicate 0x1d, prep write 0x16
        if op in (0x52, 0x12, 0x1b, 0x1d, 0x16):
            out.append((direction, att[3:] if len(att) > 3 else b""))
    return out


def frames(stream):
    i = 0
    n = len(stream)
    while i + 8 <= n:
        if stream[i] != 0x5A:
            i += 1
            continue
        body_len = struct.unpack_from(">H", stream, i + 1)[0]
        total = body_len + 5
        if body_len < 3 or i + total > n:
            i += 1
            continue
        yield stream[i:i + total]
        i += total


def main():
    path = sys.argv[1]
    show_hex = "--hex" in sys.argv
    only = None
    if "--sid" in sys.argv:
        only = int(sys.argv[sys.argv.index("--sid") + 1], 16)

    payloads = att_payloads(path)
    print(f"# {len(payloads)} ATT payload(s)")
    for direction in ("tx", "rx"):
        stream = b"".join(p for d, p in payloads if d == direction)
        if not stream:
            continue
        print(f"\n===== {direction.upper()} stream {len(stream)} B")
        for raw in frames(stream):
            sid, cid = raw[4], raw[5]
            if only is not None and sid != only:
                continue
            body = raw[6:-2]
            try:
                items = tlv_parse(body)
                desc = ", ".join(f"0x{t:02X}={'%dB' % len(v) if v else '-'}"
                                 for t, v in items[:8])
            except Exception:
                desc = body[:24].hex(" ").upper()
            flag = ""
            for t, v in tlv_parse(body) if body else []:
                s = v.strip(b"\x00")
                if len(s) == 64 and all(c in b"0123456789ABCDEFabcdef" for c in s):
                    flag += f"   <== HEX64 0x{t:02X} {s.decode()}"
            extra = "  " + body.hex(" ").upper() if show_hex else ""
            print(f"{sid:02X}/{cid:02X}  {len(body):3d}B  {desc}{flag}{extra}")


if __name__ == "__main__":
    main()
