"""Brute-force the serial+MAC -> UDID formula on the first watch.

A community hint says the UDID is computed from SN and MAC. The earlier
derivation script only used the MAC the watch reports in ProductInfo; the actual
BLE address differs in the second byte (C4:16.. vs C4:17..), so the input space
was incomplete.

This tries every combination of:
    serial forms  x  MAC forms  x  order  x  separator  x  hash
against watch A, and prints anything that reproduces its UDID. Matching one
watch is not proof (a single sample always has false positives), but a hit gives
a candidate to check against watch B.

    python udid_bruteforce.py
"""

import hashlib
import itertools

UDID_A = "0000000000000000000000000000000000000000000000000000000000000000"
SN_A = "0000000000000000"
BLE_A = "AA:BB:CC:DD:EE:FF"       # what the adapter sees
PID_A = "AA:BB:CC:DD:EE:FF"       # what ProductInfo reports

UDID_B = "0000000000000000000000000000000000000000000000000000000000000000"
SN_B = "0000000000000000"
PID_B = "11:22:33:44:55:66"


def serial_forms(sn):
    out = {}
    for name, s in (("up", sn), ("lo", sn.lower())):
        out[f"sn:{name}"] = s.encode()
        out[f"sn:{name}:nul"] = s.encode() + b"\x00"
        out[f"sn:{name}:len"] = (str(len(sn)) + s).encode()
    return out


def mac_forms(mac):
    raw = bytes.fromhex(mac.replace(":", ""))
    out = {
        "mac:orig": mac.encode(),
        "mac:lower": mac.lower().encode(),
        "mac:nocolon_up": mac.replace(":", "").encode(),
        "mac:nocolon_lo": mac.replace(":", "").lower().encode(),
        "mac:raw": raw,
        "mac:raw_rev": raw[::-1],
        "mac:dash": mac.replace(":", "-").encode(),
        "mac:str_rev": mac[::-1].encode(),
        "mac:raw_nul": raw + b"\x00",
    }
    return out


def hashes(data):
    return {
        "sha256": hashlib.sha256(data).hexdigest().upper(),
        "sha256_lower": hashlib.sha256(data).hexdigest(),
        "sha3": hashlib.sha3_256(data).hexdigest().upper(),
        "blake2s": hashlib.blake2s(data).hexdigest().upper(),
        "double_sha256": hashlib.sha256(
            hashlib.sha256(data).digest()).hexdigest().upper(),
    }


SEPS = [b"", b":", b"-", b"_", b"|", b" ", b"\x00", b"+"]


def search(sn, macs, udid, label):
    sf, hits = serial_forms(sn), []
    total = 0
    for macname, mac in macs.items():
        mf = mac_forms(mac)
        for (snk, snv), (mk, mv) in itertools.product(sf.items(), mf.items()):
            for order in ("sn+mac", "mac+sn"):
                for sep in SEPS:
                    data = snv + sep + mv if order == "sn+mac" else mv + sep + snv
                    total += 1
                    for algo, value in hashes(data).items():
                        if value.upper() == udid.upper():
                            hits.append((f"{algo} {order} {snk} {mk} sep={sep!r}",
                                         data.hex()))
    print(f"[{label}] {total} combinations, {len(hits)} hit(s)")
    for name, data in hits:
        print(f"   MATCH {name}")
        print(f"         input hex = {data}")


def main():
    search(SN_A, {"ble": BLE_A, "pid": PID_A}, UDID_A, "watch A")
    search(SN_B, {"pid": PID_B}, UDID_B, "watch B (product MAC only)")


if __name__ == "__main__":
    main()
