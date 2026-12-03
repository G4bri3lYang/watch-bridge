"""Brute-force the serial+MAC -> UDID formula.

The search space that matters: the MAC the adapter sees and the one ProductInfo
reports differ by a few bits, so both have to be tried. The samples are personal
device identifiers, so they live in samples.local.json (gitignored); copy
samples.example.json and fill both watches in.

    python udid_bruteforce.py

This is what found the answer: SHA256(sn_upper + bleMac_without_colons_upper).
Only the BLE address matched - the ProductInfo MAC never did.
"""

import hashlib
import itertools
import json
from pathlib import Path


def load_samples():
    path = Path(__file__).with_name("samples.local.json")
    if not path.exists():
        raise SystemExit(
            "需要 samples.local.json —— 复制 samples.example.json 并填入两台表的\n"
            "(序列号, 蓝牙地址, UDID)。这些是设备标识，仓库里不保存。")
    rows = (json.loads(path.read_text(encoding="utf-8")).get("watches") or [])
    if len(rows) < 2:
        raise SystemExit("samples.local.json 里至少要两台表")
    return rows


def serial_forms(sn):
    out = {}
    for name, s in (("up", sn), ("lo", sn.lower())):
        out[f"sn:{name}"] = s.encode()
        out[f"sn:{name}:nul"] = s.encode() + b"\x00"
        out[f"sn:{name}:len"] = (str(len(sn)) + s).encode()
    return out


def mac_forms(mac):
    raw = bytes.fromhex(mac.replace(":", ""))
    return {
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


def search(sample):
    sf, hits = serial_forms(sample["sn"]), []
    total = 0
    for macname, mac in (("ble", sample["mac"]),):
        mf = mac_forms(mac)
        for (snk, snv), (mk, mv) in itertools.product(sf.items(), mf.items()):
            for order in ("sn+mac", "mac+sn"):
                for sep in SEPS:
                    data = snv + sep + mv if order == "sn+mac" else mv + sep + snv
                    total += 1
                    for algo, value in hashes(data).items():
                        if value.upper() == sample["udid"].upper():
                            hits.append(f"{algo} {order} {snk} {mk} sep={sep!r}")
    print(f"[{sample.get('label', 'watch')}] {total} combinations, {len(hits)} hit(s)")
    for name in hits:
        print(f"   MATCH {name}")


def main():
    for sample in load_samples():
        search(sample)


if __name__ == "__main__":
    main()
