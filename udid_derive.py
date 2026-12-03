"""Try to derive the watch UDID from data we can read.

Two samples are needed, so a candidate only counts if it reproduces BOTH. That
rules out the accidental single-sample coincidences that made the earlier one-off
attempts useless.

The samples are personal device identifiers, so they are not in the repository.
Copy samples.example.json to samples.local.json and fill in both watches:

    sn      序列号
    mac     蓝牙地址（适配器看到的那个，不是 ProductInfo 里报的）
    udid    64 位十六进制 UDID
    hichain 可选

    python udid_derive.py

Result for the two watches we had: no scheme matched both, i.e. the UDID is not a
hash of the readable fields. (It turned out to be SHA256(sn + bleMac), which
udid.compute() implements.)
"""

import hashlib
import hmac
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
    return rows[0], rows[1]


A, B = load_samples()

# the hard-coded key the pincode step uses, in case the UDID is keyed the same way
DIGEST_SECRET = bytes(16)


def forms(sample):
    """Every plausible byte form of each field."""
    sn = sample["sn"]
    mac = sample["mac"]
    mac_raw = bytes.fromhex(mac.replace(":", ""))
    out = {
        "sn": sn.encode(),
        "sn_lo": sn.lower().encode(),
        "mac": mac.encode(),
        "mac_lo": mac.lower().encode(),
        "mac_nocolon": mac.replace(":", "").encode(),
        "mac_nocolon_lo": mac.replace(":", "").lower().encode(),
        "mac_raw": mac_raw,
        "model": sample["model"].encode(),
        "model_lo": sample["model"].lower().encode(),
        "product": sample["product"].encode(),
    }
    if sample.get("hichain"):
        out["hichain"] = sample["hichain"].encode()
        out["hichain_lo"] = sample["hichain"].lower().encode()
        out["hichain_raw"] = bytes.fromhex(sample["hichain"])
    return out


def digests(data):
    yield "sha256", hashlib.sha256(data).hexdigest().upper()
    yield "sha3_256", hashlib.sha3_256(data).hexdigest().upper()
    yield "blake2s", hashlib.blake2s(data).hexdigest().upper()


def try_hashes(name, data):
    for algo, value in digests(data):
        yield f"{algo}({name})", value
    for keyname, key in (("digest", DIGEST_SECRET), ("empty", b"")):
        yield (f"hmac-{keyname}({name})",
               hmac.new(key, data, hashlib.sha256).hexdigest().upper())


def main():
    fa, fb = forms(A), forms(B)
    common = [k for k in fa if k in fb]
    print(f"testing {len(common)} field forms, singles and pairs")

    candidates = {}
    for k in common:
        for label, value in try_hashes(k, fa[k]):
            candidates[label] = (value, None)

    for k1, k2 in itertools.permutations(common, 2):
        for sep in (b"", b"_", b"-", b":", b"|", b"\x00"):
            for label, value_a in try_hashes(f"{k1}+{sep!r}+{k2}",
                                             fa[k1] + sep + fa[k2]):
                for _, value_b in try_hashes(f"{k1}+{sep!r}+{k2}",
                                             fb[k1] + sep + fb[k2]):
                    candidates[label] = (value_a, value_b)
                    break

    hits = [k for k, (va, vb) in candidates.items()
            if vb is not None and va == A["udid"] and vb == B["udid"]]
    print(f"\n{len(candidates)} candidate scheme(s) evaluated")
    if hits:
        print("MATCH:", *hits, sep="\n  ")
    else:
        print("no scheme reproduces both samples")


if __name__ == "__main__":
    main()
