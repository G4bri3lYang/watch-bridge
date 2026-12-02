"""Try to derive the watch UDID from data we can read.

Two samples are known, so a candidate only counts if it reproduces BOTH. That
rules out the accidental single-sample coincidences that made the earlier one-off
attempts useless.

Known:
    A  Solo-B19S  SN 0000000000000000  MAC AA:BB:CC:DD:EE:FF
       hiChain 0000000000000000000000000000000000000000000000000000000000000000
       UDID   0000000000000000000000000000000000000000000000000000000000000000
    B  Solo-B19T  SN 0000000000000000  MAC 11:22:33:44:55:66
       hiChain (unknown)
       UDID   0000000000000000000000000000000000000000000000000000000000000000

    python udid_derive.py
"""

import hashlib
import hmac
import itertools

A = {
    "sn": "0000000000000000",
    "mac": "AA:BB:CC:DD:EE:FF",
    "model": "Solo-B19S",
    "product": "SLO-B19",
    "hichain": "0000000000000000000000000000000000000000000000000000000000000000",
    "udid": "0000000000000000000000000000000000000000000000000000000000000000",
}
B = {
    "sn": "0000000000000000",
    "mac": "11:22:33:44:55:66",
    "model": "Solo-B19T",
    "product": "SLO-B19",
    "hichain": None,
    "udid": "0000000000000000000000000000000000000000000000000000000000000000",
}

# the hard-coded key the pincode step uses, in case the UDID is keyed the same way
DIGEST_SECRET = bytes([
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
])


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

    # singles
    for k in common:
        for label, value in try_hashes(k, fa[k]):
            candidates[f"{label}"] = (value, None)

    # pairs (only combos that exist for both samples)
    for k1, k2 in itertools.permutations(common, 2):
        for sep in (b"", b"_", b"-", b":", b"|", b"\x00"):
            data_a = fa[k1] + sep + fa[k2]
            data_b = fb[k1] + sep + fb[k2]
            for label, value_a in try_hashes(f"{k1}+{sep!r}+{k2}", data_a):
                data_b2 = fb[k1] + sep + fb[k2]
                for _, value_b in try_hashes(f"{k1}+{sep!r}+{k2}", data_b2):
                    candidates.setdefault(label, (value_a, None))
                    if label in candidates:
                        candidates[label] = (value_a, value_b)
                    break

    hits = [k for k, (va, vb) in candidates.items()
            if vb is not None and va == A["udid"] and vb == B["udid"]]
    print(f"\n{len(candidates)} candidate scheme(s) evaluated")
    if hits:
        print("MATCH:", *hits, sep="\n  ")
    else:
        print("no scheme reproduces both samples")
        near = [k for k, (va, vb) in candidates.items()
                if vb is not None and (va == A["udid"] or vb == B["udid"])]
        if near:
            print("but these matched one sample only (coincidence, ignore):", near[:5])


if __name__ == "__main__":
    main()
