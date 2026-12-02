"""Work out the signing UDID of a watch.

The UDID is what a HarmonyOS debug profile whitelists. Two independent ways to
get it:

1. compute() derives it from data the watch already gives us:
       UDID = SHA256( serial_upper + bleMac_without_colons_upper )
   Verified bit-exactly on two different watches (Solo-B19S and Solo-B19T).
   Note it uses the *Bluetooth* address, which is not the same as the MAC the
   watch reports in ProductInfo - on both samples several bits differed.

2. from_file() reads it out of a profile (.p7b) or an already signed HAP, which
   is the value the signature was actually made against. Useful for checking
   that a package really is bound to this watch.
"""

import hashlib
import json
import sys


def compute(serial: str, ble_mac: str):
    """UDID from serial + Bluetooth address, or None when they are unusable."""
    if not serial or not ble_mac:
        return None
    sn = serial.strip().upper()
    mac = ble_mac.replace(":", "").replace("-", "").replace(" ", "").upper()
    if len(mac) != 12 or not sn:
        return None
    try:
        int(mac, 16)
    except ValueError:
        return None
    return hashlib.sha256((sn + mac).encode()).hexdigest().upper()


def extract_profile(raw: bytes):
    """Find the profile JSON inside a PKCS#7 blob (or a whole signed package)."""
    needle = b'"version-name"'
    at = raw.find(needle)
    while at >= 0:
        start = raw.rfind(b"{", 0, at)
        if start >= 0:
            try:
                obj, _ = json.JSONDecoder().raw_decode(
                    raw[start:start + 65536].decode("utf-8", "replace"))
            except ValueError:
                obj = None
            if isinstance(obj, dict) and ("bundle-info" in obj or "validity" in obj):
                return obj
        at = raw.find(needle, at + 1)
    return None


def from_file(path):
    with open(path, "rb") as f:
        raw = f.read()
    prof = extract_profile(raw)
    if not prof:
        return None
    info = prof.get("bundle-info") or {}
    debug = prof.get("debug-info") or {}
    validity = prof.get("validity") or {}
    return {
        "bundle_name": info.get("bundle-name"),
        "type": prof.get("type"),
        "issuer": prof.get("issuer"),
        "developer_id": info.get("developer-id"),
        "udids": debug.get("device-ids") or [],
        "device_id_type": debug.get("device-id-type"),
        "not_before": validity.get("not-before"),
        "not_after": validity.get("not-after"),
    }


def describe(path):
    prof = from_file(path)
    if not prof:
        return f"{path}: 没找到 profile（不是 p7b，或者不是调试 profile）"
    lines = [f"profile: {path}",
             f"  bundle-name : {prof['bundle_name']}",
             f"  type        : {prof['type']}   issuer: {prof['issuer']}"]
    udids = prof["udids"]
    if udids:
        lines.append(f"  UDID ({prof['device_id_type'] or '?'}) : {len(udids)} 个")
        for u in udids:
            lines.append(f"    {u}")
    else:
        lines.append("  UDID        : 这个 profile 没有设备白名单")
    return "\n".join(lines)


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(describe(arg))
