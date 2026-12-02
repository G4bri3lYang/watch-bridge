"""Dump the container layout of a native HAP payload (.bin).

Two things get compared between a package the watch installs and one it does not:
the header (a magic byte, then a length-prefixed JSON blob) and the 32-byte
trailer that the phone app checks for in k.g([B).
"""

import json
import struct
import sys

import hapinfo


def dump(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    bin_name = None
    try:
        payload, bin_name, _ = hapinfo.extract_payload(raw)
    except Exception:
        payload = raw
    if not payload[:2] == b"PK":
        pass

    print(f"=== {path}")
    print(f"  hap bytes      {len(raw)}")
    print(f"  inner entry    {bin_name}")
    print(f"  payload bytes  {len(payload)}")
    print(f"  head[0]        {payload[0]:#04x}")
    n = struct.unpack(">I", payload[1:5])[0]
    print(f"  head u32 @1    {n} ({n:#x})")
    ok = 0 < n <= 65536
    print(f"  json at 5      {'yes' if ok else 'NO (out of range)'}")
    if ok:
        blob = payload[5:5 + n]
        print(f"  json head      {blob[:80]!r}")
        try:
            cfg = json.loads(blob.decode("utf-8", "replace"))
            app = cfg.get("app", cfg)
            print(f"  json keys      {list(cfg.keys())}")
            print(f"  bundleName     {app.get('bundleName')}")
            print(f"  version        {app.get('versionName', app.get('version'))}")
            print(f"  module keys    {list(cfg.get('module', {}).keys())}")
        except Exception as exc:
            print(f"  json parse     FAILED: {exc}")
    print(f"  tail 32        {payload[-32:].hex(' ').upper()}")
    print(f"  tail 16        {payload[-16:].hex(' ').upper()}")
    print(f"  bundle regex   {hapinfo.bundle_name(payload)}")
    # a signed HAP usually carries a string block near the end
    for probe in (b"HAP Sig Block", b"PK\x03\x04", b"app.bin", b"module.json"):
        at = payload.rfind(probe)
        print(f"  contains {probe!r:<16} {at if at >= 0 else '-'}")
    print()


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        dump(arg)
