"""Extract and compare the signing profile embedded in a native HAP payload.

The profile is the JSON blob inside the signature block.  It carries the binding
that matters on upload: bundle-name, the device ids the signature is limited to,
its type (debug/release) and the validity window.
"""

import json
import sys

import hapinfo


def find_profile(payload):
    raw = payload
    needle = b'"version-name"'
    at = raw.find(needle)
    while at >= 0:
        start = raw.rfind(b"{", 0, at)
        if start >= 0:
            dec = json.JSONDecoder()
            try:
                obj, end = dec.raw_decode(raw[start:].decode("utf-8", "replace"))
            except ValueError:
                obj = None
            if isinstance(obj, dict) and ("bundle-info" in obj or "app-privilege" in obj
                                          or "validity" in obj):
                return obj, start
        at = raw.find(needle, at + 1)
    return None, -1


def show(path):
    raw = open(path, "rb").read()
    payload, entry, _ = hapinfo.extract_payload(raw)
    prof, at = find_profile(payload)
    print(f"=== {path}")
    if prof is None:
        print("  no readable profile")
        print()
        return
    keep = prof
    print(json.dumps(keep, indent=2, ensure_ascii=False)[:3000])
    print()


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        show(arg)
