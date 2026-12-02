"""Pretty-print the config JSON embedded in a native HAP payload.

The bin starts with ``BE`` + bundleName + "config.json" + terminator, and the
actual config JSON sits right after that string table.  Both packages the watch
accepts and the ones it stalls on carry one, so this is where module-level
differences (deviceType, minAPIVersion, module type, pages) show up.
"""

import json
import sys

import hapinfo


def find_json(payload, window=65536):
    """Return the first JSON object that parses inside the header window."""
    head = payload[:window]
    start = head.find(b"{")
    while start >= 0:
        dec = json.JSONDecoder()
        try:
            obj, end = dec.raw_decode(head[start:].decode("utf-8", "replace"))
        except ValueError:
            start = head.find(b"{", start + 1)
            continue
        if isinstance(obj, dict) and ("app" in obj or "module" in obj):
            return obj, start, start + end
        start = head.find(b"{", start + 1)
    return None, -1, -1


def show(path):
    raw = open(path, "rb").read()
    payload, entry, _ = hapinfo.extract_payload(raw)
    print(f"=== {path}")
    print(f"  entry={entry} payload={len(payload)}")
    obj, start, end = find_json(payload)
    if obj is None:
        print("  no config JSON found in the header window")
        print()
        return
    print(f"  config.json at {start}..{end} ({end - start} B)")
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    if len(text) > 4000:
        text = text[:4000] + "\n  ... (truncated)"
    for line in text.splitlines():
        print("  " + line)
    print()


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        show(arg)
