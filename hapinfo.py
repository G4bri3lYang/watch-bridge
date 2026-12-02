"""Inspect a HarmonyOS HAP the way the phone app does before an upload.

The phone does NOT send the .hap file itself to the watch.  k.e(Uri) reads the
file, k.f() decides whether the bytes are already a package, and k.c([B) unzips
the container looking for one of these entries (in this order):

    app.bin, entry/bin/app.bin, ets/app.bin, watchapp.bin, <anything>.bin

The bytes that get uploaded are the extracted .bin.  The FileInfo name is not
the file name either: k.b() builds "<bundleName>_INSTALL" (or "app_INSTALL" when
the bundle name cannot be read).

This module reproduces both steps on Windows so the tool sends what the phone
would have sent.
"""

import io
import json
import re
import zipfile

# order matters: it mirrors the phone's search order
BIN_ENTRIES = ("app.bin", "entry/bin/app.bin", "ets/app.bin", "watchapp.bin")

BUNDLE_RE = re.compile(rb'"bundleName"\s*:\s*"([^"]{1,128})"')


def extract_payload(raw):
    """Return (payload_bytes, entry_name, changed).

    If `raw` is a zip that holds a .bin, the bin is returned and `changed` is
    True (payload differs from the file on disk, exactly like the phone).
    Anything else is returned unchanged.
    """
    zip_name = _zip_bin_entry(raw)
    if zip_name is not None:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            payload = zf.read(zip_name)
        return payload, zip_name, True
    return raw, None, False


def _zip_bin_entry(raw):
    """Name of the .bin entry the phone would pick, or None."""
    if raw[:2] != b"PK":
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = [n for n in zf.namelist() if not n.endswith("/")]
    except (zipfile.BadZipFile, OSError):
        return None
    for wanted in BIN_ENTRIES:
        for n in names:
            if n == wanted or n.endswith("/" + wanted):
                return n
    for n in names:
        if n.lower().endswith(".bin"):
            return n
    return None


def bundle_name(payload):
    """Best-effort bundle name of an app.bin, or None.

    The bin starts with a small header and then one or more length-prefixed
    UTF-8 blobs; the config JSON (with bundleName) is among them, so a bounded
    text search finds it without reimplementing the container format.
    """
    head = payload[:8192]
    m = BUNDLE_RE.search(head)
    if m:
        return m.group(1).decode("utf-8", "replace")
    # some builds put the JSON after the code section
    m = BUNDLE_RE.search(payload)
    if m:
        return m.group(1).decode("utf-8", "replace")
    return None


def _json_at(payload, limit=4096):
    """Parse the config JSON straight out of the header, when it is readable."""
    try:
        n = int.from_bytes(payload[1:5], "big")
    except Exception:
        return None
    if 0 < n <= limit and 5 + n <= len(payload):
        try:
            return json.loads(payload[5:5 + n].decode("utf-8", "replace"))
        except Exception:
            return None
    return None


def file_info_name(payload):
    """The string the phone puts in FileInfo tag 0x01."""
    name = bundle_name(payload)
    return f"{name}_INSTALL" if name else "app_INSTALL"


def describe(path):
    raw = open(path, "rb").read()
    payload, entry, changed = extract_payload(raw)
    cfg = _json_at(payload)
    bundle = bundle_name(payload)
    if not bundle and isinstance(cfg, dict):
        app = cfg.get("app") if isinstance(cfg.get("app"), dict) else cfg
        bundle = app.get("bundleName") if isinstance(app, dict) else None
    return {
        "file": path,
        "file_size": len(raw),
        "entry": entry,
        "payload_size": len(payload),
        "payload_changed": changed,
        "bundle_name": bundle,
        "info_name": (f"{bundle}_INSTALL" if bundle else "app_INSTALL"),
        "config": cfg,
    }


if __name__ == "__main__":
    import sys

    for arg in sys.argv[1:]:
        info = describe(arg)
        print(json.dumps(info, ensure_ascii=False, indent=2))
