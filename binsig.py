"""Show the signer material at the end of a native HAP payload.

Both a package the watch installs and one it stalls on end with the same 32-byte
"hw signed app   1000" trailer, so the difference has to be inside the block:
which certificate chain signed it and whether that chain is Huawei-issued.
"""

import re
import sys

import hapinfo

RUN = re.compile(rb"[\x20-\x7e]{8,}")


def show(path):
    raw = open(path, "rb").read()
    payload, entry, _ = hapinfo.extract_payload(raw)
    tail_len = int.from_bytes(payload[-12:-8], "big")
    print(f"=== {path}")
    print(f"  payload={len(payload)} trailer_block_len={tail_len}")
    start = max(0, len(payload) - tail_len - 32)
    block = payload[start:]
    runs = [m.group().decode("ascii", "replace") for m in RUN.finditer(block)]
    keys = ("CN=", "O=", "OU=", "C=", "bundle", "issuer", "profile", "debug", "release")
    shown = 0
    for run in runs:
        if any(k.lower() in run.lower() for k in keys):
            print(f"    {run[:140]}")
            shown += 1
            if shown >= 25:
                break
    if not shown:
        print("    (no readable strings; block is packed)")
    print(f"  runs_total={len(runs)}")
    print()


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        show(arg)
