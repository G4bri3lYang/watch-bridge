"""One-shot: pull the Bluetooth snoop log off a phone and analyse it.

Runs `adb bugreport`, digs the btsnoop file out of the zip, saves it under
captures/, then hands it to btsnoop.py.

    python pull_btsnoop.py                 # capture from the connected phone
    python pull_btsnoop.py bugreport.zip   # analyse an existing report

Phone side, before running: enable "Bluetooth HCI snoop log" in developer
options, restart Bluetooth, reproduce what you want to capture.
"""

import glob
import os
import subprocess
import sys
import zipfile

BASE = os.path.dirname(os.path.abspath(__file__))
OUTDIR = os.path.join(BASE, "captures")

ADB_CANDIDATES = [
    "adb",
    os.path.join(os.environ.get("LOCALAPPDATA", ""),
                 r"Microsoft\WinGet\Packages\Google.PlatformTools_Microsoft.Winget.Source_8wekyb3d8bbwe\platform-tools\adb.exe"),
]


def find_adb():
    for cand in ADB_CANDIDATES:
        try:
            subprocess.run([cand, "version"], capture_output=True, check=True)
            return cand
        except Exception:
            continue
    raise SystemExit("adb not found - install platform-tools first")


def capture(adb):
    print("adb devices:")
    out = subprocess.run([adb, "devices"], capture_output=True, text=True).stdout
    print(out)
    if "device" not in out.replace("List of devices attached", "").strip():
        raise SystemExit("no device authorised - plug the phone in and allow USB debugging")
    os.makedirs(OUTDIR, exist_ok=True)
    target = os.path.join(OUTDIR, "bugreport.zip")
    print("running adb bugreport (this takes a minute or two) ...")
    subprocess.run([adb, "bugreport", target], check=True)
    return target


def extract(report_zip):
    os.makedirs(OUTDIR, exist_ok=True)
    with zipfile.ZipFile(report_zip) as zf:
        # AOSP writes btsnoop_hci.log; ColorOS/OnePlus writes BT_HCI_<date>.cfa,
        # which is still a btsnoop file inside.
        names = [n for n in zf.namelist()
                 if "btsnoop_hci" in n.lower() or n.lower().endswith(".cfa")]
        if not names:
            raise SystemExit("no btsnoop_hci.log inside the report - was the snoop log enabled?")
        print("found in report:")
        for n in names:
            print("   ", n)
        name = max(names, key=lambda n: zf.getinfo(n).file_size)
        dest = os.path.join(OUTDIR, os.path.basename(name))
        with zf.open(name) as src, open(dest, "wb") as dst:
            dst.write(src.read())
    print(f"saved {dest} ({os.path.getsize(dest)} B)")
    return dest


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else None
    if arg:
        report = arg
    elif os.path.isdir(arg or "") :
        raise SystemExit("pass the bugreport zip path")
    else:
        existing = sorted(glob.glob(os.path.join(OUTDIR, "bugreport*.zip")))
        if arg is None and existing and "--reuse" in sys.argv:
            report = existing[-1]
            print(f"reusing {report}")
        else:
            report = capture(find_adb())
    log = extract(report)
    print("\n" + "=" * 70)
    subprocess.run([sys.executable, os.path.join(BASE, "btsnoop.py"), log])


if __name__ == "__main__":
    main()
