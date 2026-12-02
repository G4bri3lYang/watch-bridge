#!/usr/bin/env python3
"""
Huawei Watch Fit 3 - READ-ONLY BLE probe.

Purpose: find out what the watch actually says before authentication, in
particular its security negotiation answer (the thing nobody has recorded yet).

Stage A (default) is completely passive in terms of device state:
    connect -> enable notify -> send LinkParams (0x01/0x01) -> print reply

Stage B (--stage b) additionally sends Security Negotiation (0x01/0x33).
    That tells the watch "here is what I support"; it does not bind, does not
    pair, does not write anything persistent. Still, it is a request, so it is
    opt-in.

NO pairing, NO bonding, NO key upload, NO file transfer. Nothing here writes
to the watch.

Protocol reference: Gadgetbridge (AGPL-3.0)
    devices/huawei/packets/DeviceConfig.java
    devices/huawei/HuaweiPacket.java   (frame layout, CRC)
    devices/huawei/HuaweiTLV.java      (tag + base-128 varint length + value)

Frame layout (Gadgetbridge HuaweiPacket.serializeUnsliced):
    5A | len:u16be | 00 | body | crc16:u16be
    body = serviceId:u8 | commandId:u8 | tlv
    len  = len(body) + 1
    crc  = CRC-16/XMODEM (poly 0x1021, init 0x0000) over everything before it

Usage:
    python probe.py --scan
    python probe.py --address AA:BB:CC:DD:EE:FF            # stage A
    python probe.py --address AA:BB:CC:DD:EE:FF --stage b  # + security negotiation
"""

import argparse
import asyncio
import os
import sys
import time
from datetime import datetime

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    from bleak import BleakClient, BleakScanner
except ImportError:
    print("bleak is not installed.  pip install bleak")
    raise SystemExit(1)


# ----------------------------------------------------------------------------
# constants
# ----------------------------------------------------------------------------

MAGIC = 0x5A

UUID_SERVICE_HUAWEI = "0000fe86-0000-1000-8000-00805f9b34fb"
UUID_CHAR_WRITE = "0000fe01-0000-1000-8000-00805f9b34fb"
UUID_CHAR_NOTIFY = "0000fe02-0000-1000-8000-00805f9b34fb"
UUID_SERVICE_SDP = "82ff3820-8411-400c-b85a-55bdb32cf060"

DEVICE_CONFIG = 0x01
LINK_PARAMS = 0x01
SECURITY_NEGOTIATION = 0x33


# ----------------------------------------------------------------------------
# CRC-16/XMODEM  (Gadgetbridge util/CheckSums.java getCRC16 with init 0x0000)
# ----------------------------------------------------------------------------

def crc16_xmodem(data: bytes, crc: int = 0x0000) -> int:
    for b in data:
        crc = ((crc >> 8) | (crc << 8)) & 0xFFFF
        crc ^= b & 0xFF
        crc ^= (crc & 0xFF) >> 4
        crc ^= (crc << 12) & 0xFFFF
        crc ^= ((crc & 0xFF) << 5) & 0xFFFF
    return crc & 0xFFFF


# ----------------------------------------------------------------------------
# TLV: tag:u8 | varint length | value
# varint is big-endian base-128, 7 bits payload per byte
# ----------------------------------------------------------------------------

def varint_encode(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    out = []
    while value:
        out.append(value & 0x7F)
        value >>= 7
    out.reverse()
    return bytes([b | 0x80 for b in out[:-1]] + [out[-1]])


def varint_decode(data: bytes, offset: int):
    """Exact port of VarInt.getVarIntValue. Returns (value, bytes_consumed)."""
    result = 0
    start = offset
    while True:
        b = data[offset]
        if offset > start:
            result <<= 7
        result += b & 0x7F
        if not (b & 0x80):
            break
        offset += 1
    return result, offset - start + 1


def tlv_build(items) -> bytes:
    out = bytearray()
    for tag, value in items:
        if value is None:
            value = b""
        elif isinstance(value, int):
            value = bytes([value])
        out.append(tag & 0xFF)
        out += varint_encode(len(value))
        out += value
    return bytes(out)


def tlv_parse(data: bytes):
    """Return list of (tag, value). Tolerates a trailing 0x00."""
    items = []
    i = 0
    n = len(data)
    while i < n:
        tag = data[i]
        i += 1
        if i >= n:
            if tag == 0:
                break
            items.append((tag, b"<truncated>"))
            break
        size, consumed = varint_decode(data, i)
        i += consumed
        if size < 0 or size > n - i:
            items.append((tag, b"<bad-length>"))
            break
        items.append((tag, data[i:i + size]))
        i += size
    return items


def hexs(b: bytes) -> str:
    return b.hex(" ").upper() if b else ""


def as_int(b: bytes) -> int:
    return int.from_bytes(b, "big") if b else 0


# ----------------------------------------------------------------------------
# frame build / assemble
# ----------------------------------------------------------------------------

def build_frame(service_id: int, command_id: int, tlv: bytes) -> bytes:
    body = bytes([service_id & 0xFF, command_id & 0xFF]) + tlv
    head = bytes([MAGIC]) + (len(body) + 1).to_bytes(2, "big") + b"\x00"
    without_crc = head + body
    return without_crc + crc16_xmodem(without_crc).to_bytes(2, "big")


class FrameAssembler:
    """Reassembles 0x5A frames out of a characteristic's notification stream."""

    def __init__(self, log):
        self.buf = bytearray()
        self.slice_buf = bytearray()
        self.log = log

    def feed(self, data: bytes):
        self.buf += data
        frames = []
        while True:
            # resync on magic
            while self.buf and self.buf[0] != MAGIC:
                self.buf.pop(0)
            if len(self.buf) < 3:
                break
            length = int.from_bytes(self.buf[1:3], "big")
            total = length + 5
            if total < 6 or total > 0x2000:
                # nonsense, drop one byte and resync
                self.buf.pop(0)
                continue
            if len(self.buf) < total:
                break
            raw = bytes(self.buf[:total])
            del self.buf[:total]
            frames.append(self._handle(raw))
        return [f for f in frames if f]

    def _handle(self, raw: bytes):
        body_and_hdr = raw[:-2]
        crc_got = int.from_bytes(raw[-2:], "big")
        crc_calc = crc16_xmodem(body_and_hdr)
        crc_ok = crc_got == crc_calc
        is_sliced = raw[3]
        if is_sliced in (1, 2, 3):
            flag = raw[4]
            content = raw[5:-2]
            self.log(f"  [slice] type={is_sliced} flag={flag} len={len(content)} crc={'ok' if crc_ok else 'BAD'}")
            self.slice_buf += content
            if is_sliced != 3:
                return None
            payload = bytes(self.slice_buf)
            self.slice_buf = bytearray()
        else:
            payload = raw[4:-2]
        return {
            "crc_ok": crc_ok,
            "sliced": is_sliced in (1, 2, 3),
            "raw": raw,
            "payload": payload,
        }


# ----------------------------------------------------------------------------
# field decoding for the two replies we care about
# ----------------------------------------------------------------------------

LINK_PARAM_NAMES = {
    0x01: "protocolVersion",
    0x02: "sliceSize",
    0x03: "mtu",
    0x04: "interval",
    0x05: "authInfo(byte0=?,byte1=authVersion,rest=serverNonce)",
    0x07: "deviceSupportType",
    0x08: "authAlgo",
    0x09: "bondState",
    0x0C: "encryptMethod",
}


def dump_link_params(tlv: bytes):
    print("\n  LinkParams reply, decoded:")
    items = tlv_parse(tlv)
    got = {}
    for tag, value in items:
        name = LINK_PARAM_NAMES.get(tag, "?")
        if tag in (0x02, 0x03, 0x04):
            shown = f"{as_int(value)}  (0x{as_int(value):X})"
        elif tag == 0x05:
            if len(value) >= 18:
                shown = (f"authVersion={value[1]}  "
                         f"serverNonce={hexs(value[2:18])}  head={hexs(value[:2])}")
            else:
                shown = hexs(value)
        elif len(value) == 1:
            shown = f"{value[0]}  (0x{value[0]:02X})"
        else:
            shown = hexs(value)
        got[tag] = value
        print(f"    0x{tag:02X}  {name:<52} = {shown}")

    print()
    if 0x07 in got and got[0x07]:
        dst = got[0x07][0]
        kind = {1: "HiChain (full)", 2: "HiChainLite", 3: "HiChain (full)",
                4: "HiChain3"}.get(dst, "not in HiChain family -> legacy digest auth")
        print(f"  deviceSupportType = {dst}  ->  {kind}")
    if 0x0C in got and got[0x0C]:
        em = got[0x0C][0]
        print(f"  encryptMethod     = {em}  ->  {'AES-GCM' if em == 1 else 'AES-CBC'}")
    if 0x09 in got and got[0x09]:
        print(f"  bondState         = {got[0x09][0]}   (0 = not bound to us)")
    return got


def dump_security_negotiation(tlv: bytes):
    print("\n  SecurityNegotiation reply, decoded:")
    items = tlv_parse(tlv)
    got = {}
    for tag, value in items:
        got[tag] = value
        print(f"    0x{tag:02X} = {hexs(value) if len(value) != 1 else value[0]}")

    print()
    # Port of 腕连's w0.N() / d.smali logic, which is what actually works on
    # shipping watches.  Note: Gadgetbridge reads tag 0x7F with getByte(), i.e.
    # only its first byte - on a 4-byte 0x000186A0 that yields 0.  The watch app
    # reads it as a 32-bit int (n.e(tag, default)), so we do the same.
    def tag_int(tag, default=-1):
        v = got.get(tag)
        if not v:
            return default
        return int.from_bytes(v, "big")

    auth_type = -1
    pw = -1
    if 0x01 in got and got[0x01]:
        if got[0x01][0] == 0x01:
            auth_type = 0x0186A0
        if got[0x01][0] == 0x04:
            pw = 4
    if 0x02 in got and got[0x02]:
        auth_type = got[0x02][0]
        if pw != -1:
            auth_type ^= pw
    if 0x7F in got:
        auth_type = tag_int(0x7F, auth_type)

    print(f"  computed authType = {auth_type}  (0x{auth_type & 0xFFFFFFFF:X})")
    if auth_type in (1, 2):
        print("  -> HiChain Lite branch.  NO PIN NEEDED.  key is derived from the watch MAC.")
    elif auth_type in (0x0186A0, 5, 6):
        print("  -> full HiChain branch.  PIN path.")
    else:
        print("  -> unknown / unsupported auth type")

    # Gadgetbridge's own reading of the same bytes, for cross-check
    gb = -1
    if 0x01 in got and got[0x01] and got[0x01][0] == 0x01:
        gb = 0x0186A0
    if 0x02 in got and got[0x02]:
        gb = got[0x02][0]
    if 0x7F in got and got[0x7F]:
        gb = got[0x7F][0]
    if gb != auth_type:
        print(f"  note: Gadgetbridge's getByte(0x7F) reading would give {gb}"
              f" - a known one-byte-vs-four-byte mismatch, ignore it.")
    return got


# ----------------------------------------------------------------------------
# main probe
# ----------------------------------------------------------------------------

class Probe:
    def __init__(self, address, stage, log_path):
        self.address = address
        self.stage = stage
        self.log_path = log_path
        self.assembler = FrameAssembler(self.log)
        self.replies = []
        self.event = asyncio.Event()

    def log(self, msg):
        print(msg)
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"{datetime.now().isoformat(timespec='milliseconds')} {msg}\n")
        except Exception:
            pass

    def on_notify(self, _char, data: bytearray):
        raw = bytes(data)
        self.log(f"  <- {len(raw):4d} B  {hexs(raw)}")
        for frame in self.assembler.feed(raw):
            self.replies.append(frame)
            self.event.set()

    async def run(self):
        # pre-flight: is this address even advertising right now?
        seen, candidates = await self._preflight()
        if not seen:
            print(f"\n!! {self.address} is NOT advertising.")
            if candidates:
                print("   Huawei-looking devices seen instead:")
                for addr, name, rssi in candidates:
                    print(f"     {addr}  rssi={rssi}  name={name or '-'}")
                print("   A random-address entry here can be your watch: Huawei watches")
                print("   use a resolvable private address while they stay bound to a phone.")
            print("\n   Checklist:")
            print("     1. watch screen ON (raise your wrist)")
            print("     2. phone Bluetooth OFF  (or unpair the watch in 运动健康)")
            print("     3. try again, or connect with the address printed above")
            return 4

        print(f"connecting to {self.address} ...")
        async with BleakClient(self.address, timeout=25.0) as client:
            print(f"connected: {client.is_connected}")

            # --- service map -------------------------------------------------
            print("\nGATT map:")
            have_notify = False
            have_write = False
            for service in client.services:
                print(f"  service {service.uuid}  {service.description or ''}")
                for ch in service.characteristics:
                    props = ",".join(ch.properties)
                    print(f"      char {ch.uuid}  [{props}]")
                    if ch.uuid.lower() == UUID_CHAR_NOTIFY:
                        have_notify = True
                    if ch.uuid.lower() == UUID_CHAR_WRITE:
                        have_write = True

            if not have_notify or not have_write:
                print("\n!! the Huawei 0xFE86 service is incomplete.")
                print("   WINDOWS CURATED GATT CACHE MAY BE STALE. Try:")
                print("   Settings > Bluetooth & devices > the watch > Remove device,")
                print("   then let it re-appear and run this probe again.")
                return 1

            # --- standard GATT reads (completely passive) -------------------
            await self._read_info(client)

            # --- notifications ----------------------------------------------
            await client.start_notify(UUID_CHAR_NOTIFY, self.on_notify)
            print("\nnotifications enabled on FE02")

            # --- stage A: LinkParams ----------------------------------------
            tlv = tlv_build([(0x01, None), (0x02, None), (0x03, None), (0x04, None)])
            frame = build_frame(DEVICE_CONFIG, LINK_PARAMS, tlv)
            self.log(f"\n  -> LinkParams  {len(frame)} B  {hexs(frame)}")
            await self._write(client, frame)

            link = await self._wait_for(DEVICE_CONFIG, LINK_PARAMS, timeout=8.0)
            if link is None:
                self.log("  !! no LinkParams reply within 8 s")
                return 2
            got = dump_link_params(self._body(link))

            # --- stage B: SecurityNegotiation -------------------------------
            if self.stage == "b":
                dst = got.get(0x07, b"\x00")[0] if got.get(0x07) else 0
                auth_mode = 4 if dst == 4 else 2
                encrypt_method = got.get(0x0C, b"\x00")[0] if got.get(0x0C) else 0
                identity = self._identity()
                print(f"\n  sending SecurityNegotiation with authMode={auth_mode}"
                      f" identity={identity[:16]}...")
                tlvs = [
                    (0x01, bytes([auth_mode])),
                    (0x02, bytes([0x01])),
                    (0x05, identity.encode("ascii")),
                    (0x03, bytes([0x01])),
                    (0x04, bytes([0x00])),
                ]
                if auth_mode == 0x04:
                    tlvs.append((0x06, None))
                    tlvs.append((0x07, _phone_model().encode("utf-8")))
                if encrypt_method == 1:
                    tlvs.append((0x0D, bytes([0x01])))
                frame = build_frame(DEVICE_CONFIG, SECURITY_NEGOTIATION, tlv_build(tlvs))
                self.log(f"  -> SecurityNegotiation  {len(frame)} B  {hexs(frame)}")
                await self._write(client, frame)

                sn = await self._wait_for(DEVICE_CONFIG, SECURITY_NEGOTIATION, timeout=8.0)
                if sn is None:
                    self.log("  !! no SecurityNegotiation reply within 8 s")
                    return 3
                dump_security_negotiation(self._body(sn))

            await client.stop_notify(UUID_CHAR_NOTIFY)
            print(f"\nfull transcript: {self.log_path}")
        return 0

    async def _write(self, client, frame: bytes):
        try:
            await client.write_gatt_char(UUID_CHAR_WRITE, frame, response=True)
        except Exception as e:
            self.log(f"     write-with-response failed ({e}), retrying without response")
            await client.write_gatt_char(UUID_CHAR_WRITE, frame, response=False)

    def _identity(self) -> str:
        """Stable 32-char hex identity, like Gadgetbridge's fake androidID."""
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe-identity.txt")
        if os.path.exists(path):
            with open(path, "r", encoding="ascii") as f:
                return f.read().strip()
        ident = os.urandom(16).hex()
        with open(path, "w", encoding="ascii") as f:
            f.write(ident)
        return ident

    async def _read_info(self, client):
        """Read the standard GATT strings. No writes, no state change."""
        wanted = [
            ("2A29", "manufacturer"),
            ("2A24", "model"),
            ("2A25", "serial"),
            ("2A26", "firmware"),
            ("2A27", "hardware"),
            ("2A28", "software"),
            ("2A00", "device name"),
            ("2A19", "battery %"),
        ]
        print("\nstandard GATT values:")
        any_ok = False
        for short, label in wanted:
            uuid = f"0000{short.lower()}-0000-1000-8000-00805f9b34fb"
            try:
                raw = await client.read_gatt_char(uuid)
            except Exception:
                continue
            any_ok = True
            if short == "2A19":
                shown = f"{raw[0]} %" if raw else "?"
            else:
                txt = raw.decode("utf-8", errors="replace").strip("\x00").strip()
                shown = f"{txt!r}   [{raw.hex(' ').upper()}]"
            print(f"  {label:<14} {shown}")
        if not any_ok:
            print("  (nothing readable before authentication)")

    async def _preflight(self, seconds=6.0):
        target = self.address.upper()
        print(f"pre-flight scan {seconds:.0f} s, looking for {target} ...")
        found = {}

        def cb(dev, adv):
            found[dev.address.upper()] = (dev, adv)

        try:
            async with BleakScanner(detection_callback=cb, scanning_mode="active"):
                await asyncio.sleep(seconds)
        except Exception as e:
            print(f"  scan failed: {e}")
            return True, []   # let the connect attempt produce the real error

        if target in found:
            dev, adv = found[target]
            print(f"  seen: rssi={adv.rssi} name={dev.name or adv.local_name or '-'} "
                  f"type={addr_kind(target)}")
            return True, []

        candidates = []
        for addr, (dev, adv) in found.items():
            uuids = [u.lower() for u in (adv.service_uuids or [])]
            mfr = list((adv.manufacturer_data or {}).keys())
            name = dev.name or adv.local_name or ""
            if (any(u.startswith("0000fe86") for u in uuids)
                    or HUAWEI_COMPANY_ID in mfr
                    or any(k in name.lower() for k in ("huawei", "watch", "fit"))):
                candidates.append((addr, name, adv.rssi))
        candidates.sort(key=lambda c: -(c[2] or -999))
        return False, candidates

    @staticmethod
    def _body(frame):
        payload = frame["payload"]
        return payload[2:] if len(payload) > 2 else b""

    async def _wait_for(self, service_id, command_id, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for i, frame in enumerate(self.replies):
                payload = frame["payload"]
                if len(payload) >= 2 and payload[0] == service_id and payload[1] == command_id:
                    self.replies.pop(i)
                    return frame
            self.event.clear()
            try:
                await asyncio.wait_for(self.event.wait(), timeout=min(0.5, max(0.05, deadline - time.monotonic())))
            except asyncio.TimeoutError:
                pass
        return None


HUAWEI_COMPANY_ID = 0x027D  # 637, Huawei Technologies


def _phone_model() -> str:
    """Stand-in for Android's Build.MODEL, which Huawei's app sends in tag 0x07."""
    try:
        import platform
        return platform.node()[:32] or "PC"
    except Exception:
        return "PC"


def addr_kind(addr: str) -> str:
    """Bluetooth address type from the first octet (LE address rules)."""
    try:
        first = int(addr.split(":")[0], 16)
    except Exception:
        return "?"
    if not (first & 0x01):
        return "public"
    kind = (first >> 6) & 0x03
    return {0b00: "random/non-resolvable",
            0b01: "random/resolvable(RPA)",
            0b11: "random/static"}.get(kind, "random/?")


async def scan(seconds: float, expect: str = None):
    """
    Live scan. Prints each newly seen address as it appears, so you can wake the
    watch and watch the terminal for the moment it starts advertising.
    Stops early if `expect` (one or more addresses, comma separated) shows up.
    """
    expect_set = {a.strip().upper() for a in (expect or "").split(",") if a.strip()}
    found = {}
    order = []
    hit = asyncio.Event()

    print(f"scanning {seconds:.0f} s (active){', waiting for ' + ', '.join(expect_set) if expect_set else ''}")
    print("wake the watch now; new devices are printed the moment they show up\n")
    print(f"{'time':>6}  {'address':<20} {'type':<24} {'rssi':>5}  name / extra")

    t0 = time.monotonic()

    def cb(dev, adv):
        addr = dev.address.upper()
        is_new = addr not in found
        prev = found.get(addr)
        if prev is None or (adv.rssi or -999) > (prev[1].rssi or -999):
            found[addr] = (dev, adv)
        if not is_new:
            return
        order.append(addr)
        name = dev.name or adv.local_name or ""
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        mfr = list((adv.manufacturer_data or {}).keys())
        extra = []
        if any(u.startswith("0000fe86") for u in uuids):
            extra.append("HAS 0xFE86 !")
        if any(u.startswith("82ff3820") for u in uuids):
            extra.append("HAS SDP 82FF3820 !")
        if HUAWEI_COMPANY_ID in mfr:
            extra.append("huawei company id !")
        if uuids:
            extra.append("svc=" + ",".join(uuids[:4]))
        if mfr:
            extra.append("mfr=" + ",".join(hex(m) for m in mfr))
        tag = "  <== TARGET" if addr in expect_set else ""
        print(f"{time.monotonic() - t0:6.1f}  {addr:<20} {addr_kind(addr):<24} "
              f"{adv.rssi or 0:>5}  {name or '-'}"
              f"{'  ' + ' '.join(extra) if extra else ''}{tag}")
        if addr in expect_set:
            hit.set()

    try:
        async with BleakScanner(detection_callback=cb, scanning_mode="active"):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                if hit.is_set():
                    break
                await asyncio.sleep(0.25)
    except Exception as e:
        print(f"\nscan failed: {e}")
        return 1

    print()
    if not order:
        print("NOTHING was seen at all.")
        print("  -> the Bluetooth adapter is off, or another program holds it.")
        return 2

    missing = expect_set - set(found)
    if expect_set and missing:
        print(f"target(s) never showed up: {', '.join(sorted(missing))}")
        print()
        print("Why this happens with a Huawei watch:")
        print("  * it is still CONNECTED to the phone -> a connected peripheral stops")
        print("    advertising, so no scanner can see it.  Turn phone Bluetooth OFF.")
        print("  * the screen is off -> many watches stop advertising.  Raise your wrist,")
        print("    or open the watch's 'pair with new phone' screen.")
        print("  * it is bonded to the phone and advertises under a RESOLVABLE PRIVATE")
        print("    ADDRESS, i.e. one of the random-looking rows above.  Only the bonded")
        print("    phone can resolve it; a PC sees an unusable random address.")
        print()
        print("If a random-address row above looks like it, try:")
        print("  python probe.py --address THAT_ADDRESS")
        print("and the GATT service map will tell us whether it is the watch.")
        return 3

    if expect_set:
        print(f"FOUND {', '.join(sorted(expect_set & set(found)))}")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--scan-time", type=float, default=20.0,
                    help="seconds to scan (default 20)")
    ap.add_argument("--expect", help="address(es) to wait for, comma separated")
    ap.add_argument("--address")
    ap.add_argument("--stage", choices=["a", "b"], default="a")
    args = ap.parse_args()

    if args.scan:
        raise SystemExit(asyncio.run(scan(args.scan_time, args.expect)))
    if not args.address:
        ap.print_help()
        raise SystemExit(1)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            f"probe-log-{stamp}.txt")
    probe = Probe(args.address, args.stage, log_path)
    try:
        raise SystemExit(asyncio.run(probe.run()))
    except KeyboardInterrupt:
        print("\ninterrupted")


if __name__ == "__main__":
    main()
