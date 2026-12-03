#!/usr/bin/env python3
"""
Huawei Watch Fit 3 - full protocol pairing over BLE.

Walks the exact chain that 运动健康 / 腕连手表助手 use, but from the PC:

    1. LinkParams            get authVersion / deviceSupportType / serverNonce
    2. SecurityNegotiation   announce authMode=4 (HiChain3)
    3. PinCode   0x2C        get the pincode (encrypted with a constant, decrypted here)
    4. HiChain op=0x01       auth   -> authToken
    5. HiChain op=0x02       bind   -> secretKey

The result (secretKey) is what encrypts every later TLV with AES-GCM, and it is
what the 0x28 file-upload path needs.  It is written to watch-key.txt.

CAUTION: step 5 asks the watch to accept this PC as a paired device.  If the
watch already belongs to a phone, this may replace that binding.

Protocol reference: Gadgetbridge (AGPL-3.0)
    service/devices/huawei/requests/GetHiChainRequest.java
    service/devices/huawei/requests/GetPincodeRequest.java
    devices/huawei/packets/DeviceConfig.java  (PinCode 0x2C, HiChain 0x28)
    util/CryptoUtils.java                     (HKDF, HMAC, AES-GCM)

Usage:
    python pair.py --address AA:BB:CC:DD:EE:FF
    python pair.py --address AA:BB:CC:DD:EE:FF --stop-after pin
"""

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from probe import (  # noqa: E402
    BleakClient,
    UUID_CHAR_WRITE,
    UUID_CHAR_NOTIFY,
    DEVICE_CONFIG,
    build_frame,
    tlv_build,
    tlv_parse,
    hexs,
)

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

import hapinfo  # noqa: E402


# ---------------------------------------------------------------------------
# protocol constants
# ---------------------------------------------------------------------------

PINCODE = 0x2C
HICHAIN = 0x28

# HuaweiConstants
GROUP_ID = "7B0BC0CBCE474F6C238D9661C63400B797B166EA7849B3A370FC73A9A236E989"
APP_ID = "com.huawei.health"
PKG_NAME = "com.huawei.devicegroupmanage"
GROUP_NAME = "health_group_name"

# HuaweiCrypto.DIGEST_SECRET_v1 (used when authVersion == 1)
DIGEST_SECRET_V1 = bytes([
    0x70, 0xFB, 0x6C, 0x24, 0x03, 0x5F, 0xDB, 0x55,
    0x2F, 0x38, 0x89, 0x8A, 0xEE, 0xDE, 0x3F, 0x69,
])

INFO_SESSION_KEY = b"hichain_iso_session_key"
INFO_RETURN_KEY = b"hichain_return_key"
AAD_EXCHANGE = b"hichain_iso_exchange"
AAD_RESULT = b"hichain_iso_result"


# ---------------------------------------------------------------------------
# crypto primitives (CryptoUtils.java)
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """Exact port of CryptoUtils.hkdfSha256 (standard HKDF-SHA256)."""
    prk = hmac_sha256(salt, ikm)          # note: salt is the HMAC *key*
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def aes_gcm_encrypt(data: bytes, key: bytes, iv: bytes, aad: bytes) -> bytes:
    return AESGCM(key).encrypt(iv, data, aad)


def aes_gcm_decrypt(data: bytes, key: bytes, iv: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(iv, data, aad)


def aes_cbc_decrypt_pkcs5(data: bytes, key: bytes, iv: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(data) + dec.finalize()
    if not padded:
        raise ValueError("empty")
    pad = padded[-1]
    if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS5 padding")
    return padded[:-pad]


# ---------------------------------------------------------------------------
# HiChain JSON envelope (DeviceConfig.HiChain.Request)
# ---------------------------------------------------------------------------

class HiChainMessage:
    def __init__(self, operation_code, request_id, self_auth_id):
        self.operation_code = operation_code
        self.request_id = request_id
        self.self_auth_id = self_auth_id

    def build(self, step, payload_fields, extra_value=None):
        message_id = step
        if self.operation_code == 0x02:
            message_id |= 0x10

        payload = {
            "version": {"minVersion": "1.0.0", "currentVersion": "2.0.16"},
        }
        payload.update(payload_fields)

        value = {
            "authForm": 0x00,
            "payload": payload,
            "groupAndModuleVersion": "2.0.1",
            "message": message_id,
        }
        if self.operation_code == 0x01:
            peer = self.self_auth_id.decode("utf-8")
            value.update({
                "requestId": str(self.request_id),
                "groupId": GROUP_ID,
                "groupName": GROUP_NAME,
                "groupOp": 2,
                "groupType": 256,
                "peerDeviceId": peer,
                "connDeviceId": peer,
                "appId": APP_ID,
                "ownerName": "",
            })
        if extra_value:
            value.update(extra_value)

        tlv = tlv_build([
            (0x01, json.dumps(value, separators=(",", ":")).encode("utf-8")),
            (0x02, bytes([self.operation_code])),
            (0x03, self.request_id.to_bytes(8, "big")),
        ])
        return build_frame(DEVICE_CONFIG, HICHAIN, tlv)


# ---------------------------------------------------------------------------
# pairer
# ---------------------------------------------------------------------------

class Pairer:
    def __init__(self, address, stop_after, log_path, reconnect=False,
                 install_path=None, rfcomm=False, info_name=None, list_apps=False,
                 download=None, days=7):
        self.address = address
        self.stop_after = stop_after
        self.reconnect = reconnect
        self.install_path = install_path
        self.info_name = info_name
        self.list_apps = list_apps
        self.download = download
        self.days = days
        self.rfcomm = rfcomm
        self.link = None
        self.log_path = log_path
        self.assembler = None
        self.replies = []
        self.event = None
        self.identity = self._load_identity()
        self.auth_version = 1
        self.device_support_type = 0
        self.server_nonce = None
        self.slice_size = 242
        self.pin_blob = None
        self.chunk = None
        self.secret = None
        self.has_diff_account_opt = False
        self.install_refused = False
        self.info = {}
        self.apps = []
        self.alarms = []
        self.watchfaces = []
        self.on_progress = None
        self.download_dir = None
        self.last_files = []
        # 0x1A account handshake is off by default: verified on hardware that
        # connecting, reading and installing all work without it, so the tool
        # needs no Huawei account at all. --with-account re-enables it.
        self.skip_account = True

    # -- plumbing ----------------------------------------------------------

    def log(self, msg):
        print(msg)
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"{datetime.now().isoformat(timespec='milliseconds')} {msg}\n")
        except Exception:
            pass

    def _progress(self, frac):
        """Report a 0..1 fraction to whoever is driving us (the GUI)."""
        cb = getattr(self, "on_progress", None)
        if cb:
            try:
                cb(max(0.0, min(1.0, float(frac))))
            except Exception:
                pass

    def _outdir(self):
        """Where downloaded files land - overridable by the caller."""
        d = self.download_dir or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "downloads")
        os.makedirs(d, exist_ok=True)
        return d

    def _load_identity(self) -> bytes:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe-identity.txt")
        if os.path.exists(path):
            with open(path, "r", encoding="ascii") as f:
                return f.read().strip().encode("ascii")
        ident = secrets.token_hex(16)
        with open(path, "w", encoding="ascii") as f:
            f.write(ident)
        return ident.encode("ascii")

    def on_notify(self, _char, data: bytearray):
        from probe import FrameAssembler
        raw = bytes(data)
        self.log(f"  <- {len(raw):4d} B  {hexs(raw)}")
        for frame in self.assembler.feed(raw):
            self.replies.append(frame)
            if self.event:
                self.event.set()

    async def _send(self, client, frame: bytes, label: str):
        shown = hexs(frame) if len(frame) <= 200 else hexs(frame[:64]) + f" ... ({len(frame)} B)"
        self.log(f"  -> {label}  {len(frame)} B  {shown}")
        # Windows rejects a single GATT write bigger than MTU-3, so a large frame
        # has to go out in several writes. The watch reassembles by the 0x5A
        # length field (Gadgetbridge HuaweiPacket.parseData does the same thing
        # with its partialPacket buffer), so this is safe.
        chunk = self.chunk or 20
        if len(frame) <= chunk:
            await self.link.write(frame)
            return
        n = (len(frame) + chunk - 1) // chunk
        self.log(f"     fragmenting into {n} writes of <= {chunk} B")
        for i in range(0, len(frame), chunk):
            await self.link.write(frame[i:i + chunk])
            await asyncio.sleep(0.005)

    async def _wait(self, service_id, command_id, timeout=15.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for i, frame in enumerate(self.replies):
                p = frame["payload"]
                if len(p) >= 2 and p[0] == service_id and p[1] == command_id:
                    self.replies.pop(i)
                    return frame
            self.event.clear()
            try:
                await asyncio.wait_for(
                    self.event.wait(), timeout=min(0.4, max(0.05, deadline - time.monotonic())))
            except asyncio.TimeoutError:
                pass
        return None

    @staticmethod
    def _body(frame):
        p = frame["payload"]
        return p[2:]

    def _make_link(self):
        import transport
        if self.rfcomm:
            svcs = transport.find_services(log=self.log)
            if not svcs:
                self.log("!! no RFCOMM service found.")
                self.log("   The watch must be discoverable the first time (pairing screen);")
                self.log("   after one classic bond Windows can page it whenever it is on.")
                raise SystemExit(9)
            s = svcs[0]
            self.log(f"RFCOMM service on {s['name']!r} {s['address']} -> port {s['service']}")
            link = transport.RfcommTransport(s["id"], s["host"], s["service"], log=self.log)
        else:
            self.log(f"BLE connect {self.address} ...")
            link = transport.BleTransport(self.address, log=self.log)
        link.on_data(self.on_data)
        return link

    def on_data(self, raw: bytes):
        self.log(f"  <- {len(raw):4d} B  {hexs(raw)}")
        for frame in self.assembler.feed(raw):
            self.replies.append(frame)
            if self.event:
                self.event.set()

    # -- steps -------------------------------------------------------------

    async def run(self):
        from probe import FrameAssembler
        self.assembler = FrameAssembler(lambda m: None)
        self.event = asyncio.Event()

        link = self._make_link()
        async with link as self.link:
            self.chunk = max(20, self.link.mtu - 3)
            self.log(f"MTU={self.link.mtu} -> write chunk {self.chunk} B")
            client = None      # everything below goes through self.link

            if not await self.step_link_params(client):
                return 2
            if not await self.step_security_negotiation(client):
                return 3

            if self.reconnect:
                # Reconnect path: no pincode, no auth phase, no pairing dialog on
                # the watch. This is Gadgetbridge's firstConnection == false.
                key_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                        "watch-key.txt")
                with open(key_path, "r", encoding="ascii") as f:
                    self.auth_token = bytes.fromhex(f.read().strip())
                self.log(f"\n  reconnect with stored key {self.auth_token.hex().upper()}")
                secret = await self.step_hichain(
                    client, lambda req_id: self.operation_bind(req_id, self.auth_token), "bind")
                if secret is None:
                    self.log("  !! reconnect bind failed - the stored key was rejected.")
                    self.log("     run without --reconnect to pair again from scratch.")
                    return 7
                self.log(f"\n  sessionKey (this connection only) = {secret.hex().upper()}")
                sess_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "watch-session-key.txt")
                with open(sess_path, "w", encoding="ascii") as f:
                    f.write(secret.hex().upper() + "\n")
                self.secret = secret
                await self.step_caps(client)
                if not self.skip_account:
                    await self.step_account(client)
                await self.step_agreements(client)
                await self.step_session_init(client)
                if self.download:
                    if self.download == "all2c":
                        await self.step_probe_2c(client, self.days)
                    elif self.download == "gps":
                        await self.step_download_gps(client, self.days)
                    elif self.download == "health":
                        for kind in ("sleepstate", "sleepdata", "rri"):
                            await self.step_download_2c(client, kind, self.days)
                    elif self.download in self.DL2C:
                        await self.step_download_2c(client, self.download, self.days)
                    else:
                        await self.step_file_download(client, self.download, self.days)
                    return 0
                if self.stop_after in ("services", "sweep"):
                    if self.stop_after == "services":
                        await self.step_supported_services(client)
                    else:
                        await self.step_read_sweep(client)
                    return 0
                await self.step_verify(client)
                if self.install_path:
                    # snapshot the app list first: if a previous attempt left a
                    # half registered entry, that is what makes an upgrade hang
                    await self.step_app_list(client)
                    ok = await self.step_install(client, self.install_path)
                    await self.step_app_list(client)
                    return 0 if ok else (9 if self.install_refused else 8)
                if self.list_apps:
                    await self.step_app_list(client)
                return 0

            if not await self.step_pincode(client):
                return 4
            if self.stop_after == "pin":
                self.log("\n--stop-after pin: stopping before any authentication.")
                return 0

            auth_token = await self.step_hichain(client, self.operation_auth, "auth")
            if auth_token is None:
                return 5
            self.log(f"\n  authToken (LONG-TERM KEY) = {auth_token.hex().upper()}")

            # The authToken from step 3 of the auth phase is what the watch keeps
            # as the pairing key. The bind phase then derives a fresh per-session
            # key from it. Storing the session key instead is what made the first
            # reconnect attempt fail - verified empirically.
            key_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "watch-key.txt")
            with open(key_path, "w", encoding="ascii") as f:
                f.write(auth_token.hex().upper() + "\n")
            self.log(f"  long-term key saved to {key_path}")

            secret = await self.step_hichain(
                client, lambda req_id: self.operation_bind(req_id, auth_token), "bind")
            if secret is None:
                return 6

            self.log(f"\n  sessionKey (this connection only) = {secret.hex().upper()}")
            sess_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "watch-session-key.txt")
            with open(sess_path, "w", encoding="ascii") as f:
                f.write(secret.hex().upper() + "\n")
            self.log("\nPAIRING COMPLETE.")
            self.secret = secret
            await self.step_caps(client)
            if not self.skip_account:
                await self.step_account(client)
            await self.step_agreements(client)
            await self.step_session_init(client)
            if self.download:
                if self.download in self.DL2C:
                    await self.step_download_2c(client, self.download, self.days)
                else:
                    await self.step_file_download(client, self.download, self.days)
                return 0
            if self.stop_after in ("services", "sweep"):
                if self.stop_after == "services":
                    await self.step_supported_services(client)
                else:
                    await self.step_read_sweep(client)
                return 0
            await self.step_verify(client)
            if self.install_path:
                await self.step_app_list(client)
                ok = await self.step_install(client, self.install_path)
                await self.step_app_list(client)
                return 0 if ok else (9 if self.install_refused else 8)
            if self.list_apps:
                await self.step_app_list(client)
            return 0

    def _encrypt_inner(self, inner_tlv: bytes) -> bytes:
        """Wrap a plaintext TLV in the 0x7C/0x7D/0x7E envelope."""
        iv = secrets.token_bytes(16)          # deviceSupportType == 4 -> random IV
        ct = aes_gcm_encrypt(inner_tlv, self.secret, iv, None)
        return tlv_build([(0x7C, b"\x01"), (0x7D, iv), (0x7E, ct)])

    # -- post-auth housekeeping ------------------------------------------

    async def step_agreements(self, client):
        """0x01/0x30 AcceptAgreement - the phone app sends this at init.

        The watch may refuse to install third party apps until the software
        update / device information / user licence statements are accepted, so
        we send them before the upload.
        """
        self.log("\n=== accept agreements (0x01/0x30) ===")
        ts = str(int(time.time() * 1000))
        names = [
            "software_update_service_statement",
            "device_information_management",
            "user_license_agreement",
        ]
        body = b""
        for name in names:
            statement = tlv_build([
                (0x03, name.encode("ascii")),
                (0x04, b"\x01"),
                (0x05, b"20230508-20230508-0-0"),
                (0x06, ts.encode("ascii")),
            ])
            body += tlv_build([(0x82, statement)])
        outer = tlv_build([(0x81, body)])
        await self._send(client, build_frame(0x01, 0x30, self._encrypt_inner(outer)),
                         "AcceptAgreement")
        reply = await self._wait(0x01, 0x30, 10.0)
        self.log("  agreements: " + ("replied" if reply else "no reply (often silent)"))

    async def step_supported_services(self, client):
        """0x01/0x02 SupportedServices - ask the watch which command families it speaks.

        The peer advertises what it can handle and the watch answers with its own
        list (tag 0x02).  This is the cheapest way to find out what a given
        firmware actually exposes before writing any new command.
        """
        self.log("\n=== supported services (0x01/0x02) ===")
        mine = bytes([
            0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
            0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1A, 0x1B, 0x1D, 0x20, 0x22, 0x23, 0x24, 0x25, 0x26,
            0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x30, 0x32, 0x33, 0x34, 0x35,
        ])
        await self._send(client, build_frame(0x01, 0x02, tlv_build([(0x01, mine)])),
                         "SupportedServices")
        reply = await self._wait(0x01, 0x02, 10.0)
        if reply is None:
            self.log("  !! no reply - the watch may want the account/agreement first")
            return None
        items = dict(tlv_parse(self._decrypt_body(self._body(reply))))
        theirs = items.get(0x02, b"")
        self.log(f"  watch supports {len(theirs)} service(s): "
                 + " ".join(f"{b:02X}" for b in theirs))
        return theirs

    async def step_read_sweep(self, client):
        """Ask the watch for every read-only block we know about.

        Each probe is sent on its own and given a few seconds; what matters here
        is *which* services answer at all, not the payloads.  The specs live in
        probe_spec.py so they can be corrected without touching this file.
        """
        import probe_spec

        self.log("\n=== read sweep ===")
        rows = []
        for spec in probe_spec.PROBES:
            name = spec["name"]
            sid, cmd = spec["sid"], spec["cmd"]
            hexs_ = spec.get("payload_hex")
            if hexs_ is None:
                rows.append((name, f"{sid:02X}/{cmd:02X}", "skipped (payload unknown)"))
                self.log(f"  {name:<26} {sid:02X}/{cmd:02X} skipped: {spec.get('note', '')}")
                continue
            payload = bytes.fromhex(hexs_)
            body = self._encrypt_inner(payload) if spec.get("encrypted", True) else payload
            try:
                await self._send(client, build_frame(sid, cmd, body), f"probe:{name}")
            except Exception as exc:
                rows.append((name, f"{sid:02X}/{cmd:02X}", f"send failed: {exc}"))
                self.log(f"  {name:<26} {sid:02X}/{cmd:02X} send failed: {exc}")
                continue

            frame = await self._wait(sid, cmd, 4.0)
            if frame is None:
                rows.append((name, f"{sid:02X}/{cmd:02X}", "no reply"))
                self.log(f"  {name:<26} {sid:02X}/{cmd:02X} no reply")
                continue

            try:
                plain = self._decrypt_body(self._body(frame))
                items = dict(tlv_parse(plain))
                detail = ", ".join(
                    f"0x{k:02X}={v.hex(' ').upper()[:48] if v else '-'}"
                    for k, v in list(items.items())[:6])
                status = frame["payload"][1]
                rows.append((name, f"{sid:02X}/{cmd:02X}",
                             f"reply {status:02X} {len(plain)}B  {detail}"))
                self.log(f"  {name:<26} {sid:02X}/{cmd:02X} reply "
                         f"{status:02X} {len(plain)}B  {detail}")
            except Exception as exc:
                rows.append((name, f"{sid:02X}/{cmd:02X}", f"reply, undecodable: {exc}"))
                self.log(f"  {name:<26} {sid:02X}/{cmd:02X} reply, undecodable: {exc}")

        ok = sum(1 for r in rows if r[2].startswith("reply"))
        self.log(f"\n  summary: {ok}/{len(rows)} probes answered")
        return rows

    # -- 0x0A file download ------------------------------------------------

    async def _dl_request(self, client, cmd, payload, label):
        body = self._encrypt_inner(payload)
        await self._send(client, build_frame(0x0A, cmd, body), label)
        frame = await self._wait(0x0A, cmd, 15.0)
        if frame is None:
            return None
        return dict(tlv_parse(self._decrypt_body(self._body(frame))))

    def _block(self, frame):
        """Split one 0x0A/0x05 block into (number, data)."""
        plain = self._decrypt_body(self._body(frame))
        if not plain:
            return None, b""
        return plain[0], plain[1:]

    async def step_file_download(self, client, kind="sleep", days=7, max_files=6):
        """0x0A download: init (list files) -> params -> info -> blocks -> complete."""
        now = int(time.time())
        if kind == "sleep0a":
            ftype = 0x01
            init = tlv_build([
                (0x02, b"\x01"),
                (0x83, tlv_build([
                    (0x04, (now - days * 86400).to_bytes(4, "big")),
                    (0x05, now.to_bytes(4, "big")),
                ])),
            ])
        elif kind == "rri0a":
            ftype = 0x04
            init = tlv_build([
                (0x02, b"\x04"),
                (0x8F, tlv_build([
                    (0x10, (now - days * 86400).to_bytes(4, "big")),
                    (0x11, now.to_bytes(4, "big")),
                ])),
            ])
        else:
            ftype = 0x00
            init = b""

        self.log(f"\n=== file download ({kind}, {days} d) ===")
        items = await self._dl_request(client, 0x01, init, "0A/01 list")
        if items is None:
            self.log("  !! the watch did not answer the file list request")
            return False
        if 0x7F in items:
            code = int.from_bytes(items[0x7F], "big")
            self.log(f"  !! list rejected, code {code}")
            if code != 100000:
                return False
        blob = items.get(0x01) or items.get(0x0D)
        if not blob:
            self.log(f"  reply tags: {[f'{k:02X}' for k in items]}")
            return False
        names = [n for n in blob.decode("utf-8", "replace").split(";") if n]
        self.log(f"  {len(names)} file(s): {', '.join(names[:8])}")

        par = await self._dl_request(
            client, 0x02, tlv_build([(0x06, bytes([ftype]))]) if ftype else b"", "0A/02 params")
        block_size = 1024
        if par:
            self.log("  params: " + ", ".join(
                f"0x{k:02X}={v.hex(' ').upper()}" for k, v in par.items()))
            block_size = int.from_bytes(par.get(0x04, b"\x04\x00"), "big") or 1024

        outdir = self._outdir()
        got_any = False
        for name in names[:max_files]:
            info = await self._dl_request(
                client, 0x03, tlv_build([(0x01, name.encode())]), f"0A/03 info {name}")
            if not info or 0x02 not in info:
                self.log(f"  {name}: no file info")
                continue
            total = int.from_bytes(info[0x02], "big")
            self.log(f"  {name}: {total} B  (block {block_size})")
            data = bytearray()
            guard = 0
            while len(data) < total and guard < 500:
                guard += 1
                want = min(block_size, total - len(data))
                req = tlv_build([
                    (0x01, name.encode()),
                    (0x02, len(data).to_bytes(4, "big")),
                    (0x03, want.to_bytes(4, "big")),
                ])
                ack = await self._dl_request(client, 0x04, req, f"0A/04 block @{len(data)}")
                if ack is None:
                    self.log(f"  !! no block ack at {len(data)}")
                    break
                code = int.from_bytes(ack.get(0x7F, b"\x00"), "big")
                if code and code != 100000:
                    self.log(f"  !! block rejected at {len(data)}, code {code}")
                    break
                # the data itself arrives as one or more 0x0A/0x05 blocks
                chunk = bytearray()
                while len(chunk) < want:
                    frame = await self._wait(0x0A, 0x05, 6.0)
                    if frame is None:
                        break
                    num, piece = self._block(frame)
                    if not piece:
                        self.log(f"  (empty block {num!r})")
                        continue
                    chunk += piece
                if not chunk:
                    self.log(f"  !! no data at {len(data)}")
                    break
                data += chunk
                self._progress(len(data) / total)
                if len(data) % (block_size * 4) < block_size:
                    self.log(f"    {len(data)}/{total} B")
            path = os.path.join(outdir, name.replace("/", "_"))
            with open(path, "wb") as fh:
                fh.write(data)
            self.last_files.append(path)
            await self._dl_request(client, 0x06, tlv_build([(0x06, b"\x01")]), "0A/06 done")
            self.log(f"  saved {len(data)} B -> {path}")
            got_any = got_any or len(data) > 0
        return got_any

    # -- 0x2C health file download ----------------------------------------

    DL2C = {"sleepstate": 0x0E, "sleepdata": 0x0F, "rri": 0x10, "gps": 0x11,
            "pdr": 0x12, "seq": 0x16, "ecg": 0x18}

    # the phone supplies a fixed target name; the watch rejects an empty one
    DL2C_NAME = {"sleepstate": "sleep_state.bin", "sleepdata": "sleep_data.bin",
                 "rri": "rrisqi_data.bin", "ecg": "ecg_analysis_data.bin",
                 "seq": "sequence_data"}

    async def _dl2c(self, client, cmd, payload, label, timeout=20.0):
        await self._send(client, build_frame(0x2C, cmd, self._encrypt_inner(payload)), label)
        frame = await self._wait(0x2C, cmd, timeout)
        if frame is None:
            return None
        return dict(tlv_parse(self._decrypt_body(self._body(frame))))

    async def step_probe_2c(self, client, days=30):
        """Ask every health file type for its size without downloading it."""
        now = int(time.time())
        self.log(f"\n=== 0x2C availability probe ({days} d) ===")
        for kind in ("sleepstate", "sleepdata", "rri", "ecg", "seq"):
            file_id = self.DL2C[kind]
            name = self.DL2C_NAME[kind]
            init = tlv_build([
                (0x01, name.encode()),
                (0x02, bytes([file_id])),
                (0x05, (now - days * 86400).to_bytes(4, "big")),
                (0x06, now.to_bytes(4, "big")),
            ])
            resp = await self._dl2c(client, 0x01, init, f"2C/01 {kind}")
            if resp is None:
                self.log(f"  {kind:<12} no reply")
                continue
            code = int.from_bytes(resp.get(0x7F, b"\x00\x01\x86\xa0"), "big")
            size = int.from_bytes(resp.get(0x04, b"\x00\x00\x00\x00"), "big")
            extra = "" if code == 100000 else f" code={code}"
            self.log(f"  {kind:<12} {size} B{extra}")
        return True

    async def step_download_2c(self, client, kind, days=7, name=None, file_id=None,
                               t1=None, t2=None, out_name=None):
        """0x2C: sleep / RRI / GPS health files. Health data lives here, not in 0x0A."""
        if file_id is None:
            file_id = self.DL2C[kind]
        name = name or self.DL2C_NAME.get(kind)
        if not name:
            self.log(f"  {kind} needs a workout id first - not wired yet")
            return False
        now = int(time.time())
        t1 = now - days * 86400 if t1 is None else t1
        t2 = now if t2 is None else t2
        self.log(f"\n=== 0x2C download ({kind} = {file_id:02X}, {days} d) ===")
        resp = None
        size = 0
        # epoch seconds: gadgetbridge keeps these in an int, so ms cannot fit
        init = tlv_build([
            (0x01, name.encode()),
            (0x02, bytes([file_id])),
            (0x05, t1.to_bytes(4, "big")),
            (0x06, t2.to_bytes(4, "big")),
        ])
        resp = await self._dl2c(client, 0x01, init, "2C/01 init")
        if resp is None:
            self.log("  no reply to the init")
            return False
        self.log("  init: " + ", ".join(f"0x{k:02X}={v.hex(' ').upper()[:40]}"
                                        for k, v in resp.items()))
        code = int.from_bytes(resp.get(0x7F, b"\x00\x01\x86\xa0"), "big")
        size = int.from_bytes(resp.get(0x04, b"\x00\x00\x00\x00"), "big")
        if not size or code != 100000:
            self.log(f"  nothing to download in that range (size={size} code={code})")
            return False

        info = await self._dl2c(client, 0x03, tlv_build([
            (0x01, bytes([file_id])), (0x02, None), (0x03, None), (0x04, None), (0x05, None),
        ]), "2C/03 info")
        burst = 4096
        maxblock = 4096
        noenc = False
        if info:
            self.log("  info: " + ", ".join(f"0x{k:02X}={v.hex(' ').upper()}"
                                            for k, v in info.items()))
            burst = int.from_bytes(info.get(0x03, b"\x04\x00"), "big") or 4096
            maxblock = int.from_bytes(info.get(0x04, b"\x00\x00\x10\x00"), "big") or 4096
            noenc = bool(info.get(0x05, b"\x00")[0])
        self.log(f"  {size} B  burst={burst} maxBlock={maxblock} noEncrypt={noenc}")

        data = bytearray()
        guard = 0
        while len(data) < size and guard < 4000:
            guard += 1
            want = min(maxblock, size - len(data))
            req = tlv_build([
                (0x01, bytes([file_id])),
                (0x02, len(data).to_bytes(4, "big")),
                (0x03, want.to_bytes(4, "big")),
            ])
            body = req if noenc else self._encrypt_inner(req)
            await self._send(client, build_frame(0x2C, 0x04, body), "2C/04 block")
            got = 0
            while got < want:
                frame = await self._wait(0x2C, 0x05, 8.0)
                if frame is None:
                    break
                raw = self._body(frame)
                plain = self._decrypt_body(raw) if raw[:1] == b"\x7c" else raw
                if len(plain) < 7:
                    continue
                off = int.from_bytes(plain[1:5], "big")
                piece = plain[6:]
                if off != len(data):
                    self.log(f"  (block at {off}, expected {len(data)})")
                data += piece
                got += len(piece)
            if got == 0:
                self.log(f"  !! no block data at {len(data)}")
                break
            self._progress(len(data) / size)
            if len(data) % (maxblock * 2) < maxblock:
                self.log(f"    {len(data)}/{size} B")

        outdir = self._outdir()
        path = os.path.join(outdir, out_name or f"{kind}-0x{file_id:02X}.bin")
        with open(path, "wb") as fh:
            fh.write(data)
        self.last_files.append(path)
        await self._send(client, build_frame(0x2C, 0x06, self._encrypt_inner(tlv_build([
            (0x01, bytes([file_id])), (0x02, b"\x00"),
        ]))), "2C/06 done")
        self.log(f"  saved {len(data)} B -> {path}")
        self.log(f"  head: {data[:48].hex(' ').upper()}")
        return len(data) > 0

    async def step_workouts(self, client, days=60):
        """0x17/0x07 - which workouts does the watch still hold, and do they have GPS?"""
        now = int(time.time())
        inner = tlv_build([(0x81, tlv_build([
            (0x03, (now - days * 86400).to_bytes(4, "big")),
            (0x04, now.to_bytes(4, "big")),
        ]))])
        await self._send(client, build_frame(0x17, 0x07, self._encrypt_inner(inner)),
                         "17/07 workout count")
        frame = await self._wait(0x17, 0x07, 25.0)
        self.log(f"\n=== workouts ({days} d) ===")
        if frame is None:
            self.log("  no reply")
            return []
        items = dict(tlv_parse(self._decrypt_body(self._body(frame))))
        if 0x7F in items:
            self.log(f"  rejected, code {int.from_bytes(items[0x7F], 'big')}")
            return []
        cont = items.get(0x81)
        if not cont:
            self.log(f"  unexpected tags: {[f'{k:02X}' for k in items]}")
            return []
        outer = dict(tlv_parse(cont))
        count = int.from_bytes(outer.get(0x02, b"\x00\x00"), "big")
        self.log(f"  count = {count}")
        out = []
        for tag, value in tlv_parse(cont):
            if tag != 0x85:
                continue
            f = dict(tlv_parse(value))
            num = int.from_bytes(f.get(0x06, b"\x00\x00"), "big")
            data_count = int.from_bytes(f.get(0x07, b"\x00\x00"), "big")
            if not num and not data_count:
                continue
            traj = f.get(0x0E, b"\x00")[0]
            rec = {"number": num, "data": data_count, "gps": bool(traj),
                   "sections": int.from_bytes(f.get(0x0D, b"\x00\x00"), "big")}
            out.append(rec)
            self.log(f"  #{num:<5} data={data_count:<5} gps={'yes' if traj else 'no '}"
                     f"  sections={rec['sections']}")
        return out

    async def step_download_gps(self, client, days=60, max_files=2):
        """Pick workouts that carry a trajectory and pull <n>_gps.bin for them."""
        workouts = await self.step_workouts(client, days)
        picked = [w for w in workouts if w["gps"]][-max_files:]
        if not picked:
            self.log("  no workout has a trajectory file")
            return False
        ok = False
        for w in picked:
            num = w["number"]
            # the phone reuses the two time fields for (workoutId, databaseId)
            ok = await self.step_download_2c(
                client, "gps", days, name=f"{num}_gps.bin", file_id=0x11,
                t1=num, t2=0, out_name=f"gps-{num}.bin") or ok
        return ok

    async def step_uninstall(self, client, package):
        """0x2A/0x01 AppDelete - remove an installed app.

        The request itself carries packageName only; the outcome comes back on
        0x2A/0x02 as 104 (started) / 105 (uninstalled) / 106 (failed).
        """
        self.log(f"\n=== uninstall {package} ===")
        inner = tlv_build([(0x01, b"\x01"), (0x02, package.encode("utf-8"))])
        await self._send(client, build_frame(0x2A, 0x01, self._encrypt_inner(inner)),
                         "AppDelete")
        ack = await self._wait(0x2A, 0x01, 10.0)
        self.log("  delete ack: " + ("replied" if ack else "no reply (may still proceed)"))
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            frame = await self._wait(0x2A, 0x02, 20.0)
            if frame is None:
                self.log("  no status yet, still waiting")
                continue
            items = dict(tlv_parse(self._decrypt_body(self._body(frame))))
            status = int.from_bytes(items.get(0x01, b"\x00"), "big")
            pkg = (items.get(0x02) or b"").decode("utf-8", "replace").strip("\x00")
            self.log(f"  0x2A/02 status={status} pkg={pkg!r}")
            if status == 105:
                self.log("  uninstalled")
                return True
            if status == 106:
                self.log("  uninstall failed on the watch")
                return False
        self.log("  gave up waiting for the uninstall status")
        return False

    async def step_app_list(self, client):
        """0x2A/0x03 AppNames - what is actually installed on the watch."""
        self.log("\n=== installed apps (0x2A/0x03) ===")
        await self._send(client, build_frame(0x2A, 0x03, self._encrypt_inner(tlv_build([(0x81, None)]))),
                         "AppNames")
        reply = await self._wait(0x2A, 0x03, 15.0)
        if reply is None:
            self.log("  !! no reply")
            return
        payload = self._decrypt_body(self._body(reply))
        items = dict(tlv_parse(payload))
        outer = items.get(0x81)
        if outer is None:
            self.log(f"  unexpected reply tags: {[hex(k) for k in items]}")
            return
        apps = []
        for tag, value in tlv_parse(outer):
            if tag != 0x82:
                continue
            fields = dict(tlv_parse(value))

            def text(t):
                v = fields.get(t)
                if not v:
                    return ""
                return v.decode("utf-8", errors="replace").strip("\x00")

            apps.append((text(0x03), text(0x04), text(0x06)))
        self.apps = apps
        self.log(f"  {len(apps)} app(s):")
        for pkg, ver, name in apps:
            self.log(f"    {pkg!r:42} v{ver:<8} {name!r}")
        return apps

    async def step_alarms(self, client):
        """0x08/0x03 - the alarms currently stored on the watch."""
        await self._send(client, build_frame(0x08, 0x03,
                                             self._encrypt_inner(tlv_build([(0x01, None)]))),
                         "Alarms")
        reply = await self._wait(0x08, 0x03, 15.0)
        self.log("\n=== alarms (0x08/0x03) ===")
        if reply is None:
            self.log("  no reply")
            return []
        items = dict(tlv_parse(self._decrypt_body(self._body(reply))))
        cont = items.get(0x81)
        if not cont:
            self.log(f"  unexpected tags: {[f'{k:02X}' for k in items]}")
            return []
        out = []
        for tag, value in tlv_parse(cont):
            if tag != 0x82:
                continue
            f = dict(tlv_parse(value))
            raw_time = int.from_bytes(f.get(0x05, b"\x00\x00"), "big")
            out.append({
                "index": int.from_bytes(f.get(0x03, b"\x00"), "big"),
                "enabled": bool(f.get(0x04, b"\x00")[0]),
                "hour": (raw_time >> 8) & 0xFF,
                "minute": raw_time & 0xFF,
                "label": (f.get(0x07) or b"").decode("utf-8", "replace").strip("\x00"),
            })
        for a in out:
            self.log(f"  #{a['index']} {a['hour']:02d}:{a['minute']:02d} "
                     f"{'on' if a['enabled'] else 'off'}  {a['label']!r}")
        self.alarms = out
        return out

    async def step_watchfaces(self, client):
        """0x27/0x02 - watchfaces installed on the watch."""
        await self._send(client, build_frame(0x27, 0x02, self._encrypt_inner(
            tlv_build([(0x01, None), (0x06, b"\x03")]))), "Watchfaces")
        reply = await self._wait(0x27, 0x02, 20.0)
        self.log("\n=== watchfaces (0x27/0x02) ===")
        if reply is None:
            self.log("  no reply")
            return []
        items = dict(tlv_parse(self._decrypt_body(self._body(reply))))
        cont = items.get(0x81)
        if not cont:
            self.log(f"  unexpected tags: {[f'{k:02X}' for k in items]}")
            return []
        out = []
        for tag, value in tlv_parse(cont):
            if tag != 0x82:
                continue
            f = dict(tlv_parse(value))

            def txt(t):
                return (f.get(t) or b"").decode("utf-8", "replace").strip("\x00")

            out.append({"id": txt(0x03), "version": txt(0x04),
                        "flags": f.get(0x05, b"\x00").hex().upper(),
                        "current": f.get(0x05, b"") == b"*"})
        for w in out:
            self.log(f"  {w['id']:>12}  v{w['version']:<10} "
                     f"{'<- current' if w['current'] else ''}")
        self.watchfaces = out
        return out

    async def step_session_init(self, client):
        """Tell the watch an app session now exists.

        A plain BLE link does not make the watch show "connected" - the phone app
        announces a session with these commands. Gadgetbridge sends them in its
        post-auth init queue.
        """
        self.log("\n=== session init (device status / connect status) ===")

        # 0x01/0x16 DeviceStatus, ask: encrypted flag is OFF in Gadgetbridge
        await self._send(client, build_frame(0x01, 0x16, tlv_build([(0x01, None)])),
                         "DeviceStatus(ask, plaintext)")
        reply = await self._wait(0x01, 0x16, 8.0)
        if reply is not None:
            body = self._body(reply)
            if 0x7E in dict(tlv_parse(body)):
                try:
                    body = aes_gcm_decrypt(dict(tlv_parse(body))[0x7E],
                                           self.secret, dict(tlv_parse(body))[0x7D], None)
                except Exception:
                    pass
            self.log(f"  device status: {dict(tlv_parse(body))}")

        # 0x01/0x3E SetUpDeviceStatus: relationship 1 = main device
        inner = tlv_build([(0x01, b"\x01"),
                           (0x02, b"Windows PC"),
                           (0x03, b"\x00")])
        await self._send(client, build_frame(0x01, 0x3E, self._encrypt_inner(inner)),
                         "SetUpDeviceStatus")
        reply = await self._wait(0x01, 0x3E, 8.0)
        self.log("  set up device status: " + ("replied" if reply else "no reply"))

        # 0x01/0x35 ConnectStatus
        inner = tlv_build([(0x01, b"\x01")])
        await self._send(client, build_frame(0x01, 0x35, self._encrypt_inner(inner)),
                         "ConnectStatus")
        reply = await self._wait(0x01, 0x35, 8.0)
        self.log("  connect status: " + ("replied" if reply else "no reply"))

    # -- 0x28 file upload -------------------------------------------------

    async def step_install(self, client, path):
        """Drive the 0x28 upload state machine. Device-initiated, so we react."""
        self.log(f"\n=== 0x28 install: {os.path.basename(path)} ===")
        raw = open(path, "rb").read()
        # The phone never uploads the .hap itself: k.c([B) unzips it and picks
        # the inner .bin, and that is what goes over the wire.
        data, entry, changed = hapinfo.extract_payload(raw)
        if changed:
            self.log(f"  hap {len(raw)} B -> payload {os.path.basename(entry)} {len(data)} B")
        # And FileInfo tag 0x01 is not the file name: k.b() makes
        # "<bundleName>_INSTALL" (or "app_INSTALL" when it cannot be read).
        info_name = self.info_name or hapinfo.file_info_name(data)
        digest = hashlib.sha256(data).digest()
        self.log(f"  {len(data)} B  sha256={digest.hex().upper()}")
        self.log(f"  FileInfo name = {info_name!r}")
        self.log(f"  fileType = 6 (app/hap)")

        file_id = 0
        no_encrypt = 0
        unit_size = 0
        chunk_index = 0

        # 0x28/0x02 FileInfo
        inner = tlv_build([
            (0x01, info_name.encode("utf-8")),
            (0x02, len(data).to_bytes(4, "big")),
            (0x03, bytes([6])),
        ])
        await self._send(client, build_frame(0x28, 0x02, self._encrypt_inner(inner)), "FileInfo")

        sent_result = False
        deadline = time.monotonic() + 900.0
        while time.monotonic() < deadline:
            # After 0x28/07 the watch unpacks and installs the package. It does
            # NOT report that on 0x28: the install status arrives on service 0x2A
            # (App / AppInstallStatus, tag 0x01 = 101 started, 102 installed,
            # 103 failed, tag 0x02 = package name). So past that point we listen
            # to any service, not just 0x28.
            if sent_result:
                frame = await self._wait_any_service(240.0)
            else:
                # a 2.6 MB package stalls if we ask for the next batch too soon
                # after the watch flushed to flash; 180 s gives it room to breathe
                frame = await self._wait_any(0x28, timeout=180.0)
            if frame is None:
                if sent_result:
                    self.log("  nothing at all came back for 240 s")
                else:
                    self.log("  !! upload stalled (no 0x28 message for 180 s)")
                return False

            sid = frame["payload"][0]
            cmd = frame["payload"][1]
            body = self._body(frame)

            if sid == 0x2A:
                try:
                    payload = self._decrypt_body(body)
                except Exception:
                    payload = body
                items = dict(tlv_parse(payload))
                status = int.from_bytes(items.get(0x01, b"\x00"), "big")
                pkg = items.get(0x02, b"")
                self.log("  0x2A/02 raw tags: " + ", ".join(
                    f"0x{k:02X}={v.hex(' ').upper() or '(empty)'}" for k, v in items.items()))
                try:
                    pkg = pkg.decode("utf-8", errors="replace")
                except Exception:
                    pkg = pkg.hex()
                names = {101: "INSTALL_STARTED", 102: "INSTALLED", 103: "INSTALL_FAILED",
                         104: "UNINSTALL_STARTED", 105: "UNINSTALLED",
                         106: "UNINSTALL_FAILED"}
                label = names.get(status, f"progress {status}%")
                self.log(f"  0x2A/{cmd:02X} install status = {status} ({label}) pkg={pkg!r}")
                if status not in names:
                    self._progress(status / 100.0)
                if status == 102:
                    self._progress(1.0)
                    self.log("\nINSTALL COMPLETE.")
                    return True
                if status in (103, 106):
                    self.log("\nINSTALL FAILED on the watch side.")
                    self.install_refused = True
                    return False
                continue

            if sid != 0x28:
                self.log(f"  {sid:02X}/{cmd:02X} (other service) {body[:32].hex(' ').upper()}")
                continue

            try:
                payload = self._decrypt_body(body)
            except Exception as e:
                self.log(f"  0x28/{cmd:02X} decrypt failed: {e}")
                return False
            items = dict(tlv_parse(payload))
            self.log(f"    0x28/{cmd:02X} all tags: " + ", ".join(
                f"0x{k:02X}={v.hex(' ').upper() or '(empty)'}" for k, v in items.items()))

            if cmd == 0x02:
                result = int.from_bytes(items.get(0x7F, b"\x00"), "big")
                # the phone app takes its "address" byte out of THIS reply
                if 0x01 in items:
                    file_id = items[0x01][0]
                self.log(f"  0x28/02 FileInfo result = {result}  address/fileId={file_id}")
                if result != 100000:
                    self.log("  !! device rejected the file info")
                    return False

            elif cmd == 0x03:
                if 0x01 in items:
                    file_id = items[0x01][0]
                self.log(f"  0x28/03 hash requested, fileId={file_id}")
                inner = tlv_build([(0x01, bytes([file_id])), (0x03, digest)])
                await self._send(client, build_frame(0x28, 0x03, self._encrypt_inner(inner)),
                                 "FileHash")

            elif cmd == 0x04:
                if 0x01 in items:
                    file_id = items[0x01][0]
                unit_size = int.from_bytes(items.get(0x05, b"\x00\x00"), "big")
                max_apply = int.from_bytes(items.get(0x06, b"\x00\x00"), "big")
                interval = int.from_bytes(items.get(0x07, b"\x00\x00"), "big")
                no_encrypt = items.get(0x09, b"\x00")[0] if 0x09 in items else 0
                self.log(f"  0x28/04 params fileId={file_id} unitSize={unit_size}"
                         f" maxApply={max_apply} interval={interval} noEncrypt={no_encrypt}")
                inner = [(0x7F, (100000).to_bytes(4, "big")), (0x01, bytes([file_id]))]
                if no_encrypt == 1:
                    inner.append((0x09, b"\x01"))
                await self._send(client, build_frame(0x28, 0x04, self._encrypt_inner(tlv_build(inner))),
                                 "FileUploadAck")

            elif cmd == 0x05:
                offset = int.from_bytes(items.get(0x02, b"\x00" * 4), "big")
                batch = int.from_bytes(items.get(0x03, b"\x00\x00"), "big")
                self.log(f"  0x28/05 chunk request offset={offset} batch={batch}"
                         f"  ({100 * offset // max(1, len(data))}%)")

                # The device asks for `batch` bytes, but every 0x28/06 packet may
                # only carry `unit_size` bytes. Sending the whole batch as one
                # packet (or exceeding sliceSize) makes the device ignore it and
                # ask for the same offset again.
                block = data[offset:offset + batch]
                step = unit_size or len(block) or 1
                pos = 0
                idx = 0      # verified: the index restarts at 0 for every batch
                frames = []
                while pos < len(block):
                    piece = block[pos:pos + step]
                    sub = (bytes([file_id, idx & 0xFF])
                           + (offset + pos).to_bytes(4, "big") + piece)
                    idx += 1
                    frame_bytes = sub if no_encrypt == 1 else self._encrypt_inner(sub)
                    frames.append(build_frame(0x28, 0x06, frame_bytes))
                    pos += len(piece)

                # Pack two protocol frames into one GATT write (488 B fits the
                # 514 B budget). The watch re-assembles by the 0x5A length field,
                # so this is legal - and it halves the number of round trips,
                # which matters because the link tends to die after ~1 minute.
                i = 0
                while i < len(frames):
                    if i + 1 < len(frames) and len(frames[i]) + len(frames[i + 1]) <= self.chunk:
                        self.log(f"  -> FileChunk x2  {len(frames[i]) + len(frames[i + 1])} B")
                        await self.link.write(frames[i] + frames[i + 1])
                        i += 2
                    else:
                        await self._send(client, frames[i], "FileChunk")
                        i += 1
                    # Pacing. The phone app keeps a send queue and requeues a
                    # frame when the controller refuses it; bleak cannot see that
                    # refusal, so instead we leave the controller room to drain.
                    # Without this the watch ends up waiting for a frame that was
                    # silently dropped and stops asking for more.
                    await asyncio.sleep(0.012)
                # give the watch a moment to flush this batch before it is asked
                # for the next one; without it a large package stalls part way
                await asyncio.sleep(0.005)

            elif cmd == 0x07:
                self.log("  0x28/07 upload finished, sending result")
                inner = tlv_build([(0x7F, (100000).to_bytes(4, "big")), (0x01, bytes([file_id]))])
                await self._send(client, build_frame(0x28, 0x07, self._encrypt_inner(inner)),
                                 "FileUploadResult")
                sent_result = True

            elif cmd == 0x08:
                code = int.from_bytes(items.get(0x7F, b"\x00" * 4), "big")
                self.log(f"  0x28/08 device response code={code} fileId={items.get(0x01, b'?')}")
                if code == 100000:
                    self.log("\nINSTALL COMPLETE.")
                    return True
                if code == 139944:
                    self.log("  (139944 = already installed)")
                    return True
                self.log(f"  !! device reported {code}")
                return False

            else:
                self.log(f"  0x28/{cmd:02X} unhandled: {payload[:48].hex(' ').upper()}")

        return False

    def _decrypt_body(self, body):
        items = dict(tlv_parse(body))
        if 0x7E in items and 0x7D in items:
            return aes_gcm_decrypt(items[0x7E], self.secret, items[0x7D], None)
        return body

    async def _wait_any_service(self, timeout=60.0):
        """Wait for a message on ANY service (used after the upload completes)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.replies:
                return self.replies.pop(0)
            self.event.clear()
            try:
                await asyncio.wait_for(
                    self.event.wait(), timeout=min(0.4, max(0.05, deadline - time.monotonic())))
            except asyncio.TimeoutError:
                pass
        return None

    async def _wait_any(self, service_id, timeout=60.0):
        """Wait for any message of a service, not a specific command."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for i, frame in enumerate(self.replies):
                p = frame["payload"]
                if len(p) >= 2 and p[0] == service_id:
                    self.replies.pop(i)
                    return frame
            self.event.clear()
            try:
                await asyncio.wait_for(
                    self.event.wait(), timeout=min(0.4, max(0.05, deadline - time.monotonic())))
            except asyncio.TimeoutError:
                pass
        return None

    def _account(self):
        override = getattr(self, "account_override", None)
        if override is not None:
            return override.strip()
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "account.txt")
        if not os.path.exists(path):
            return ""
        with open(path, "r", encoding="ascii") as f:
            return f.read().strip()

    @staticmethod
    def _mask(text):
        return (text[:4] + "*" * max(0, len(text) - 8) + text[-4:]) if len(text) > 8 else "***"

    async def step_caps(self, client):
        """Query expand capabilities (0x01/0x37) and report the bits we care about."""
        self.log("\n=== expand capabilities (0x01/0x37) ===")
        await self._send(client, build_frame(0x01, 0x37, self._encrypt_inner(tlv_build([(0x01, None)]))),
                         "ExpandCapability")
        reply = await self._wait(0x01, 0x37, 10.0)
        if reply is None:
            self.log("  !! no reply")
            return None
        body = self._body(reply)
        items = dict(tlv_parse(body))
        if 0x7E in items and 0x7D in items:
            plain = aes_gcm_decrypt(items[0x7E], self.secret, items[0x7D], None)
        else:
            plain = body
        caps = dict(tlv_parse(plain)).get(0x01, b"")
        self.log(f"  {len(caps)} bytes: {caps.hex().upper()}")

        def bit(n):
            if n >= len(caps) * 8:
                return False
            return bool(caps[n // 8] & (1 << (n % 8)))

        checks = {
            0xAC: "different-account pairing optimization",
            56: "dual RFCOMM socket",
            142: "extended socket",
        }
        for n, label in checks.items():
            self.log(f"  bit {n:>3} (0x{n:02X}) {label:<42} = {'YES' if bit(n) else 'no'}")
        self.has_diff_account_opt = bit(0xAC)
        return caps

    async def step_account(self, client):
        """Tell the watch which account we belong to (0x1A)."""
        account = self._account()
        self.log("\n=== account handshake (0x1A) ===")
        if not account:
            self.log("  no account.txt - sending an empty account")
        else:
            self.log(f"  account = {self._mask(account)}")

        # 0x1A/0x05 SendExtendedAccountToDevice: tag 0x03 = "different-account pairing optimization"
        inner = [(0x01, account.encode("ascii") if account else b"\x00")]
        if account:
            self.log("  !! the watch compares this with the account it already knows.")
            self.log("     If it does not match, the watch asks \"delete data\" and waits for")
            self.log("     the user to confirm. Only send an account this watch already has.")
        if getattr(self, "has_diff_account_opt", False):
            inner.append((0x03, b"\x01"))
            self.log("  including the different-account optimization flag")
        await self._send(client, build_frame(0x1A, 0x05, self._encrypt_inner(tlv_build(inner))),
                         "SendExtendedAccount")
        reply = await self._wait(0x1A, 0x05, 10.0)
        self.log("  extended account: " + ("replied" if reply else "no reply (often silent)"))

        # 0x1A/0x01 SendAccountToDevice
        await self._send(client, build_frame(
            0x1A, 0x01,
            self._encrypt_inner(tlv_build([(0x01, account.encode("ascii") if account else b"")]))),
            "SendAccount")
        reply = await self._wait(0x1A, 0x01, 10.0)
        self.log("  account: " + ("replied" if reply else "no reply (often silent)"))

    async def step_verify(self, client):
        """Prove the secretKey works: send encrypted commands and read them back."""
        self.log("\n=== verification: encrypted commands with the new secretKey ===")
        probes = [
            ("BatteryLevel", 0x01, 0x08,
             tlv_build([(0x01, None)])),
            ("ProductInfo", 0x01, 0x07,
             tlv_build([(t, None) for t in
                        (0x01, 0x02, 0x07, 0x09, 0x0A, 0x11, 0x12, 0x16,
                         0x1A, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23)])),
        ]
        for name, sid, cid, inner in probes:
            await self._send(client, build_frame(sid, cid, self._encrypt_inner(inner)),
                             f"{name} (encrypted)")
            reply = await self._wait(sid, cid, 10.0)
            if reply is None:
                self.log(f"  !! no {name} reply")
                continue
            body = self._body(reply)
            items = dict(tlv_parse(body))
            if 0x7E in items and 0x7D in items:
                try:
                    plain = aes_gcm_decrypt(items[0x7E], self.secret, items[0x7D], None)
                except Exception as e:
                    self.log(f"  !! {name} reply would not decrypt: {e}")
                    continue
                self.log(f"    {name} OK - decrypted {len(plain)} B")
                got = {}
                for tag, val in tlv_parse(plain):
                    try:
                        txt = val.decode("utf-8").strip("\x00")
                        shown = f"{val.hex(' ').upper()}   {txt!r}"
                    except Exception:
                        txt = None
                        shown = val.hex(" ").upper()
                    if txt and txt.isprintable():
                        got[tag] = txt
                    self.log(f"      0x{tag:02X} = {shown}")
                if name == "BatteryLevel":
                    self.info["battery"] = {tag: int.from_bytes(val, "big")
                                            for tag, val in tlv_parse(plain)}
                elif name == "ProductInfo":
                    self.info["product"] = got
            else:
                self.log(f"    {name} plain reply: {hexs(body)}")
                items = dict(tlv_parse(body))
                if name == "BatteryLevel" and 0x01 in items:
                    self.info["battery"] = {"0x01": str(items[0x01][0])}

    async def step_link_params(self, client):
        tlv = tlv_build([(0x01, None), (0x02, None), (0x03, None), (0x04, None)])
        await self._send(client, build_frame(DEVICE_CONFIG, 0x01, tlv), "LinkParams")
        reply = await self._wait(DEVICE_CONFIG, 0x01, 10.0)
        if reply is None:
            self.log("  !! no LinkParams reply")
            return False
        got = dict(tlv_parse(self._body(reply)))
        if 0x05 in got and len(got[0x05]) >= 18:
            self.auth_version = got[0x05][1]
            self.server_nonce = got[0x05][2:18]
        if 0x07 in got:
            self.device_support_type = got[0x07][0]
        if 0x02 in got:
            self.slice_size = int.from_bytes(got[0x02], "big")
        self.log(f"\n  authVersion={self.auth_version}  deviceSupportType={self.device_support_type}"
                 f"  sliceSize={self.slice_size}")
        self.log(f"  serverNonce={self.server_nonce.hex().upper() if self.server_nonce else None}")
        return True

    async def step_security_negotiation(self, client):
        auth_mode = 4 if self.device_support_type == 4 else 2
        tlvs = [
            (0x01, bytes([auth_mode])),
            (0x02, bytes([0x01])),
            (0x05, self.identity),
            (0x03, bytes([0x01])),
            (0x04, bytes([0x00])),
        ]
        if auth_mode == 4:
            tlvs.append((0x06, None))
            tlvs.append((0x07, b"PC"))
        await self._send(client, build_frame(DEVICE_CONFIG, 0x33, tlv_build(tlvs)),
                         f"SecurityNegotiation authMode={auth_mode}")
        reply = await self._wait(DEVICE_CONFIG, 0x33, 12.0)
        if reply is None:
            self.log("  !! no SecurityNegotiation reply")
            return False
        got = dict(tlv_parse(self._body(reply)))
        self.log("  security negotiation reply tags: " + ", ".join(f"0x{k:02X}" for k in got))
        self.auth_mode = auth_mode
        return True

    async def step_pincode(self, client):
        await self._send(client, build_frame(DEVICE_CONFIG, PINCODE, tlv_build([(0x01, None)])),
                         "PinCode request")
        reply = await self._wait(DEVICE_CONFIG, PINCODE, 15.0)
        if reply is None:
            self.log("  !! no PinCode reply")
            return False
        got = dict(tlv_parse(self._body(reply)))
        enc = got.get(0x01)
        iv = got.get(0x02)
        if enc is None or iv is None:
            self.log(f"  !! PinCode reply missing fields: {[hex(k) for k in got]}")
            return False
        self.log(f"\n  encrypted pincode = {enc.hex().upper()}")
        self.log(f"  iv                = {iv.hex().upper()}")

        candidates = []
        # HuaweiCrypto.decryptPinCode: GCM when encryptMethod==1, else CBC/PKCS5,
        # always with the constant DIGEST_SECRET for the auth version.
        try:
            candidates.append(("CBC/PKCS5", aes_cbc_decrypt_pkcs5(enc, DIGEST_SECRET_V1, iv)))
        except Exception as e:
            self.log(f"    CBC decrypt failed: {e}")
        try:
            candidates.append(("AES-GCM", aes_gcm_decrypt(enc, DIGEST_SECRET_V1, iv, None)))
        except Exception as e:
            self.log(f"    GCM decrypt failed: {e}")

        for name, plain in candidates:
            self.log(f"    {name}: {len(plain)} B  {plain.hex(' ').upper()}")
            self.log(f"    {name}: text={plain!r}")
            # CBC with a valid PKCS5 pad is a 2^-120 coincidence when the key is
            # wrong, so a successful CBC decrypt proves key + IV + mode.
            if name == "CBC/PKCS5":
                self.pin_blob = plain
                break
            if self.pin_blob is None:
                self.pin_blob = plain

        if self.pin_blob is None:
            self.log("  !! could not decrypt the pincode payload")
            return False
        self.log(f"  pincode blob = {self.pin_blob.hex().upper()}")
        return True

    def _pin_key_candidates(self):
        """We do not yet know how HiChain3 turns this blob into the PSK base key,
        so the caller races every plausible derivation against the watch's
        HMAC token - a 32-byte oracle that cannot be faked."""
        blob = self.pin_blob
        hexu = blob.hex().upper().encode("ascii")
        hexl = blob.hex().encode("ascii")
        half = len(blob) // 2
        return [
            ("sha256(hexUPPER ascii)", sha256(hexu)),
            ("sha256(hexlower ascii)", sha256(hexl)),
            ("sha256(raw blob)", sha256(blob)),
            ("raw blob", blob),
            ("raw blob[:32]", blob[:half]),
            ("raw blob[32:]", blob[half:]),
            ("hexUPPER bytes", hexu),
            ("sha256(blob[:32])", sha256(blob[:half])),
            ("sha256(blob[32:])", sha256(blob[half:])),
        ]

    # -- HiChain -----------------------------------------------------------

    def operation_auth(self, request_id):
        return HiChainMessage(0x01, request_id, self.identity)

    def operation_bind(self, request_id, auth_token):
        return HiChainMessage(0x02, request_id, self.identity)

    async def step_hichain(self, client, factory, label):
        """Runs one HiChain handshake (op 0x01 auth or 0x02 bind)."""
        if label == "bind":
            message = factory(int(time.time() * 1000))
            base_key = self.auth_token
        else:
            message = factory(int(time.time() * 1000))
            base_key = None

        self.log(f"\n=== HiChain {label} (operationCode={message.operation_code}) ===")

        # ---- step 1: send salt + seed ----------------------------------
        rand_self = secrets.token_bytes(16)
        seed = secrets.token_bytes(32)
        fields = {
            "isoSalt": rand_self.hex().upper(),
            "peerAuthId": self.identity.hex().upper(),
            "operationCode": message.operation_code,
            "seed": seed.hex().upper(),
            "peerUserType": 0x00,
        }
        extra = None
        if message.operation_code == 0x02:
            fields.update({
                "pkgName": PKG_NAME,
                "serviceType": GROUP_ID,
                "keyLength": 0x20,
            })
            extra = {"isDeviceLevel": False}

        frame = message.build(1, fields, extra)
        await self._send(client, frame, f"HiChain step1 ({len(frame)} B)")

        reply = await self._wait(DEVICE_CONFIG, HICHAIN, 30.0)
        if reply is None:
            self.log("  !! no reply to step 1")
            return None
        payload = self._hichain_payload(reply)
        if payload is None:
            return None
        rand_peer = bytes.fromhex(payload["isoSalt"])
        auth_id_peer = bytes.fromhex(payload["peerAuthId"])
        peer_token = bytes.fromhex(payload["token"])
        self.log(f"    peer isoSalt   = {rand_peer.hex().upper()}")
        self.log(f"    peer authId    = {auth_id_peer.hex().upper()}")

        # ---- derive psk and check the watch's token ----------------------
        if message.operation_code == 0x01:
            found = self._race_psk(seed, rand_peer, rand_self, auth_id_peer, peer_token)
            if found is None:
                self.log("  !! no psk derivation matched the watch's token")
                return None
            key_name, key, psk = found
            self.log(f"    psk key source = {key_name}")
        else:
            psk = hmac_sha256(base_key, seed)
        self.log(f"    psk            = {psk.hex().upper()}")

        expect = hmac_sha256(psk, rand_peer + rand_self + self.identity + auth_id_peer)
        if expect != peer_token:
            self.log(f"  !! peer token mismatch")
            self.log(f"     expected {expect.hex().upper()}")
            self.log(f"     got      {peer_token.hex().upper()}")
            return None
        self.log("    peer token verified")

        # ---- step 2: prove ourselves ------------------------------------
        self_token = hmac_sha256(psk, rand_self + rand_peer + auth_id_peer + self.identity)
        frame = message.build(2, {
            "peerAuthId": self.identity.hex().upper(),
            "token": self_token.hex().upper(),
        }, extra)
        await self._send(client, frame, "HiChain step2")

        reply = await self._wait(DEVICE_CONFIG, HICHAIN, 20.0)
        if reply is None:
            self.log("  !! no reply to step 2")
            return None
        payload = self._hichain_payload(reply)
        if payload is None:
            return None
        return_mac = bytes.fromhex(payload["returnCodeMac"])
        expect = hmac_sha256(psk, b"\x00\x00\x00\x00")
        if return_mac != expect:
            self.log("  !! returnCodeMac mismatch")
            self.log(f"     expected {expect.hex().upper()}")
            self.log(f"     got      {return_mac.hex().upper()}")
            return None
        self.log("    returnCodeMac verified")

        # ---- session key --------------------------------------------------
        salt = rand_self + rand_peer
        session_key = hkdf_sha256(psk, salt, INFO_SESSION_KEY, 32)
        self.log(f"    sessionKey     = {session_key.hex().upper()}")

        # ---- auth: step 3 exchanges the authToken -------------------------
        if message.operation_code == 0x01:
            nonce = secrets.token_bytes(12)
            challenge = secrets.token_bytes(16)
            enc = aes_gcm_encrypt(challenge, session_key, nonce, AAD_EXCHANGE)
            frame = message.build(3, {
                "nonce": nonce.hex().upper(),
                "encData": enc.hex().upper(),
            })
            await self._send(client, frame, "HiChain step3")

            reply = await self._wait(DEVICE_CONFIG, HICHAIN, 20.0)
            if reply is None:
                self.log("  !! no reply to step 3")
                return None
            payload = self._hichain_payload(reply)
            if payload is None:
                return None
            peer_nonce = bytes.fromhex(payload["nonce"])
            enc_token = bytes.fromhex(payload["encAuthToken"])
            self.log(f"    peer nonce     = {peer_nonce.hex().upper()}")
            self.log(f"    encAuthToken   = {enc_token.hex().upper()}")
            try:
                auth_token = aes_gcm_decrypt(enc_token, session_key, peer_nonce, challenge)
            except Exception as e:
                self.log(f"  !! authToken decrypt failed: {e}")
                return None
            self.log(f"    authToken      = {auth_token.hex().upper()}")
            self.auth_token = auth_token

        # ---- step 4: final result ----------------------------------------
        # Gadgetbridge captures messageId BEFORE bumping step to 4, so the
        # bind phase sends message 0x13 (3 | 0x10), the auth phase sends 4.
        final_step = 4 if message.operation_code == 0x01 else 3
        nonce = secrets.token_bytes(12)
        enc_result = aes_gcm_encrypt(b"\x00\x00\x00\x00", session_key, nonce, AAD_RESULT)
        frame = message.build(final_step, {
            "nonce": nonce.hex().upper(),
            "encResult": enc_result.hex().upper(),
            "operationCode": message.operation_code,
        })
        await self._send(client, frame, "HiChain step4")

        reply = await self._wait(DEVICE_CONFIG, HICHAIN, 20.0)
        if reply is None:
            self.log("  !! no reply to step 4")
            return None
        body = self._body(reply)
        items = dict(tlv_parse(body))
        if 0x04 in items and items[0x04] and items[0x04][0] != 0:
            data = items.get(0x01, b"")
            self.log(f"    step4 result type={items[0x04][0]} data={data[:120]!r}")
        else:
            self.log(f"    step4 reply {hexs(body)}")

        if message.operation_code == 0x01:
            self.log("    auth phase done")
            return self.auth_token

        final = hkdf_sha256(session_key, salt, INFO_RETURN_KEY, 32)
        self.log(f"    returnKey      = {final.hex().upper()}")
        return final

    def _race_psk(self, seed, rand_peer, rand_self, auth_id_peer, peer_token):
        """Try every plausible (key, order) pair against the watch's HMAC token."""
        orders = {
            "peer||self||idSelf||idPeer": rand_peer + rand_self + self.identity + auth_id_peer,
            "self||peer||idPeer||idSelf": rand_self + rand_peer + auth_id_peer + self.identity,
        }
        tries = 0
        for name, key in self._pin_key_candidates():
            for hmac_order, psk in (("HMAC(key,seed)", hmac_sha256(key, seed)),
                                    ("HMAC(seed,key)", hmac_sha256(seed, key))):
                for oname, msg in orders.items():
                    tries += 1
                    if hmac_sha256(psk, msg) == peer_token:
                        self.log(f"    MATCH on {name} + {hmac_order} + {oname}")
                        return f"{name} / {hmac_order} / {oname}", key, psk
        self.log(f"    {tries} derivations tried, none matched")
        self.log(f"    watch token = {peer_token.hex().upper()}")
        return None

    def _hichain_payload(self, reply):
        """Pull the JSON payload object out of a HiChain reply."""
        body = self._body(reply)
        items = dict(tlv_parse(body))
        if 0x04 in items and items[0x04] and items[0x04][0] != 0:
            self.log(f"  !! device reported a step-4 style reply, data={items.get(0x01, b'')[:120]!r}")
            return None
        raw = items.get(0x01)
        if raw is None:
            self.log(f"  !! HiChain reply has no tag 0x01: {[hex(k) for k in items]}")
            return None
        text = raw.decode("utf-8", errors="replace")
        try:
            # the tag-0x01 value can carry trailing bytes after the JSON object,
            # so parse the prefix instead of demanding the whole string be JSON
            obj, end = json.JSONDecoder().raw_decode(text)
            if end < len(text):
                self.log(f"    (ignored {len(text) - end} trailing bytes after the JSON)")
        except Exception as e:
            self.log(f"  !! HiChain reply is not JSON ({e}): {text[:200]!r}")
            return None
        payload = obj.get("payload", {})
        if "errorCode" in payload and payload["errorCode"] not in (0, "0"):
            self.log(f"  !! device errorCode={payload['errorCode']}")
            return None
        return payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", required=True)
    ap.add_argument("--stop-after", choices=["pin", "services", "sweep"], default=None,
                    help="stop right after the pincode, after the capability query, "
                         "or after the read-only sweep")
    ap.add_argument("--install", metavar="HAP", default=None,
                    help="after pairing, upload this .hap through the 0x28 state machine")
    ap.add_argument("--info-name", metavar="NAME", default=None,
                    help="override the FileInfo name (default: <bundleName>_INSTALL)")
    ap.add_argument("--apps", action="store_true",
                    help="just print the installed app list (0x2A/03) and stop")
    ap.add_argument("--download", default=None,
                    choices=["debug", "sleep0a", "rri0a", "all2c", "health", "sleepstate",
                             "sleepdata", "rri", "gps", "pdr", "seq", "ecg"],
                    help="pull files off the watch; debug/sleep0a/rri0a go through 0x0A, "
                         "the rest are 0x2C health files")
    ap.add_argument("--days", type=int, default=7,
                    help="how far back to ask for sleep/RRI files (default 7)")
    ap.add_argument("--rfcomm", action="store_true",
                    help="use classic Bluetooth RFCOMM instead of BLE")
    ap.add_argument("--with-account", action="store_true",
                    help="send the 0x1A Huawei-account handshake (not needed on "
                         "the watches tested so far; uses account.txt)")
    ap.add_argument("--reconnect", action="store_true",
                    help="reuse watch-key.txt: bind only, no pincode, no pairing dialog")
    args = ap.parse_args()

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            f"pair-log-{stamp}.txt")
    pairer = Pairer(args.address, args.stop_after, log_path,
                    args.reconnect, args.install, args.rfcomm,
                    args.info_name, args.apps, args.download, args.days)
    pairer.skip_account = not args.with_account
    try:
        raise SystemExit(asyncio.run(pairer.run()))
    except KeyboardInterrupt:
        print("\ninterrupted")


if __name__ == "__main__":
    main()
