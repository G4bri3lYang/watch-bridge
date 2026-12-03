"""A reusable watch session on top of pair.Pairer.

pair.py drives the watch as one long script (run()). A GUI needs the opposite:
connect once, then call individual operations. This module keeps the link open
and exposes those operations, reusing Pairer's step_* implementations so the
protocol code lives in exactly one place.

    s = WatchSession(address)
    await s.open(full_pair=True)      # watch shows its confirm dialog
    await s.refresh()                 # battery, product info, apps
    await s.install("file.hap")
    await s.close()
"""

import asyncio
import os
from datetime import datetime

import pair
import probe
import udid


class WatchSession:
    def __init__(self, address, log=None, progress=None):
        self.address = address
        self._log = log
        self._progress_cb = progress
        self.connected = False
        self.info = {}
        self.apps = []
        self.alarms = []
        self.watchfaces = []
        self.udid = None

        base = os.path.dirname(os.path.abspath(__file__))
        os.makedirs(os.path.join(base, "logs"), exist_ok=True)
        self.log_path = os.path.join(
            base, "logs", f"session-{datetime.now():%Y%m%d-%H%M%S}.txt")
        self.p = pair.Pairer(address, None, self.log_path)
        self.p.log = self._log_line
        self.p.on_progress = self._progress
        self.link = None

    # -- plumbing ----------------------------------------------------------

    def _log_line(self, msg):
        if self._log:
            try:
                self._log(msg)
            except Exception:
                pass
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"{datetime.now().isoformat(timespec='milliseconds')} {msg}\n")
        except Exception:
            pass

    def _progress(self, frac):
        if self._progress_cb:
            try:
                self._progress_cb(frac)
            except Exception:
                pass

    def _key_path(self):
        base = os.path.dirname(os.path.abspath(__file__))
        return os.path.join(base, "watch-key.txt")

    # -- lifecycle ---------------------------------------------------------

    async def open(self, full_pair=False, skip_account=True, account=None):
        """Connect and bring the session up to the point where queries work.

        skip_account defaults to True: the watches tested do not need the 0x1A
        Huawei-account handshake for anything this tool does. Pass `account` to
        send it anyway - but only a value the watch already knows, because the
        watch asks "delete data" when it does not recognise the account.
        """
        if account is not None:
            self.p.account_override = account
            skip_account = not account.strip()
        self.p.skip_account = skip_account
        self._log_line(f"connecting to {self.address} ...")
        link = self.p._make_link()
        await link.__aenter__()
        self.link = link
        self.p.link = link
        self.p.chunk = max(20, link.mtu - 3)

        def _ignore(_msg):
            pass

        self.p.assembler = probe.FrameAssembler(_ignore)
        self.p.event = asyncio.Event()
        self.p.replies.clear()

        if not await self.p.step_link_params(None):
            await self.close()
            raise RuntimeError("LinkParams failed")
        if not await self.p.step_security_negotiation(None):
            await self.close()
            raise RuntimeError("SecurityNegotiation failed")

        if full_pair:
            if not await self.p.step_pincode(None):
                await self.close()
                raise RuntimeError("the watch never sent its pincode blob")
            token = await self.p.step_hichain(None, self.p.operation_auth, "auth")
            if token is None:
                await self.close()
                raise RuntimeError("HiChain auth failed - was the dialog confirmed?")
            self.p.auth_token = token
            with open(self._key_path(), "w", encoding="ascii") as f:
                f.write(token.hex().upper() + "\n")
            self._log_line("paired, long-term key stored")
        else:
            path = self._key_path()
            if not os.path.exists(path):
                await self.close()
                raise RuntimeError("no stored key yet - do a first-time pairing")
            with open(path, "r", encoding="ascii") as f:
                self.p.auth_token = bytes.fromhex(f.read().strip())

        secret = await self.p.step_hichain(
            None, lambda rid: self.p.operation_bind(rid, self.p.auth_token), "bind")
        if secret is None:
            await self.close()
            raise RuntimeError("bind failed - the stored key was rejected, pair again")
        self.p.secret = secret

        await self.p.step_caps(None)
        if not skip_account:
            await self.p.step_account(None)
        await self.p.step_agreements(None)
        await self.p.step_session_init(None)
        self.connected = True
        return True

    async def close(self):
        self.connected = False
        if self.link is not None:
            try:
                await self.link.__aexit__(None, None, None)
            except Exception:
                pass
            self.link = None

    # -- queries -----------------------------------------------------------

    async def refresh(self):
        """Battery, product info, the installed app list, and the UDID."""
        await self.p.step_verify(None)
        self.info = dict(self.p.info)
        self.apps = await self.p.step_app_list(None)
        serial = (self.info.get("product") or {}).get(9)
        # the BLE address, not the one ProductInfo reports - they differ
        self.udid = udid.compute(serial, self.address)
        return {"info": self.info, "apps": self.apps, "udid": self.udid}

    async def read_alarms(self):
        self.alarms = await self.p.step_alarms(None)
        return self.alarms

    async def read_watchfaces(self):
        self.watchfaces = await self.p.step_watchfaces(None)
        return self.watchfaces

    async def read_workouts(self, days=60):
        return await self.p.step_workouts(None, days)

    # -- actions -----------------------------------------------------------

    async def install(self, hap_path):
        """Upload an already signed HAP. The caller owns the signing."""
        if not os.path.exists(hap_path):
            raise FileNotFoundError(hap_path)
        ok = await self.p.step_install(None, hap_path)
        return ok

    async def uninstall(self, package):
        """Remove an installed app; returns True when the watch reports 105."""
        ok = await self.p.step_uninstall(None, package)
        self.apps = await self.p.step_app_list(None)
        return ok

    async def device_identifiers(self):
        """Everything the watch will tell us about itself (for the info panel)."""
        return {
            "serial": (self.info.get("product") or {}).get(9),
            "model": (self.info.get("product") or {}).get(10),
            "firmware": (self.info.get("product") or {}).get(7),
            "mac": (self.info.get("product") or {}).get(34),
            "os": (self.info.get("product") or {}).get(38),
        }

    async def download(self, kind, days=7, outdir=None):
        """kind: health / debug / gps / sleepstate / sleepdata / rri / all2c.

        Returns the list of files written, so the caller can parse them.
        """
        self.p.last_files = []
        self.p.download_dir = outdir
        if kind == "health":
            for k in ("sleepstate", "sleepdata", "rri"):
                await self.p.step_download_2c(None, k, days)
        elif kind == "all2c":
            await self.p.step_probe_2c(None, days)
        elif kind == "gps":
            await self.p.step_download_gps(None, days)
        elif kind in self.p.DL2C:
            await self.p.step_download_2c(None, kind, days)
        else:
            await self.p.step_file_download(None, kind, days)
        return self.p.last_files
