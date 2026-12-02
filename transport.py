#!/usr/bin/env python3
"""
Transport layer for the Huawei watch protocol.

Two backends, identical interface, so everything above this file (framing, TLV,
HiChain, 0x28, 0x1A) does not care which one is in use.

  BleTransport     BLE GATT, service 0xFE86, write 0xFE01, notify 0xFE02
                   -> only works while the watch is advertising, i.e. while it
                      sits on its "connect new device" screen

  RfcommTransport  classic Bluetooth RFCOMM over SDP 82FF3820-8411-400C-B85A-55BDB32CF060
                   -> once bonded, a central can page the watch whenever it is
                      on. This is how the phone connects any time it likes.

Both expose:
    mtu          max bytes per single write
    write(b)     send raw bytes on the wire
    on_data(cb)  cb(bytes) for everything received
"""

import asyncio
import uuid

HUAWEI_SDP_UUID = "82ff3820-8411-400c-b85a-55bdb32cf060"

# --- BLE ------------------------------------------------------------------

BLE_SERVICE = "0000fe86-0000-1000-8000-00805f9b34fb"
BLE_WRITE = "0000fe01-0000-1000-8000-00805f9b34fb"
BLE_NOTIFY = "0000fe02-0000-1000-8000-00805f9b34fb"


class BleTransport:
    def __init__(self, address, log=print):
        self.address = address
        self.log = log
        self._cb = None
        self._client = None
        self.mtu = 23

    def on_data(self, cb):
        self._cb = cb

    async def __aenter__(self):
        from bleak import BleakClient

        def _notify(_char, data: bytearray):
            if self._cb:
                self._cb(bytes(data))

        last = None
        for attempt in range(1, 4):
            try:
                self.log(f"BLE connect {self.address} (attempt {attempt}) ...")
                self._client = BleakClient(self.address, timeout=25.0)
                await self._client.__aenter__()
                self.mtu = getattr(self._client, "mtu_size", None) or 23
                try:
                    self._client.set_disconnected_callback(
                        lambda c: self.log("!! BLE link lost (the watch dropped us)"))
                except Exception:
                    pass

                # NOTE: do not call client.pair() here. Windows refuses to pair
                # with this watch (status 19 = NotReadyToPair) and a half-done
                # link-layer bond leaves the GATT cache unusable. The watch works
                # fine unpaired, as long as no stale Windows record exists.

                # The link is cheap to get but the CCCD write fails with
                # "Unreachable" while the watch is still settling. Tearing the
                # connection down and reconnecting does NOT work, because a watch
                # that has just been connected stops advertising. So retry the
                # notification subscription on the SAME link.
                for k in range(1, 7):
                    try:
                        await asyncio.sleep(0.35)
                        await self._client.start_notify(BLE_NOTIFY, _notify)
                        self.log(f"connected, MTU={self.mtu} (notify on try {k})")
                        return self
                    except Exception as e:
                        last = e
                        self.log(f"  notify try {k} failed: {type(e).__name__}: {e}")
                # the link died for good, fall through and retry from scratch
            except Exception as e:
                last = e
                self.log(f"  connect attempt {attempt} failed: {type(e).__name__}: {e}")
            try:
                await self._client.__aexit__(None, None, None)
            except Exception:
                pass
            await asyncio.sleep(1.5)
        raise last

    async def write(self, data: bytes):
        await self._client.write_gatt_char(BLE_WRITE, data, response=False)

    async def __aexit__(self, *exc):
        try:
            await self._client.stop_notify(BLE_NOTIFY)
        except Exception:
            pass
        await self._client.__aexit__(*exc)
        return False


# --- RFCOMM ---------------------------------------------------------------

_rfcomm_ready = False


def rfcomm_imports():
    """Import the WinRT pieces lazily, with a clear error if a package is missing."""
    global _rfcomm_ready
    from winrt.windows.devices.bluetooth.rfcomm import (
        RfcommDeviceService, RfcommServiceId)
    from winrt.windows.devices.enumeration import (
        DeviceInformation, DeviceInformationKind)
    from winrt.windows.networking.sockets import StreamSocket
    from winrt.windows.storage.streams import DataReader, DataWriter
    _rfcomm_ready = True
    return dict(RfcommDeviceService=RfcommDeviceService, RfcommServiceId=RfcommServiceId,
                DeviceInformation=DeviceInformation, DeviceInformationKind=DeviceInformationKind,
                StreamSocket=StreamSocket, DataReader=DataReader, DataWriter=DataWriter)


def unwrap(obj):
    """pywinrt hands back IAsyncOperation; .get() blocks until it is done."""
    return obj.get() if hasattr(obj, "get") else obj


def find_services(service_uuid=HUAWEI_SDP_UUID, log=print):
    """Every device currently exposing that SDP record. Empty if the watch is
    not discoverable, which for a not-yet-paired watch means it is not on its
    pairing screen."""
    w = rfcomm_imports()
    sid = w["RfcommServiceId"].from_uuid(uuid.UUID(service_uuid))
    selector = w["RfcommDeviceService"].get_device_selector(sid)
    infos = unwrap(w["DeviceInformation"].find_all_async(
        selector, [], w["DeviceInformationKind"].ASSOCIATION_ENDPOINT))
    out = []
    for info in infos:
        try:
            svc = unwrap(w["RfcommDeviceService"].from_id_async(info.id))
        except Exception as e:
            log(f"  {info.name!r}: from_id failed ({type(e).__name__})")
            continue
        addr = ""
        try:
            raw = svc.device.bluetooth_address
            hexs = f"{raw:012X}"
            addr = ":".join(hexs[i:i + 2] for i in range(0, 12, 2))
        except Exception:
            pass
        out.append({
            "id": info.id,
            "name": svc.device.name if svc.device else info.name,
            "address": addr,
            "host": svc.connection_host_name,
            "service": svc.connection_service_name,
        })
    return out


class RfcommTransport:
    def __init__(self, device_id, host_name=None, service_name=None, log=print):
        self.device_id = device_id
        self.host_name = host_name
        self.service_name = service_name
        self.log = log
        self._cb = None
        self._sock = None
        self._reader = None
        self._writer = None
        self._pump_task = None
        self.mtu = 990          # RFCOMM frame payload; watch said sliceSize 1022
        self.closed = False

    def on_data(self, cb):
        self._cb = cb

    async def __aenter__(self):
        w = rfcomm_imports()
        svc = await w["RfcommDeviceService"].from_id_async(self.device_id)
        host = self.host_name or svc.connection_host_name
        port = self.service_name or svc.connection_service_name
        self.log(f"RFCOMM connect {host} / {port} ...")
        self._sock = w["StreamSocket"]()
        await self._sock.connect_async(host, port)
        self.log("RFCOMM connected")
        self._reader = w["DataReader"](self._sock.input_stream)
        self._reader.input_stream_options = 0
        self._writer = w["DataWriter"](self._sock.output_stream)
        self._pump_task = asyncio.create_task(self._pump())
        return self

    async def _pump(self):
        while not self.closed:
            try:
                await self._reader.load_async(4096)
                n = self._reader.unconsumed_buffer_length
                if n == 0:
                    await asyncio.sleep(0.01)
                    continue
                buf = bytearray(n)
                self._reader.read_bytes(buf)
                if self._cb:
                    self._cb(bytes(buf))
            except asyncio.CancelledError:
                return
            except Exception as e:
                if not self.closed:
                    self.log(f"RFCOMM read stopped: {type(e).__name__}: {e}")
                return

    async def write(self, data: bytes):
        self._writer.write_bytes(bytes(data))
        await self._writer.store_async()

    async def __aexit__(self, *exc):
        self.closed = True
        if self._pump_task:
            self._pump_task.cancel()
            try:
                await self._pump_task
            except (asyncio.CancelledError, Exception):
                pass
        try:
            self._sock.close()
        except Exception:
            pass
        return False
