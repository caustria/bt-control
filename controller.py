#!/usr/bin/env python3
"""Long-lived Bluetooth Mesh session used by the web application."""
from __future__ import annotations

import asyncio
import contextlib
import json
import struct
import threading
from pathlib import Path

from bleak import BleakClient

from mesh_proxy import (
    PROXY_DATA_IN,
    PROXY_DATA_OUT,
    MeshClient,
    ProxyBearer,
    find_proxy,
    opcode_bytes,
)


class PersistentLampController:
    """Own one event loop and one reusable Mesh Proxy GATT connection."""

    def __init__(self, mesh_path: str | Path, scan_timeout: float = 15):
        self.mesh_path = Path(mesh_path).expanduser().resolve()
        self.scan_timeout = scan_timeout
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run_loop, name="mesh", daemon=True)
        self._cache_lock = threading.Lock()
        self._cache = {"on": None, "brightness": None, "connected": False}
        self._client: BleakClient | None = None
        self._mesh: MeshClient | None = None
        self._bearer: ProxyBearer | None = None
        self._operation_lock: asyncio.Lock | None = None
        self.thread.start()
        self.refresh_background()

    def _run_loop(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def cached_state(self) -> dict:
        with self._cache_lock:
            return dict(self._cache)

    def _update_cache(self, **values):
        with self._cache_lock:
            self._cache.update(values)

    def submit(self, action: str, value: float | bool | None = None):
        return asyncio.run_coroutine_threadsafe(self._request(action, value), self.loop)

    def call(self, action: str, value: float | bool | None = None, timeout: float = 45):
        return self.submit(action, value).result(timeout=timeout)

    def refresh_background(self):
        future = self.submit("state")

        def consume_result(done):
            with contextlib.suppress(Exception):
                done.result()

        future.add_done_callback(consume_result)
        return future

    async def _disconnect(self):
        client, self._client = self._client, None
        self._mesh = None
        self._bearer = None
        self._update_cache(connected=False)
        if client:
            with contextlib.suppress(Exception):
                if client.is_connected:
                    await client.stop_notify(PROXY_DATA_OUT)
            with contextlib.suppress(Exception):
                await client.disconnect()

    async def _connect(self):
        if self._client and self._client.is_connected and self._mesh:
            return self._mesh

        await self._disconnect()
        db = json.loads(self.mesh_path.read_text())
        device = await find_proxy(db, self.scan_timeout)
        client = BleakClient(device, timeout=25)
        await client.connect()
        try:
            data_in = client.services.get_characteristic(PROXY_DATA_IN)
            data_out = client.services.get_characteristic(PROXY_DATA_OUT)
            if not data_in or not data_out:
                raise RuntimeError("Mesh Proxy Data In/Out characteristics missing")
            bearer = ProxyBearer(client, data_in.max_write_without_response_size or 20)
            await client.start_notify(PROXY_DATA_OUT, bearer.notification)
            mesh = MeshClient(client, bearer, db, self.mesh_path)
            await mesh.setup_proxy_filter()
        except Exception:
            with contextlib.suppress(Exception):
                await client.disconnect()
            raise

        self._client = client
        self._bearer = bearer
        self._mesh = mesh
        self._update_cache(connected=True)
        return mesh

    async def _request(self, action: str, value: float | bool | None):
        if self._operation_lock is None:
            self._operation_lock = asyncio.Lock()
        async with self._operation_lock:
            last_error = None
            for _attempt in range(2):
                try:
                    mesh = await self._connect()
                    return await self._execute(mesh, action, value)
                except Exception as exc:
                    last_error = exc
                    await self._disconnect()
            raise RuntimeError(f"Lamp command failed: {last_error}") from last_error

    async def _execute(self, mesh: MeshClient, action: str, value):
        if action == "state":
            await mesh.send_access(opcode_bytes(0x8201), mesh.app_key)
            on_status = await mesh.receive_access(0x8204, timeout=10)
            await mesh.send_access(opcode_bytes(0x824B), mesh.app_key)
            brightness_status = await mesh.receive_access(0x824E, timeout=10)
            if not on_status or len(brightness_status) < 2:
                raise RuntimeError("Short lamp state response")
            result = {
                "on": bool(on_status[0]),
                "brightness": round(struct.unpack_from("<H", brightness_status)[0] * 100 / 65535),
                "connected": True,
            }
            self._update_cache(**result)
            return result

        if action == "power":
            if not isinstance(value, bool):
                raise ValueError("power requires a boolean")
            tid = mesh.sequence & 0xFF
            await mesh.send_access(opcode_bytes(0x8202) + bytes([int(value), tid]), mesh.app_key)
            status = await mesh.receive_access(0x8204, timeout=10)
            if not status:
                raise RuntimeError("Short Generic OnOff Status")
            confirmed = bool(status[0])
            self._update_cache(on=confirmed, connected=True)
            return {"ok": True, "on": confirmed}

        if action == "brightness":
            if not isinstance(value, (int, float)) or not 0 <= value <= 100:
                raise ValueError("brightness requires a value between 0 and 100")
            raw = round(float(value) * 65535 / 100)
            tid = mesh.sequence & 0xFF
            await mesh.send_access(
                opcode_bytes(0x824C) + struct.pack("<HB", raw, tid), mesh.app_key
            )
            status = await mesh.receive_access(0x824E, timeout=10)
            if len(status) < 2:
                raise RuntimeError("Short Light Lightness Status")
            confirmed = round(struct.unpack_from("<H", status)[0] * 100 / 65535)
            self._update_cache(brightness=confirmed, on=confirmed > 0, connected=True)
            return {"ok": True, "brightness": confirmed}

        raise ValueError(f"Unknown lamp action: {action}")
