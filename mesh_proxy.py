#!/usr/bin/env python3
"""Configure and control a provisioned Bluetooth Mesh light through Proxy GATT."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import struct
from pathlib import Path

from bleak import BleakClient, BleakScanner
from bluetooth_mesh.network.crypto import (
    ApplicationKey, DeviceKey, NetworkKey, aes_ccm_decrypt, aes_ecb,
)
from bluetooth_mesh.network.mesh import (
    AccessMessage, NetworkMessage, Nonce, ProxyConfigMessage, SegmentAckMessage,
)

PROXY_SERVICE = "00001828-0000-1000-8000-00805f9b34fb"
PROXY_DATA_IN = "00002add-0000-1000-8000-00805f9b34fb"
PROXY_DATA_OUT = "00002ade-0000-1000-8000-00805f9b34fb"
TYPE_NETWORK = 0x00
TYPE_BEACON = 0x01
TYPE_PROXY_CONFIG = 0x02


def opcode_bytes(opcode: int) -> bytes:
    if opcode <= 0x7F:
        return bytes([opcode])
    if opcode <= 0xFFFF:
        return opcode.to_bytes(2, "big")
    return opcode.to_bytes(3, "big")


def parse_opcode(pdu: bytes) -> tuple[int, bytes]:
    if not pdu:
        raise ValueError("empty access PDU")
    first = pdu[0]
    if first & 0x80 == 0:
        return first, pdu[1:]
    if first & 0xC0 == 0x80:
        return int.from_bytes(pdu[:2], "big"), pdu[2:]
    return int.from_bytes(pdu[:3], "big"), pdu[3:]


class ProxyBearer:
    def __init__(self, client: BleakClient, write_size: int):
        self.client = client
        self.write_size = max(20, write_size)
        self.queue: asyncio.Queue[tuple[int, bytes]] = asyncio.Queue()
        self._parts: dict[int, bytearray] = {}

    def notification(self, _sender, data: bytearray):
        if not data:
            return
        header = data[0]
        sar, pdu_type = header >> 6, header & 0x3F
        payload = bytes(data[1:])
        if sar == 0:
            self.queue.put_nowait((pdu_type, payload))
        elif sar == 1:
            self._parts[pdu_type] = bytearray(payload)
        elif sar == 2 and pdu_type in self._parts:
            self._parts[pdu_type].extend(payload)
        elif sar == 3 and pdu_type in self._parts:
            self._parts[pdu_type].extend(payload)
            self.queue.put_nowait((pdu_type, bytes(self._parts.pop(pdu_type))))

    async def send(self, pdu_type: int, payload: bytes):
        room = self.write_size - 1
        if len(payload) <= room:
            packets = [bytes([pdu_type]) + payload]
        else:
            chunks = [payload[i:i + room] for i in range(0, len(payload), room)]
            packets = []
            for i, chunk in enumerate(chunks):
                sar = 1 if i == 0 else 3 if i == len(chunks) - 1 else 2
                packets.append(bytes([(sar << 6) | pdu_type]) + chunk)
        for packet in packets:
            await self.client.write_gatt_char(PROXY_DATA_IN, packet, response=False)
            await asyncio.sleep(0.02)


class MeshClient:
    def __init__(self, client: BleakClient, bearer: ProxyBearer, db: dict, path: Path):
        self.client = client
        self.bearer = bearer
        self.db = db
        self.path = path
        self.net_key = NetworkKey(bytes.fromhex(db["net_key"]))
        self.app_key = ApplicationKey(bytes.fromhex(db["app_key"]))
        self.device_key = DeviceKey(bytes.fromhex(db["device"]["device_key"]))
        self.iv_index = db["iv_index"]
        self.src = db["provisioner"]["unicast_address"]
        self.dst = db["device"]["unicast_address"]
        self.sequence = db["provisioner"].get("sequence", 0)
        self.segmented: dict[tuple, dict] = {}

    def persist_sequence(self):
        self.db["provisioner"]["sequence"] = self.sequence
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.db, f, indent=2)
            f.write("\n")
        os.replace(tmp, self.path)

    async def _send_network_message(self, message, key, pdu_type=TYPE_NETWORK):
        packets = list(NetworkMessage(message).pack(
            key, self.net_key, self.sequence, self.iv_index
        ))
        if not packets:
            return
        # Reserve and persist sequence numbers before transmission to prevent reuse.
        self.sequence = packets[-1][0] + 1
        self.persist_sequence()
        for _seq, network_pdu in packets:
            await self.bearer.send(pdu_type, network_pdu)
            await asyncio.sleep(0.04)

    async def setup_proxy_filter(self):
        # Whitelist mode, then add our provisioner unicast address.
        await self._send_network_message(
            ProxyConfigMessage(self.src, 0x00, b"\x00"), self.net_key, TYPE_PROXY_CONFIG
        )
        await asyncio.sleep(0.2)
        await self._send_network_message(
            ProxyConfigMessage(self.src, 0x01, struct.pack(">H", self.src)),
            self.net_key,
            TYPE_PROXY_CONFIG,
        )
        await asyncio.sleep(0.5)

    async def send_access(self, payload: bytes, key):
        await self._send_network_message(
            AccessMessage(self.src, self.dst, 5, payload), key, TYPE_NETWORK
        )

    def decrypt_network(self, network_pdu: bytes):
        nid_expected, encryption_key, privacy_key = self.net_key.encryption_keys
        if len(network_pdu) < 14:
            raise ValueError("short network PDU")
        ivi_nid = network_pdu[0]
        last_iv, nid = ivi_nid >> 7, ivi_nid & 0x7F
        if nid != nid_expected:
            raise KeyError("different network")
        iv_index = self.iv_index if (self.iv_index & 1) == last_iv else self.iv_index - 1
        obfuscated = network_pdu[1:7]
        encrypted = network_pdu[7:]
        privacy_random = b"\x00" * 5 + iv_index.to_bytes(4, "big") + encrypted[:7]
        pecb = aes_ecb(privacy_key, privacy_random)[:6]
        header = bytes(a ^ b for a, b in zip(obfuscated, pecb))
        ctl, ttl = header[0] >> 7, header[0] & 0x7F
        seq = int.from_bytes(header[1:4], "big")
        src = int.from_bytes(header[4:6], "big")
        nonce = Nonce(src, 0, ttl, ctl).network(seq, iv_index)
        decrypted = aes_ccm_decrypt(
            encryption_key, nonce, encrypted, tag_length=8 if ctl else 4
        )
        dst = int.from_bytes(decrypted[:2], "big")
        return iv_index, ctl, ttl, seq, src, dst, decrypted[2:]

    async def _ack_segments(self, node_src: int, seq_zero: int, seg_n: int):
        ack = SegmentAckMessage(
            self.src, node_src, 5, seq_zero, set(range(seg_n + 1))
        )
        await self._send_network_message(ack, self.net_key, TYPE_NETWORK)

    async def decode_network_access(self, network_pdu: bytes):
        iv, ctl, ttl, seq, src, dst, lower = self.decrypt_network(network_pdu)
        if ctl:
            return None
        seg = lower[0] >> 7
        akf = (lower[0] >> 6) & 1
        aid = lower[0] & 0x3F
        key = self.app_key if akf else self.device_key
        if akf and aid != self.app_key.aid:
            return None
        if not seg:
            upper = lower[1:]
            nonce = (Nonce(src, dst, ttl, False).application if akf else
                     Nonce(src, dst, ttl, False).device)(seq, iv, False)
            return aes_ccm_decrypt(key.bytes, nonce, upper, tag_length=4)

        if len(lower) < 5:
            return None
        value = int.from_bytes(lower[1:4], "big")
        szmic = (value >> 23) & 1
        seq_zero = (value >> 10) & 0x1FFF
        seg_o = (value >> 5) & 0x1F
        seg_n = value & 0x1F
        ident = (src, dst, seq_zero, akf, aid)
        state = self.segmented.setdefault(ident, {
            "parts": {}, "seg_n": seg_n, "szmic": szmic,
            "transport_seq": seq - seg_o, "ttl": ttl, "iv": iv,
        })
        state["parts"][seg_o] = lower[4:]
        state["transport_seq"] = min(state["transport_seq"], seq - seg_o)
        if len(state["parts"]) < seg_n + 1:
            return None
        upper = b"".join(state["parts"][i] for i in range(seg_n + 1))
        await self._ack_segments(src, seq_zero, seg_n)
        self.segmented.pop(ident, None)
        nonce = (Nonce(src, dst, ttl, False).application if akf else
                 Nonce(src, dst, ttl, False).device)(state["transport_seq"], iv, bool(szmic))
        return aes_ccm_decrypt(key.bytes, nonce, upper, tag_length=8 if szmic else 4)

    async def receive_access(self, expected: int, timeout=20) -> bytes:
        async with asyncio.timeout(timeout):
            while True:
                pdu_type, payload = await self.bearer.queue.get()
                if pdu_type != TYPE_NETWORK:
                    continue
                try:
                    access = await self.decode_network_access(payload)
                except (KeyError, ValueError):
                    continue
                if not access:
                    continue
                opcode, params = parse_opcode(access)
                print(f"Received access opcode 0x{opcode:x}")
                if opcode == expected:
                    return params


def parse_composition(params: bytes):
    if not params or params[0] != 0:
        raise RuntimeError("Unsupported Composition Data page")
    data = memoryview(params)[1:]
    if len(data) < 10:
        raise RuntimeError("Short Composition Data")
    cid, pid, vid, crpl, features = struct.unpack_from("<HHHHH", data, 0)
    offset = 10
    elements = []
    while offset < len(data):
        if offset + 4 > len(data):
            raise RuntimeError("Truncated element header")
        location, num_sig, num_vendor = struct.unpack_from("<HBB", data, offset)
        offset += 4
        sig_models = []
        for _ in range(num_sig):
            sig_models.append(struct.unpack_from("<H", data, offset)[0])
            offset += 2
        vendor_models = []
        for _ in range(num_vendor):
            vendor_models.append(struct.unpack_from("<HH", data, offset))
            offset += 4
        elements.append({"location": location, "sig_models": sig_models,
                         "vendor_models": vendor_models})
    return {"cid": cid, "pid": pid, "vid": vid, "crpl": crpl,
            "features": features, "elements": elements}


async def find_proxy(db: dict, timeout: float):
    wanted_address = db["device"].get("bluetooth_address", "").upper()
    network_id = NetworkKey(bytes.fromhex(db["net_key"])).network_id

    def match(device, adv):
        service_data = {k.lower(): v for k, v in (adv.service_data or {}).items()}
        value = service_data.get(PROXY_SERVICE)
        network_match = value and len(value) >= 9 and value[0] == 0 and value[1:9] == network_id
        return network_match or (
            device.address.upper() == wanted_address and
            PROXY_SERVICE in {u.lower() for u in (adv.service_uuids or [])}
        )

    print("Scanning for the provisioned Mesh Proxy…")
    device = await BleakScanner.find_device_by_filter(match, timeout=timeout)
    if not device:
        raise RuntimeError("Provisioned Mesh Proxy not found")
    print(f"Found proxy {device.address}")
    return device


async def run(args):
    path = Path(args.mesh).expanduser().resolve()
    db = json.loads(path.read_text())
    device = await find_proxy(db, args.scan_timeout)
    async with BleakClient(device, timeout=25) as client:
        data_in = client.services.get_characteristic(PROXY_DATA_IN)
        data_out = client.services.get_characteristic(PROXY_DATA_OUT)
        if not data_in or not data_out:
            raise RuntimeError("Mesh Proxy Data In/Out characteristics missing")
        bearer = ProxyBearer(client, data_in.max_write_without_response_size or 20)
        await client.start_notify(PROXY_DATA_OUT, bearer.notification)
        mesh = MeshClient(client, bearer, db, path)
        await mesh.setup_proxy_filter()

        if args.action == "configure":
            print("Requesting Composition Data")
            await mesh.send_access(opcode_bytes(0x8008) + b"\x00", mesh.device_key)
            composition_params = await mesh.receive_access(0x02, timeout=30)
            composition = parse_composition(composition_params)
            db["device"]["composition"] = composition
            mesh.persist_sequence()
            print("Composition:", json.dumps(composition, indent=2))

            print("Adding application key")
            key_indexes = b"\x00\x00\x00"  # NetKeyIndex 0, AppKeyIndex 0
            await mesh.send_access(
                opcode_bytes(0x00) + key_indexes + mesh.app_key.bytes,
                mesh.device_key,
            )
            status = await mesh.receive_access(0x8003, timeout=30)
            if not status or status[0] not in (0x00, 0x06):
                raise RuntimeError(f"AppKey Add failed: {status.hex()}")

            bound = []
            for element_offset, element in enumerate(composition["elements"]):
                element_address = mesh.dst + element_offset
                for model_id in element["sig_models"]:
                    if model_id < 0x1000:
                        continue
                    params = struct.pack("<H", element_address) + b"\x00\x00" + struct.pack("<H", model_id)
                    print(f"Binding AppKey to SIG model 0x{model_id:04x} at 0x{element_address:04x}")
                    await mesh.send_access(opcode_bytes(0x803D) + params, mesh.device_key)
                    bind_status = await mesh.receive_access(0x803E, timeout=20)
                    if bind_status and bind_status[0] in (0x00, 0x06):
                        bound.append({"element": element_address, "model": model_id})
                    else:
                        print(f"Bind returned {bind_status.hex()}")
                for vendor_id, model_id in element["vendor_models"]:
                    params = (struct.pack("<H", element_address) + b"\x00\x00" +
                              struct.pack("<HH", vendor_id, model_id))
                    print(f"Binding AppKey to vendor {vendor_id:04x}:{model_id:04x}")
                    await mesh.send_access(opcode_bytes(0x803D) + params, mesh.device_key)
                    bind_status = await mesh.receive_access(0x803E, timeout=20)
                    if bind_status and bind_status[0] in (0x00, 0x06):
                        bound.append({"element": element_address, "vendor": vendor_id, "model": model_id})
            db["device"]["bound_models"] = bound
            mesh.persist_sequence()
            print(f"Bound {len(bound)} model(s)")

        elif args.action in ("get", "on", "off", "toggle-test"):
            if args.action == "get" or args.action == "toggle-test":
                await mesh.send_access(opcode_bytes(0x8201), mesh.app_key)
                status = await mesh.receive_access(0x8204, timeout=15)
                present = status[0] if status else None
                print(f"Generic OnOff present state: {present}")
                if args.action == "get":
                    return
            if args.action == "on":
                desired = 1
            elif args.action == "off":
                desired = 0
            else:
                desired = 0 if present else 1
            tid = mesh.sequence & 0xFF
            await mesh.send_access(opcode_bytes(0x8202) + bytes([desired, tid]), mesh.app_key)
            changed = await mesh.receive_access(0x8204, timeout=15)
            print(f"Set state response: {changed.hex()}")
            if args.action == "toggle-test":
                await asyncio.sleep(1)
                tid = mesh.sequence & 0xFF
                await mesh.send_access(opcode_bytes(0x8202) + bytes([present, tid]), mesh.app_key)
                restored = await mesh.receive_access(0x8204, timeout=15)
                print(f"Restored state response: {restored.hex()}")

        elif args.action in ("brightness-get", "brightness-set"):
            if args.action == "brightness-get":
                await mesh.send_access(opcode_bytes(0x824B), mesh.app_key)
                status = await mesh.receive_access(0x824E, timeout=15)
                if len(status) < 2:
                    raise RuntimeError("Short Light Lightness Status")
                raw = struct.unpack_from("<H", status)[0]
                print(f"Lightness raw: {raw}")
                print(f"Brightness percent: {round(raw * 100 / 65535)}")
            else:
                if args.value is None or not 0 <= args.value <= 100:
                    raise RuntimeError("--value must be between 0 and 100")
                raw = round(args.value * 65535 / 100)
                tid = mesh.sequence & 0xFF
                payload = opcode_bytes(0x824C) + struct.pack("<HB", raw, tid)
                await mesh.send_access(payload, mesh.app_key)
                status = await mesh.receive_access(0x824E, timeout=15)
                if len(status) < 2:
                    raise RuntimeError("Short Light Lightness Status")
                confirmed = struct.unpack_from("<H", status)[0]
                print(f"Brightness set percent: {round(confirmed * 100 / 65535)}")

        await client.stop_notify(PROXY_DATA_OUT)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=(
        "configure", "get", "on", "off", "toggle-test",
        "brightness-get", "brightness-set",
    ))
    parser.add_argument("--value", type=float, help="Brightness percentage (0-100)")
    parser.add_argument("--mesh", default="mesh.json")
    parser.add_argument("--scan-timeout", type=float, default=45)
    args = parser.parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
