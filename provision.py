#!/usr/bin/env python3
"""Provision one unprovisioned Bluetooth SIG Mesh node over PB-GATT.

Creates a fresh mesh and stores all generated credentials in mesh.json (mode 0600).
This performs standard provisioning; it does not brute-force authentication.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import struct
from pathlib import Path

from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

PROV_SERVICE = "00001827-0000-1000-8000-00805f9b34fb"
PROV_DATA_IN = "00002adb-0000-1000-8000-00805f9b34fb"
PROV_DATA_OUT = "00002adc-0000-1000-8000-00805f9b34fb"
PROXY_TYPE_PROVISIONING = 0x03

PDU_INVITE = 0x00
PDU_CAPABILITIES = 0x01
PDU_START = 0x02
PDU_PUBLIC_KEY = 0x03
PDU_INPUT_COMPLETE = 0x04
PDU_CONFIRMATION = 0x05
PDU_RANDOM = 0x06
PDU_DATA = 0x07
PDU_COMPLETE = 0x08
PDU_FAILED = 0x09

PDU_NAMES = {
    PDU_INVITE: "Invite", PDU_CAPABILITIES: "Capabilities",
    PDU_START: "Start", PDU_PUBLIC_KEY: "Public Key",
    PDU_INPUT_COMPLETE: "Input Complete", PDU_CONFIRMATION: "Confirmation",
    PDU_RANDOM: "Random", PDU_DATA: "Data", PDU_COMPLETE: "Complete",
    PDU_FAILED: "Failed",
}


def aes_cmac(key: bytes, message: bytes) -> bytes:
    c = cmac.CMAC(algorithms.AES(key))
    c.update(message)
    return c.finalize()


def s1(message: bytes) -> bytes:
    return aes_cmac(b"\x00" * 16, message)


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    t = aes_cmac(salt, n)
    return aes_cmac(t, p)


class ProvisioningBearer:
    def __init__(self, client: BleakClient, write_size: int):
        self.client = client
        self.write_size = max(20, write_size)
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._incoming = bytearray()
        self._incoming_type: int | None = None

    def notification(self, _sender, data: bytearray):
        if not data:
            return
        header = data[0]
        sar, pdu_type = header >> 6, header & 0x3F
        fragment = bytes(data[1:])
        if pdu_type != PROXY_TYPE_PROVISIONING:
            return
        if sar == 0:  # complete
            self.queue.put_nowait(fragment)
        elif sar == 1:  # first
            self._incoming_type = pdu_type
            self._incoming = bytearray(fragment)
        elif sar == 2 and self._incoming_type == pdu_type:  # continuation
            self._incoming.extend(fragment)
        elif sar == 3 and self._incoming_type == pdu_type:  # last
            self._incoming.extend(fragment)
            self.queue.put_nowait(bytes(self._incoming))
            self._incoming.clear()
            self._incoming_type = None

    async def send(self, provisioning_pdu: bytes):
        room = self.write_size - 1
        if len(provisioning_pdu) <= room:
            packets = [bytes([PROXY_TYPE_PROVISIONING]) + provisioning_pdu]
        else:
            packets = []
            chunks = [provisioning_pdu[i:i + room] for i in range(0, len(provisioning_pdu), room)]
            for index, chunk in enumerate(chunks):
                if index == 0:
                    sar = 1
                elif index == len(chunks) - 1:
                    sar = 3
                else:
                    sar = 2
                packets.append(bytes([(sar << 6) | PROXY_TYPE_PROVISIONING]) + chunk)
        for packet in packets:
            await self.client.write_gatt_char(PROV_DATA_IN, packet, response=False)
            await asyncio.sleep(0.03)

    async def receive(self, expected: int | tuple[int, ...], timeout: float = 20) -> bytes:
        if isinstance(expected, int):
            expected = (expected,)
        while True:
            pdu = await asyncio.wait_for(self.queue.get(), timeout=timeout)
            if not pdu:
                continue
            opcode = pdu[0]
            print(f"Received {PDU_NAMES.get(opcode, hex(opcode))}")
            if opcode == PDU_FAILED:
                reason = pdu[1] if len(pdu) > 1 else -1
                raise RuntimeError(f"Device rejected provisioning, error 0x{reason:02x}")
            if opcode in expected:
                return pdu


async def find_target(address: str | None, timeout: float):
    wanted = address.upper() if address else None

    def match(device, adv):
        uuids = {u.lower() for u in (adv.service_uuids or [])}
        return (wanted and device.address.upper() == wanted) or PROV_SERVICE in uuids

    print("Scanning for an unprovisioned Mesh node…")
    device = await BleakScanner.find_device_by_filter(match, timeout=timeout)
    if not device:
        raise RuntimeError("No Mesh Provisioning (0x1827) device found; re-enter pairing mode")
    print(f"Found {device.address} ({device.name or 'unnamed'})")
    return device


async def provision(args):
    output = Path(args.output).expanduser().resolve()
    if output.exists() and not args.overwrite:
        raise RuntimeError(f"Refusing to overwrite existing mesh credentials: {output}")

    device = await find_target(args.address, args.scan_timeout)
    async with BleakClient(device, timeout=25) as client:
        print("Connected over PB-GATT")
        services = client.services
        data_in = services.get_characteristic(PROV_DATA_IN)
        data_out = services.get_characteristic(PROV_DATA_OUT)
        if not data_in or not data_out:
            raise RuntimeError("Provisioning Data In/Out characteristics were not exposed")
        write_size = getattr(data_in, "max_write_without_response_size", 20) or 20
        print(f"Provisioning bearer write size: {write_size}")
        bearer = ProvisioningBearer(client, write_size)
        await client.start_notify(PROV_DATA_OUT, bearer.notification)

        attention = bytes([0])
        invite_pdu = bytes([PDU_INVITE]) + attention
        print("Sending Invite")
        await bearer.send(invite_pdu)
        capabilities_pdu = await bearer.receive(PDU_CAPABILITIES)
        if len(capabilities_pdu) != 12:
            raise RuntimeError(f"Invalid Capabilities length {len(capabilities_pdu)}")
        caps = capabilities_pdu[1:]
        elements = caps[0]
        algorithms_supported = int.from_bytes(caps[1:3], "big")
        if not algorithms_supported & 0x0001:
            raise RuntimeError("Device does not support FIPS P-256 provisioning")
        print(f"Capabilities: {elements} element(s), algorithms=0x{algorithms_supported:04x}")

        # FIPS P-256, no OOB public key, no authentication OOB.
        start_values = bytes([0, 0, 0, 0, 0])
        start_pdu = bytes([PDU_START]) + start_values
        print("Sending Start (No OOB authentication)")
        await bearer.send(start_pdu)

        private_key = ec.generate_private_key(ec.SECP256R1())
        pub = private_key.public_key().public_numbers()
        provisioner_public = pub.x.to_bytes(32, "big") + pub.y.to_bytes(32, "big")
        print("Exchanging ECDH public keys")
        await bearer.send(bytes([PDU_PUBLIC_KEY]) + provisioner_public)
        device_public_pdu = await bearer.receive(PDU_PUBLIC_KEY)
        if len(device_public_pdu) != 65:
            raise RuntimeError(f"Invalid device Public Key length {len(device_public_pdu)}")
        device_public = device_public_pdu[1:]
        x = int.from_bytes(device_public[:32], "big")
        y = int.from_bytes(device_public[32:], "big")
        peer = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        ecdh_secret = private_key.exchange(ec.ECDH(), peer)

        confirmation_inputs = attention + caps + start_values + provisioner_public + device_public
        confirmation_salt = s1(confirmation_inputs)
        confirmation_key = k1(ecdh_secret, confirmation_salt, b"prck")
        provisioner_random = secrets.token_bytes(16)
        auth_value = b"\x00" * 16
        provisioner_confirmation = aes_cmac(
            confirmation_key, provisioner_random + auth_value
        )
        print("Exchanging confirmation values")
        await bearer.send(bytes([PDU_CONFIRMATION]) + provisioner_confirmation)
        device_confirmation_pdu = await bearer.receive(PDU_CONFIRMATION)
        if len(device_confirmation_pdu) != 17:
            raise RuntimeError("Invalid device Confirmation")

        print("Exchanging random values")
        await bearer.send(bytes([PDU_RANDOM]) + provisioner_random)
        device_random_pdu = await bearer.receive(PDU_RANDOM)
        if len(device_random_pdu) != 17:
            raise RuntimeError("Invalid device Random")
        device_random = device_random_pdu[1:]
        expected_device_confirmation = aes_cmac(
            confirmation_key, device_random + auth_value
        )
        if not secrets.compare_digest(device_confirmation_pdu[1:], expected_device_confirmation):
            raise RuntimeError("Device confirmation verification failed")
        print("Device authentication confirmed")

        provisioning_salt = s1(confirmation_salt + provisioner_random + device_random)
        session_key = k1(ecdh_secret, provisioning_salt, b"prsk")
        session_nonce = k1(ecdh_secret, provisioning_salt, b"prsn")[3:]
        device_key = k1(ecdh_secret, provisioning_salt, b"prdk")

        net_key = secrets.token_bytes(16)
        app_key = secrets.token_bytes(16)
        net_key_index = 0
        iv_index = 0
        flags = 0
        unicast = args.unicast
        provisioning_data = (
            net_key
            + net_key_index.to_bytes(2, "big")
            + bytes([flags])
            + iv_index.to_bytes(4, "big")
            + unicast.to_bytes(2, "big")
        )
        encrypted = AESCCM(session_key, tag_length=8).encrypt(
            session_nonce, provisioning_data, None
        )
        print(f"Assigning unicast address 0x{unicast:04x}")
        await bearer.send(bytes([PDU_DATA]) + encrypted)
        await bearer.receive(PDU_COMPLETE, timeout=30)
        print("Provisioning complete")

        record = {
            "format": 1,
            "network_name": "bt-mesh",
            "device": {
                "bluetooth_address": device.address,
                "uuid": args.device_uuid,
                "unicast_address": unicast,
                "element_count": elements,
                "device_key": device_key.hex(),
            },
            "provisioner": {"unicast_address": 1, "sequence": 0},
            "net_key": net_key.hex(),
            "net_key_index": net_key_index,
            "app_key": app_key.hex(),
            "app_key_index": 0,
            "iv_index": iv_index,
            "iv_update": False,
            "key_refresh": False,
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(record, f, indent=2)
            f.write("\n")
        print(f"Credentials saved securely to {output}")
        await client.stop_notify(PROV_DATA_OUT)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", help="Bluetooth address; otherwise first 0x1827 node")
    parser.add_argument("--output", default="mesh.json")
    parser.add_argument("--unicast", type=lambda x: int(x, 0), default=0x0002)
    parser.add_argument("--device-uuid", default=None)
    parser.add_argument("--scan-timeout", type=float, default=45)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    asyncio.run(provision(args))


if __name__ == "__main__":
    main()
