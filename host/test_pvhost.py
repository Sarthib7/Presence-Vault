#!/usr/bin/env python3
"""Offline unit tests for host/pvhost.py receipt verification and serial protocol."""

import tempfile
import unittest
from pathlib import Path

from eth_keys import keys
from eth_utils import keccak

import pvhost


def make_receipt(
    session_id: int,
    op: int,
    uptime_ms: int,
    record_id: str,
    record_class: str,
    packet: bytes,
) -> bytes:
    rid = record_id.encode("ascii")
    rcls = record_class.encode("ascii")
    return (
        pvhost.RECEIPT_MAGIC
        + session_id.to_bytes(4, "little")
        + op.to_bytes(4, "little")
        + uptime_ms.to_bytes(8, "little")
        + bytes([len(rid)])
        + rid
        + bytes([len(rcls)])
        + rcls
        + keccak(packet)
    )


class FakeSerial:
    def __init__(self, responses: list[bytes]):
        self._responses = list(responses)
        self._buf = bytearray()
        self.written: list[bytes] = []
        self.closed = False

    def reset_input_buffer(self) -> None:
        self._buf.clear()

    def write(self, data: bytes) -> int:
        self.written.append(data)
        if self._responses:
            self._buf.extend(self._responses.pop(0))
        return len(data)

    def flush(self) -> None:
        pass

    def read(self, n: int) -> bytes:
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def close(self) -> None:
        self.closed = True


class TestPresenceVaultHost(unittest.TestCase):
    def setUp(self) -> None:
        self.priv = keys.PrivateKey(bytes.fromhex("11" * 32))
        self.pub64 = self.priv.public_key.to_bytes()

    def _sign(self, receipt: bytes, add_27: bool = False) -> bytes:
        digest = pvhost.eip191_hash(receipt)
        sig = self.priv.sign_msg_hash(digest)
        v = sig.v + (27 if add_27 else 0)
        return sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big") + bytes([v])

    def test_receipt_parse_and_verify_v01_and_v2728(self) -> None:
        packet = b"\x01" * 12 + b"ciphertext-and-tag"
        receipt = make_receipt(42, 1, 123456, "mem_research", "private", packet)

        parsed = pvhost.parse_receipt(receipt)
        self.assertTrue(parsed["valid_format"])
        self.assertEqual(parsed["session"], 42)
        self.assertEqual(parsed["op"], 1)
        self.assertEqual(parsed["uptime_ms"], 123456)
        self.assertEqual(parsed["record_id"], "mem_research")
        self.assertEqual(parsed["record_class"], "private")
        self.assertEqual(parsed["packet_hash"], keccak(packet).hex())

        for add_27 in (False, True):
            sig65 = self._sign(receipt, add_27=add_27)
            res = pvhost.verify_receipt(self.pub64, pvhost.b64e(sig65), pvhost.b64e(receipt))
            self.assertTrue(res["valid"])
            self.assertEqual(res["signer"], self.priv.public_key.to_checksum_address())

    def test_receipt_rejects_tampering_and_wrong_key(self) -> None:
        packet = b"\x02" * 28
        receipt = make_receipt(7, 2, 999, "mem_secret", "secret", packet)
        sig65 = self._sign(receipt)

        tampered = bytearray(receipt)
        tampered[-1] ^= 0xFF
        res = pvhost.verify_receipt(self.pub64, pvhost.b64e(sig65), pvhost.b64e(bytes(tampered)))
        self.assertFalse(res["valid"])

        other_pub = keys.PrivateKey(bytes.fromhex("22" * 32)).public_key.to_bytes()
        res_wrong_key = pvhost.verify_receipt(other_pub, pvhost.b64e(sig65), pvhost.b64e(receipt))
        self.assertFalse(res_wrong_key["valid"])

    def test_parse_receipt_rejects_malformed(self) -> None:
        self.assertFalse(pvhost.parse_receipt(b"BADMAGIC").get("valid_format"))
        self.assertFalse(pvhost.parse_receipt(pvhost.RECEIPT_MAGIC + b"\x00" * 10).get("valid_format"))
        packet = b"\x03" * 28
        good = make_receipt(1, 1, 1, "id1", "public", packet)
        self.assertFalse(pvhost.parse_receipt(good[:-1]).get("valid_format"))
        self.assertFalse(pvhost.parse_receipt(good + b"\x00").get("valid_format"))

    def test_vault_serial_protocol_and_disconnect(self) -> None:
        packet = b"\xaa" * 12 + b"\xbb" * 24
        packet64 = pvhost.b64e(packet)
        plaintext = b"Sarthi is researching agentic payment infrastructure."
        receipt = make_receipt(99, 1, 5000, "mem_research", "private", packet)
        sig65 = self._sign(receipt)

        fake = FakeSerial(
            [
                f"PV PUBKEY {pvhost.b64e(self.pub64)}\r\n".encode("ascii"),
                f"PV DEC 99 1 {pvhost.b64e(plaintext)} {pvhost.b64e(sig65)} {pvhost.b64e(receipt)}\r\n".encode("ascii"),
                b"PV CLOSE OK\r\n",
                b"PV ERR LOCKED\r\n",
            ]
        )
        vault = pvhost.VaultSerial.__new__(pvhost.VaultSerial)
        vault.ser = fake

        pub = vault.pubkey()
        self.assertEqual(pub, self.pub64)

        dec = vault.decrypt("mem_research", "private", packet64, touch_secret=False)
        self.assertEqual(dec["session"], 99)
        self.assertEqual(dec["op"], 1)
        self.assertEqual(dec["plaintext"], plaintext.decode("utf-8"))
        self.assertEqual(dec["receipt_info"]["packet_hash"], dec["packet_hash"])
        self.assertTrue(pvhost.verify_receipt(pub, dec["signature"], dec["receipt"])["valid"])

        self.assertEqual(vault.close_session(), "PV CLOSE OK")
        with self.assertRaises(ValueError):
            vault.decrypt("mem_research", "private", packet64, touch_secret=False)

        writes_before_disconnect = len(fake.written)
        vault.disconnect()
        self.assertTrue(fake.closed)
        self.assertEqual(len(fake.written), writes_before_disconnect)

    def test_store_roundtrip_and_pick_memory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memories.jsonl"
            records = {
                "mem_research": {"id": "mem_research", "class": "private", "hint": "research", "packet": "AA=="},
                "mem_secret": {"id": "mem_secret", "class": "secret", "hint": "wallet", "packet": "BB=="},
            }
            pvhost.write_records(path, records)
            loaded = pvhost.read_records(path)
            self.assertEqual(loaded, records)
            self.assertEqual(pvhost.pick_memory("What is Sarthi researching?", loaded)["id"], "mem_research")
            self.assertEqual(pvhost.pick_memory("Where is the wallet backup?", loaded)["id"], "mem_secret")


if __name__ == "__main__":
    unittest.main()
