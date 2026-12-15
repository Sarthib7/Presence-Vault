#!/usr/bin/env python3
"""Host client and demo broker for Dabao Presence Vault."""

import argparse
import base64
import json
import os
import re
import sys
import time
from pathlib import Path

import serial
from eth_keys import keys
from eth_utils import keccak
from serial.tools import list_ports

RESPONSE_RE = re.compile(rb"(PV (?:INIT|STATUS|PUBKEY|ENC|OPEN|DEC|CLOSE|ERR)[^\r\n]*)[\r\n]")
VALID_ID = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
VALID_CLASS = {"public", "private", "secret"}
RECEIPT_MAGIC = b"PVRECEIPT1\0"

DEFAULT_STORE = Path(__file__).with_name("memories.jsonl")

DEMO_RECORDS = [
    (
        "mem_editor",
        "public",
        "editor preference",
        "Sarthi prefers Rust for systems projects.",
    ),
    (
        "mem_research",
        "private",
        "current research",
        "Sarthi is researching agentic payment infrastructure.",
    ),
    (
        "mem_secret",
        "secret",
        "test wallet backup hint",
        "The backup hint for the test wallet is stored in the red notebook.",
    ),
]


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def eip191_hash(message: bytes) -> bytes:
    prefix = b"\x19Ethereum Signed Message:\n" + str(len(message)).encode("ascii")
    return keccak(prefix + message)


def verify_receipt(public_key64: bytes, signature64: str, receipt64: str) -> dict:
    signature_bytes = b64d(signature64)
    receipt = b64d(receipt64)
    if len(public_key64) != 64 or len(signature_bytes) != 65:
        return {"valid": False, "reason": "bad key or signature length"}
    v = signature_bytes[64]
    if v >= 27:
        v -= 27
    r = int.from_bytes(signature_bytes[:32], "big")
    s = int.from_bytes(signature_bytes[32:64], "big")
    try:
        signature = keys.Signature(vrs=(v, r, s))
        public_key = keys.PublicKey(public_key64)
        valid = public_key.verify_msg_hash(eip191_hash(receipt), signature)
        return {"valid": valid, "signer": public_key.to_checksum_address()}
    except Exception as error:
        return {"valid": False, "reason": str(error)}


def parse_receipt(receipt: bytes) -> dict:
    if not receipt.startswith(RECEIPT_MAGIC):
        return {"valid_format": False}
    pos = len(RECEIPT_MAGIC)
    if len(receipt) < pos + 16 + 2 + 32:
        return {"valid_format": False}
    session = int.from_bytes(receipt[pos:pos + 4], "little")
    op = int.from_bytes(receipt[pos + 4:pos + 8], "little")
    uptime = int.from_bytes(receipt[pos + 8:pos + 16], "little")
    pos += 16
    id_len = receipt[pos]
    pos += 1
    if pos + id_len + 1 > len(receipt):
        return {"valid_format": False}
    record_id = receipt[pos:pos + id_len].decode("utf-8", "replace")
    pos += id_len
    class_len = receipt[pos]
    pos += 1
    if pos + class_len + 32 != len(receipt):
        return {"valid_format": False}
    record_class = receipt[pos:pos + class_len].decode("utf-8", "replace")
    pos += class_len
    packet_hash = receipt[pos:pos + 32].hex()
    return {
        "valid_format": True,
        "session": session,
        "op": op,
        "uptime_ms": uptime,
        "record_id": record_id,
        "record_class": record_class,
        "packet_hash": packet_hash,
    }


def find_port() -> str:
    ports = list(list_ports.comports())
    for port in ports:
        device = port.device
        if "usbmodem" in device or "usbserial" in device:
            return device
    choices = ", ".join(p.device for p in ports) or "none"
    raise SystemExit(f"No Dabao serial port found. Visible ports: {choices}")


class VaultSerial:
    def __init__(self, port: str, baud: int = 115200):
        self.ser = serial.Serial(port, baudrate=baud, timeout=0.1)
        time.sleep(0.3)

    def disconnect(self) -> None:
        self.ser.close()

    def command(self, line: str, timeout: float = 8.0) -> str:
        self.ser.reset_input_buffer()
        self.ser.write(line.encode("utf-8") + b"\n")
        self.ser.flush()
        started = time.monotonic()
        data = bytearray()
        while time.monotonic() - started < timeout:
            chunk = self.ser.read(256)
            if chunk:
                data.extend(chunk)
                match = RESPONSE_RE.search(bytes(data))
                if match:
                    return match.group(1).decode("utf-8", "replace")
            time.sleep(0.02)
        tail = bytes(data)[-1000:].decode("utf-8", "replace")
        raise TimeoutError(f"Timed out waiting for PV response to {line!r}. Tail: {tail}")

    def init(self) -> str:
        return self.command("pv init")

    def status(self) -> str:
        return self.command("pv status")

    def pubkey(self) -> bytes:
        response = self.command("pv pubkey")
        parts = response.split()
        if len(parts) < 3 or parts[1] != "PUBKEY":
            raise ValueError(f"Unexpected pubkey response: {response}")
        return b64d(parts[2])

    def encrypt(self, record_id: str, record_class: str, plaintext: str) -> str:
        plain64 = b64e(plaintext.encode("utf-8"))
        response = self.command(f"pv enc {record_id} {record_class} {plain64}", timeout=12.0)
        parts = response.split()
        if len(parts) < 3 or parts[1] != "ENC":
            raise ValueError(f"Unexpected encrypt response: {response}")
        return parts[2]

    def open(self, ttl_ms: int, max_ops: int) -> str:
        print("Touch and release the Dabao captouch pin now.")
        return self.command(f"pv open {ttl_ms} {max_ops}", timeout=25.0)

    def decrypt(self, record_id: str, record_class: str, packet64: str, touch_secret: bool = True) -> dict:
        if record_class == "secret" and touch_secret:
            print("Touch and release the Dabao captouch pin to decrypt the secret record.")
        response = self.command(f"pv dec {record_id} {record_class} {packet64}", timeout=25.0)
        parts = response.split()
        if len(parts) < 7 or parts[1] != "DEC":
            raise ValueError(f"Unexpected decrypt response: {response}")
        plaintext_bytes = b64d(parts[4])
        receipt_raw = b64d(parts[6])
        return {
            "session": int(parts[2]),
            "op": int(parts[3]),
            "plaintext": plaintext_bytes.decode("utf-8"),
            "plaintext_hash": keccak(plaintext_bytes).hex(),
            "packet_hash": keccak(b64d(packet64)).hex(),
            "signature": parts[5],
            "receipt": parts[6],
            "receipt_info": parse_receipt(receipt_raw),
        }

    def close_session(self) -> str:
        return self.command("pv close")


def read_records(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    records = {}
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                item = json.loads(line)
                records[item["id"]] = item
    return records


def write_records(path: Path, records: dict[str, dict]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for item in records.values():
            handle.write(json.dumps(item, sort_keys=True) + "\n")


def valid_record(record_id: str, record_class: str) -> None:
    if not VALID_ID.match(record_id):
        raise SystemExit("Record id must use 1-32 letters, digits, underscore or hyphen.")
    if record_class not in VALID_CLASS:
        raise SystemExit("Record class must be public, private or secret.")


def ensure_init(vault: VaultSerial) -> None:
    status = vault.status()
    print(status)
    if "init=1" not in status:
        print(vault.init())


def pick_memory(query: str, records: dict[str, dict]) -> dict:
    lower = query.lower()
    if "backup" in lower or "wallet" in lower or "secret" in lower:
        wanted = "mem_secret"
    elif "research" in lower or "agent" in lower or "payment" in lower:
        wanted = "mem_research"
    elif "editor" in lower or "rust" in lower:
        wanted = "mem_editor"
    else:
        wanted = next(iter(records), None)
    if wanted not in records:
        raise SystemExit(f"No memory record found for query: {query}")
    return records[wanted]


def print_decryption(result: dict, public_key: bytes) -> None:
    verification = verify_receipt(public_key, result["signature"], result["receipt"])
    print(f"agent answer: {result['plaintext']}")
    print(f"receipt valid: {verification.get('valid')} signer: {verification.get('signer')}")
    info = result["receipt_info"]
    if info.get("valid_format"):
        hash_matches = info["packet_hash"] == result["packet_hash"]
        print(
            f"receipt session={info['session']} op={info['op']} "
            f"record={info['record_id']} hash_matches={hash_matches}"
        )
    if not verification.get("valid"):
        raise SystemExit(f"receipt verification failed: {verification}")


def cmd_encrypt(args: argparse.Namespace) -> None:
    valid_record(args.id, args.record_class)
    vault = VaultSerial(args.port or find_port())
    try:
        packet = vault.encrypt(args.id, args.record_class, args.text)
    finally:
        vault.disconnect()
    path = Path(args.store)
    records = read_records(path)
    records[args.id] = {
        "id": args.id,
        "class": args.record_class,
        "hint": args.hint or args.id,
        "packet": packet,
        "created_unix": int(time.time()),
    }
    write_records(path, records)
    print(f"stored {args.id}: ciphertext_bytes={len(b64d(packet))}")


def decrypt_record(vault: VaultSerial, record: dict) -> dict:
    return vault.decrypt(record["id"], record["class"], record["packet"])


def cmd_decrypt(args: argparse.Namespace) -> None:
    records = read_records(Path(args.store))
    if args.id not in records:
        raise SystemExit(f"Unknown record id: {args.id}")
    vault = VaultSerial(args.port or find_port())
    try:
        public_key = vault.pubkey()
        result = decrypt_record(vault, records[args.id])
    finally:
        vault.disconnect()
    print_decryption(result, public_key)


def cmd_status(args: argparse.Namespace) -> None:
    vault = VaultSerial(args.port or find_port())
    try:
        print(vault.status())
    finally:
        vault.disconnect()


def cmd_pubkey(args: argparse.Namespace) -> None:
    vault = VaultSerial(args.port or find_port())
    try:
        public_key = vault.pubkey()
        print(f"public_key_base64={b64e(public_key)}")
        print(f"ethereum_address={keys.PublicKey(public_key).to_checksum_address()}")
    finally:
        vault.disconnect()


def cmd_init(args: argparse.Namespace) -> None:
    vault = VaultSerial(args.port or find_port())
    try:
        print(vault.init())
    finally:
        vault.disconnect()


def cmd_open(args: argparse.Namespace) -> None:
    vault = VaultSerial(args.port or find_port())
    try:
        print(vault.open(args.ttl_ms, args.max_ops))
    finally:
        vault.disconnect()


def cmd_close(args: argparse.Namespace) -> None:
    vault = VaultSerial(args.port or find_port())
    try:
        print(vault.close_session())
    finally:
        vault.disconnect()


def cmd_ask(args: argparse.Namespace) -> None:
    records = read_records(Path(args.store))
    record = pick_memory(args.query, records)
    print(f"broker selected {record['id']} ({record['class']}) using public hint: {record['hint']}")
    vault = VaultSerial(args.port or find_port())
    try:
        public_key = vault.pubkey()
        result = decrypt_record(vault, record)
    finally:
        vault.disconnect()
    print_decryption(result, public_key)


def cmd_demo(args: argparse.Namespace) -> None:
    path = Path(args.store)
    vault = VaultSerial(args.port or find_port())
    try:
        ensure_init(vault)
        public_key = vault.pubkey()
        print(f"vault signer: {keys.PublicKey(public_key).to_checksum_address()}")
        records = read_records(path) if not args.reset_store else {}
        for record_id, record_class, hint, plaintext in DEMO_RECORDS:
            packet = vault.encrypt(record_id, record_class, plaintext)
            records[record_id] = {
                "id": record_id,
                "class": record_class,
                "hint": hint,
                "packet": packet,
                "created_unix": int(time.time()),
            }
        write_records(path, records)

        print("\n1. Stored memory is ciphertext.")
        for record in records.values():
            print(f"  {record['id']} [{record['class']}]: {record['packet'][:72]}...")

        print("\n2. The agent asks before a session is open.")
        record = records["mem_research"]
        try:
            vault.decrypt(record["id"], record["class"], record["packet"], touch_secret=False)
            print("unexpected result: locked memory decrypted")
        except (TimeoutError, ValueError) as error:
            print(f"decryption refused: {error}")

        print("\n3. Open a bounded session: 30 seconds, 3 decryptions.")
        print(vault.open(30_000, 3))

        print("\n4. The agent retrieves the private memory.")
        result = vault.decrypt(record["id"], record["class"], record["packet"], touch_secret=False)
        print_decryption(result, public_key)

        print("\n5. A secret memory needs fresh physical presence.")
        secret = records["mem_secret"]
        result = decrypt_record(vault, secret)
        print_decryption(result, public_key)

        print("\n6. Close the vault.")
        print(vault.close_session())

        print("\n7. Verify requests fail closed after session close.")
        try:
            vault.decrypt(record["id"], record["class"], record["packet"], touch_secret=False)
            print("unexpected result: closed vault decrypted")
        except (TimeoutError, ValueError) as error:
            print(f"decryption refused: {error}")
        print("demo complete")
    finally:
        vault.disconnect()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Dabao Presence Vault host client")
    parser.add_argument("--port", default=os.environ.get("PV_PORT"), help="serial device path")
    parser.add_argument("--store", default=str(DEFAULT_STORE), help="memory JSONL path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ports", help="list serial ports")
    sub.add_parser("init", help="initialize the vault keys")
    sub.add_parser("status", help="read vault status")
    sub.add_parser("pubkey", help="print the vault receipt public key")
    sub.add_parser("close", help="close the active session")

    open_p = sub.add_parser("open", help="open a bounded session after touch")
    open_p.add_argument("ttl_ms", type=int)
    open_p.add_argument("max_ops", type=int)

    enc_p = sub.add_parser("encrypt", help="encrypt one memory record")
    enc_p.add_argument("id")
    enc_p.add_argument("record_class", choices=sorted(VALID_CLASS))
    enc_p.add_argument("text")
    enc_p.add_argument("--hint")

    dec_p = sub.add_parser("decrypt", help="decrypt one stored memory record")
    dec_p.add_argument("id")

    ask_p = sub.add_parser("ask", help="run the mock agent memory query")
    ask_p.add_argument("query")

    demo_p = sub.add_parser("demo", help="run the guided hackathon demo")
    demo_p.add_argument("--reset-store", action="store_true")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.cmd == "ports":
        for port in list_ports.comports():
            print(f"{port.device}: {port.description}")
        return
    if args.cmd == "init":
        cmd_init(args)
    elif args.cmd == "status":
        cmd_status(args)
    elif args.cmd == "pubkey":
        cmd_pubkey(args)
    elif args.cmd == "close":
        cmd_close(args)
    elif args.cmd == "open":
        cmd_open(args)
    elif args.cmd == "encrypt":
        cmd_encrypt(args)
    elif args.cmd == "decrypt":
        cmd_decrypt(args)
    elif args.cmd == "ask":
        cmd_ask(args)
    elif args.cmd == "demo":
        cmd_demo(args)


if __name__ == "__main__":
    main()
