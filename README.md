# Presence Vault

Presence Vault is a physical access-control oracle for AI memory on Baochip Dabao.

The host stores encrypted memory records. The Dabao board holds the wrapped vault and receipt signing keys. A touch on the board opens a bounded decryption session. The board decrypts one record at a time and returns an Ethereum-compatible signed access receipt. The host never receives the vault key in plaintext.

## Demo video

TODO: add the public video link before submission.

## Why this exists

AI agents need memory. Persistent memory creates a privacy risk. Malware on the host can copy a software key. A cloud key service adds a remote trust dependency.

Presence Vault uses a local hardware boundary:

1. Ciphertext stays on the host.
2. Key material stays wrapped inside open silicon.
3. Physical touch opens a short session with a time limit and an operation limit.
4. Secret records require a fresh touch right before decryption.
5. Every decryption returns a secp256k1 signed receipt bound to the ciphertext hash.

## Architecture

```text
+----------------+
| AI agent       |
+-------+--------+
        | memory query
        v
+----------------+
| host broker    |
| memories.jsonl |
+-------+--------+
        | encrypted record
        v
+----------------+
| Dabao console  |
| pv command     |
|                |
| TRNG           |
| keystore (KWP) |
| AES-GCM-SIV    |
| secp256k1      |
| BIO captouch   |
| session policy |
+----------------+
        |
        v
 plaintext + signed receipt
```

The demo broker selects records by public hints. It does not implement vector search or a live LLM integration.

## Security model

### Protected

- Copying the memory store does not expose plaintext memory bodies.
- A closed vault refuses every decryption request.
- A reboot or power loss clears RAM and closes every active session.
- Each session enforces a TTL (1 to 300 seconds) and an operation cap (1 to 32 decryptions).
- Changing record metadata breaks AES-256-GCM-SIV authentication.
- A `secret` record requires a fresh touch right before decryption, and the board re-checks session expiry after the touch.
- Receipts commit to `keccak256(packet)` (the ciphertext packet) instead of plaintext so an audit log cannot be used as a dictionary oracle.

### Not protected

- The host can copy plaintext after the board returns it.
- A compromised host can use an open session until the TTL or operation cap runs out.
- Capacitive touch proves physical presence. It does not prove identity.
- Dabao has no trusted display. The board cannot show which record the host asked for.
- An attacker who holds both the board and the ciphertext can touch the board.
- Public hints and ciphertext sizes remain visible on the host.

These limits are explicit. Presence Vault is a bounded local access oracle, not a biometric authenticator.

## Data format

Each record in `host/memories.jsonl` has:

```text
id: 1-32 ASCII letters, digits, underscore or hyphen
class: public, private or secret
hint: public retrieval hint
packet: base64(12-byte nonce || ciphertext || 16-byte tag)
```

Plaintext is capped at 384 bytes. Associated data binds `"presence-vault-v1\0"`, `record_id`, and `record_class`.

Each decryption also returns a signed receipt:

```text
receipt = "PVRECEIPT1\0" || session_id(u32 LE) || op(u32 LE) || uptime_ms(u64 LE)
          || len(record_id)(u8) || record_id
          || len(record_class)(u8) || record_class
          || keccak256(packet)(32 bytes)
```

The board hashes `receipt` with EIP-191 (`\x19Ethereum Signed Message:\n<len><receipt>`) and signs the Keccak-256 digest with a TRNG-generated secp256k1 key wrapped alongside the AES vault key.

## Firmware commands

```text
pv init
pv status
pv pubkey
pv open <ttl_ms> <max_ops>
pv enc <id> <class> <base64_plaintext>
pv dec <id> <class> <base64_packet>
pv close
```

`pv open` requires touch-and-release on BIO pin 1 (PB1, physical pin 29 on Dabao). `pv dec` requires a fresh touch when `class` is `secret`.

## Build instructions

### 1. Install Rust

Use rustup. Do not use a Homebrew Rust binary for this build.

```sh
rustup toolchain install 1.95.0
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=1.95.0
export CARGO_HOME="$HOME/.cargo"
```

### 2. Fetch Xous

```sh
git clone https://github.com/betrusted-io/xous-core.git
cd xous-core
git checkout v0.10.2
```

### 3. Install Xous target support

```sh
cargo xtask install-toolchain
```

### 4. Apply the Presence Vault patch

From the `xous-core` directory:

```sh
/path/to/Presence-Vault/scripts/apply-patch.sh "$PWD"
```

VERIFIED: `git apply --check firmware/presence-vault.patch` exited 0 (`PATCH_CHECK_OK`) against clean `v0.10.2` files.

### 5. Build the UF2 images

```sh
/path/to/Presence-Vault/scripts/build-dabao.sh "$PWD"
```

VERIFIED: `scripts/build-dabao.sh` exited with `BUILD_EXIT=0` on 15 December 2026 and produced:

```text
target/riscv32imac-unknown-xous-elf/release/loader.uf2  (244K)
target/riscv32imac-unknown-xous-elf/release/xous.uf2    (2.1M)
target/riscv32imac-unknown-xous-elf/release/apps.uf2    (746K)
```

## Flash Dabao

1. Hold `PROG` while plugging the board into USB-C.
2. Confirm `/Volumes/BAOCHIP` is mounted on macOS.
3. Run:

```sh
/path/to/Presence-Vault/scripts/flash-dabao.sh "$PWD"
```

4. Press `PROG` or reset the board.

## Run the host client and offline tests

Install host dependencies:

```sh
python3 -m pip install -r host/requirements.txt
```

Run offline host tests (no board required):

```sh
python3 -m unittest discover -s host -v
```

List serial ports:

```sh
python3 host/pvhost.py ports
```

Run the guided hardware demo:

```sh
python3 host/pvhost.py demo --reset-store
```

Pass `--port` if auto-detection picks another serial device:

```sh
python3 host/pvhost.py --port /dev/cu.usbmodemCHANGE_ME demo --reset-store
```

The demo runs these steps:

1. Initializes the vault keys if needed and fetches the board signing public key.
2. Encrypts three fake memory records.
3. Prints ciphertext from `host/memories.jsonl`.
4. Proves that a closed vault refuses decryption (`PV ERR LOCKED`).
5. Opens a 30 second, 3 operation session after touch.
6. Decrypts one private memory and verifies the signed receipt.
7. Requires a second touch for one secret memory and verifies the signed receipt.
8. Closes the session and proves that a later request fails closed.

Do not put real secrets in the demo records.

## What is new

New in this repository:

- `firmware/pv.rs`: Presence Vault console command, key wrapping, AES-256-GCM-SIV oracle, session policy, and secp256k1 EIP-191 receipt signing.
- `firmware/presence-vault.patch`: complete patch against `xous-core v0.10.2`.
- `host/pvhost.py`: serial host client, receipt verifier, and guided demo broker.
- `host/test_pvhost.py`: offline unit tests for receipt verification and serial framing.
- `scripts/apply-patch.sh`, `scripts/build-dabao.sh`, `scripts/flash-dabao.sh`: patch, build, and flash scripts.

Pre-existing upstream code:

- Xous kernel, loader, and system services (`xous-core v0.10.2`).
- `dabao-console` shell loop and command dispatch.
- Keystore service and AES-KWP key wrapping.
- Dabao TRNG service.
- BIO captouch library (`bio-lib`).
- Baochip AES implementation.

## Silicon features used

- Baochip TRNG through the Xous HAL service (vault key, signing key, nonces, and session IDs).
- Hardware-backed keystore wrapping (AES-KWP over 64 bytes of secret key material).
- RRAM application key slots (`200..203` inside the `APPLICATION` slot range).
- BIO core capacitive touch input on PB1.
- Xous process isolation and the MMU.
- Baochip AES implementation selected by the `bao1x` feature.

One-way counters are not used in this build. Binding receipt sequence numbers to a hardware one-way counter is future work.

## Test status

VERIFIED:

- `cargo check --release --target riscv32imac-unknown-xous-elf --package dabao-console` exited 0.
- `scripts/build-dabao.sh` exited with `BUILD_EXIT=0` and generated `loader.uf2`, `xous.uf2`, and `apps.uf2`.
- `strings` confirmed `PV PUBKEY`, `PV STATUS init=`, `PVRECEIPT1`, `presence-vault-v1`, and `PV INIT OK` in `apps.uf2`.
- `git apply --check firmware/presence-vault.patch` succeeded (`PATCH_CHECK_OK`) on clean `xous-core v0.10.2` files.
- `python3 -m unittest discover -s host -v` passed (`Ran 5 tests ... OK`).

NOT DETERMINED (hardware not flashed yet):

- Capacitive touch calibration and reliability on physical PB1.
- End-to-end encryption, decryption, and receipt verification on a flashed Dabao board.
- Demo video recording.

## AI use disclosure

Devin, an AI coding agent from Cognition, was used for concept exploration, upstream Xous inspection, Rust firmware implementation, Python host client and test implementation, build debugging, and documentation drafting. The human participant chose the project direction and supplied the physical Dabao board. Every test claim in this README is tagged VERIFIED or NOT DETERMINED.

## License

The code and scripts in this repository are released under the MIT license. Upstream Xous components keep their own licenses.
