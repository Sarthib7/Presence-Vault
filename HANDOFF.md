# Presence Vault handoff

Date: 15 December 2026

## Current state

Presence Vault is software complete and publicly pushed. It is not hardware validated.

The board has not been flashed. Do not treat the project as working on Dabao until the hardware test passes.

REPORTED: the hackathon submission deadline is Tuesday 15 December at 9 pm ET.

## Pull request order

The first push placed the full project in one commit on `main`. The review split uses normal git history. It does not rewrite that commit.

Merge in this order:

1. PR #1: reset the monolithic import.
2. PR #2: add the Presence Vault firmware.
3. PR #3: add the host client and receipt verifier.
4. PR #4: add the build and flash scripts.
5. PR #5: add documentation and this handoff.

After PR #1 merges, GitHub may retarget the later stacked PRs automatically. If it does not, retarget each open PR to `main` in the same order. Do not merge later PRs before earlier PRs.

## Verified evidence

VERIFIED: the firmware type check passed for `riscv32imac-unknown-xous-elf` with `CHECK_EXIT=0`.

VERIFIED: the full image build completed with `BUILD_EXIT=0`. The outputs were `loader.uf2` at 244K, `xous.uf2` at 2.1M, and `apps.uf2` at 746K.

VERIFIED: `strings` found `PV PUBKEY`, `PV STATUS init=`, `PVRECEIPT1`, `presence-vault-v1`, and `PV INIT OK` in `apps.uf2`.

VERIFIED: `git apply --check firmware/presence-vault.patch` passed against clean `xous-core v0.10.2` files with `PATCH_CHECK_OK`.

VERIFIED: the offline host tests passed in the split review checkout with `Ran 5 tests ... OK`.

VERIFIED: the public repository exists at `https://github.com/Sarthib7/Presence-Vault` and contains commit `81e6b6d` on `main`.

## Not determined

NOT DETERMINED: capacitive touch reliability on physical PB1.

NOT DETERMINED: end-to-end encryption, decryption, and receipt verification on a flashed Dabao board.

NOT DETERMINED: whether the serial console preserves the longest `PV DEC` response on hardware. The host tests cover long-line framing with a fake serial device, not the physical USB path.

NOT DETERMINED: demo video coverage.

## Hardware test sequence

1. Hold `PROG` while plugging Dabao into USB-C.
2. Confirm that `/Volumes/BAOCHIP` exists.
3. From the `xous-core` build tree, run:

```sh
/path/to/Presence-Vault/scripts/flash-dabao.sh "$PWD"
```

4. Press `PROG` or reset the board.
5. Find the serial device:

```sh
python3 host/pvhost.py ports
```

6. Run the guided demo:

```sh
python3 host/pvhost.py demo --reset-store
```

7. If port detection is wrong, pass the device explicitly:

```sh
python3 host/pvhost.py --port /dev/cu.usbmodemCHANGE_ME demo --reset-store
```

Do not use real secrets in the demo records.

## Expected demo evidence

The demo must show these facts:

1. The memory store contains ciphertext.
2. A closed vault refuses decryption.
3. Touch opens a bounded 30 second, 3 operation session.
4. A private memory decrypts and its signed receipt verifies.
5. A secret memory requires a fresh touch.
6. Closing the session makes later requests fail closed.

If captouch does not trigger, test the upstream `touch` console command before changing Presence Vault. Captouch calibration is the largest hardware risk.

## Security notes

Plaintext can still be copied after the board returns it.

A compromised host can use an active session until expiry or operation exhaustion.

Touch proves presence, not identity.

Dabao has no trusted display.

An attacker with both the board and the ciphertext can touch the board.

Receipts commit to the ciphertext packet hash. They do not contain a plaintext hash.

## Submission work remaining

1. Merge the review PRs in order.
2. Flash Dabao and run the demo.
3. Record a 2 to 3 minute video.
4. Add the public video link to `README.md`.
5. Update the hardware test status in `README.md` with exact observed output.
6. Submit the repository, video, build instructions, AI-use disclosure, silicon feature list, and test status.
