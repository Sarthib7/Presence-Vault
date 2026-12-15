use core::fmt::Write;
use std::time::Duration;

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use arbitrary_int::u5;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bio_lib::captouch::Captouch;
use k256::ecdsa::SigningKey;
use keystore::Keystore;
use sha3::{Digest, Keccak256};
use zeroize::Zeroize;

use crate::{CommonEnv, ShellCmdApi};

const DEFAULT_TOUCH_PIN: u8 = 1;
const SECRET_SLOT_BASE: usize = 200;
const SECRET_SLOTS: usize = 3;
const META_SLOT: usize = 203;
const META_MAGIC: [u8; 4] = *b"PV02";
const SECRET_MATERIAL_LEN: usize = 64;
const MAX_WRAPPED_SECRETS: usize = SECRET_SLOTS * 32;
const MAX_PLAINTEXT: usize = 384;
const MAX_PACKET: usize = 12 + MAX_PLAINTEXT + 16;
const MAX_B64_INPUT: usize = 640;
const TOUCH_TIMEOUT_SECS: u64 = 20;

struct Secrets {
    vault: [u8; 32],
    signing: [u8; 32],
}
impl Secrets {
    fn zeroize(&mut self) {
        self.vault.zeroize();
        self.signing.zeroize();
    }
}

pub struct Pv {
    store: Keystore,
    open: bool,
    expires_at: u64,
    remaining: u32,
    session_id: u32,
    op_count: u32,
    pin: u5,
}

impl Pv {
    pub fn new() -> Self {
        let xns = xous_names::XousNames::new().unwrap();
        Pv {
            store: Keystore::new_key(&xns, "presence-vault-v1"),
            open: false,
            expires_at: 0,
            remaining: 0,
            session_id: 0,
            op_count: 0,
            pin: u5::new(DEFAULT_TOUCH_PIN),
        }
    }

    fn close_session(&mut self) {
        self.open = false;
        self.expires_at = 0;
        self.remaining = 0;
    }

    fn initialized(&self) -> bool {
        match self.store.read_app_key(META_SLOT) {
            Ok(meta) => {
                meta[..4] == META_MAGIC[..] && meta[4] > 0 && meta[4] as usize <= MAX_WRAPPED_SECRETS
            }
            Err(_) => false,
        }
    }

    fn write_wrapped_secrets(&mut self, wrapped: &[u8]) -> Result<(), &'static str> {
        if wrapped.len() > MAX_WRAPPED_SECRETS {
            return Err("WRAPPED_TOO_LONG");
        }
        let mut padded = [0u8; MAX_WRAPPED_SECRETS];
        padded[..wrapped.len()].copy_from_slice(wrapped);
        for (index, chunk) in padded.chunks(32).enumerate() {
            let mut slot = [0u8; 32];
            slot.copy_from_slice(chunk);
            let result = self.store.write_app_key(SECRET_SLOT_BASE + index, &slot);
            slot.zeroize();
            if result.is_err() {
                padded.zeroize();
                return Err("STORE_WRITE");
            }
        }
        padded.zeroize();

        let mut meta = [0u8; 32];
        meta[..4].copy_from_slice(&META_MAGIC);
        meta[4] = wrapped.len() as u8;
        self.store.write_app_key(META_SLOT, &meta).map_err(|_| "STORE_WRITE")?;
        Ok(())
    }

    fn load_secrets(&self) -> Result<Secrets, &'static str> {
        let meta = self.store.read_app_key(META_SLOT).map_err(|_| "STORE_READ")?;
        if meta[..4] != META_MAGIC[..] {
            return Err("NOT_INIT");
        }
        let wrapped_len = meta[4] as usize;
        if wrapped_len == 0 || wrapped_len > MAX_WRAPPED_SECRETS {
            return Err("BAD_STATE");
        }
        let mut wrapped = Vec::with_capacity(MAX_WRAPPED_SECRETS);
        for index in 0..SECRET_SLOTS {
            let slot = self.store.read_app_key(SECRET_SLOT_BASE + index).map_err(|_| "STORE_READ")?;
            wrapped.extend_from_slice(&slot);
        }
        wrapped.truncate(wrapped_len);
        let mut secret_vec =
            self.store.unwrap_key(&wrapped, SECRET_MATERIAL_LEN).map_err(|_| "UNWRAP")?;
        wrapped.zeroize();
        if secret_vec.len() != SECRET_MATERIAL_LEN {
            secret_vec.zeroize();
            return Err("BAD_KEY");
        }
        let mut secrets = Secrets { vault: [0u8; 32], signing: [0u8; 32] };
        secrets.vault.copy_from_slice(&secret_vec[..32]);
        secrets.signing.copy_from_slice(&secret_vec[32..]);
        secret_vec.zeroize();
        Ok(secrets)
    }

    fn valid_record(record_id: &str, record_class: &str) -> bool {
        !record_id.is_empty()
            && record_id.len() <= 32
            && record_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && matches!(record_class, "public" | "private" | "secret")
    }

    fn aad(record_id: &str, record_class: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(record_id.len() + record_class.len() + 20);
        aad.extend_from_slice(b"presence-vault-v1\0");
        aad.push(record_id.len() as u8);
        aad.extend_from_slice(record_id.as_bytes());
        aad.push(record_class.len() as u8);
        aad.extend_from_slice(record_class.as_bytes());
        aad
    }

    fn cipher(root: &[u8; 32]) -> Result<Aes256GcmSiv, &'static str> {
        Aes256GcmSiv::new_from_slice(root).map_err(|_| "BAD_KEY")
    }

    fn keccak(data: &[u8]) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update(data);
        hasher.finalize().into()
    }

    fn eip191_hash(message: &[u8]) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update([0x19u8]);
        hasher.update(b"Ethereum Signed Message:\n");
        hasher.update(message.len().to_string().as_bytes());
        hasher.update(message);
        hasher.finalize().into()
    }

    fn public_key(signing: &[u8; 32]) -> Result<[u8; 64], &'static str> {
        let signing_key = SigningKey::from_slice(signing).map_err(|_| "BAD_SIGNING_KEY")?;
        let encoded = signing_key.verifying_key().to_sec1_point(false);
        let encoded = encoded.as_bytes();
        if encoded.len() != 65 || encoded[0] != 4 {
            return Err("BAD_PUBLIC_KEY");
        }
        let mut public_key = [0u8; 64];
        public_key.copy_from_slice(&encoded[1..]);
        Ok(public_key)
    }

    fn receipt(
        session_id: u32,
        op: u32,
        uptime_ms: u64,
        record_id: &str,
        record_class: &str,
        packet: &[u8],
    ) -> Vec<u8> {
        let packet_hash = Self::keccak(packet);
        let mut receipt = Vec::with_capacity(96);
        receipt.extend_from_slice(b"PVRECEIPT1\0");
        receipt.extend_from_slice(&session_id.to_le_bytes());
        receipt.extend_from_slice(&op.to_le_bytes());
        receipt.extend_from_slice(&uptime_ms.to_le_bytes());
        receipt.push(record_id.len() as u8);
        receipt.extend_from_slice(record_id.as_bytes());
        receipt.push(record_class.len() as u8);
        receipt.extend_from_slice(record_class.as_bytes());
        receipt.extend_from_slice(&packet_hash);
        receipt
    }

    fn sign_receipt(signing: &[u8; 32], receipt: &[u8]) -> Result<[u8; 65], &'static str> {
        let signing_key = SigningKey::from_slice(signing).map_err(|_| "BAD_SIGNING_KEY")?;
        let hash = Self::eip191_hash(receipt);
        let (signature, recovery_id) = signing_key.sign_prehash_recoverable(&hash);
        let compact = signature.to_bytes();
        let mut encoded = [0u8; 65];
        encoded[..64].copy_from_slice(&compact);
        encoded[64] = recovery_id.to_byte();
        Ok(encoded)
    }

    fn wait_touch(&self) -> Result<(), &'static str> {
        let mut captouch = Captouch::new(self.pin, None).map_err(|_| "TOUCH_INIT")?;
        captouch.calibrate(Some(Duration::from_millis(500))).map_err(|_| "TOUCH_CAL")?;
        captouch
            .wait_touch_and_release(Some(Duration::from_secs(TOUCH_TIMEOUT_SECS)))
            .map_err(|_| "TOUCH_TIMEOUT")
    }

    fn session_live(&mut self, env: &mut CommonEnv) -> bool {
        if !self.open {
            return false;
        }
        if self.remaining == 0 || env.ticktimer.elapsed_ms() >= self.expires_at {
            self.close_session();
            return false;
        }
        true
    }

    fn use_op(&mut self) -> u32 {
        self.remaining = self.remaining.saturating_sub(1);
        self.op_count = self.op_count.saturating_add(1);
        let op = self.op_count;
        if self.remaining == 0 {
            self.close_session();
        }
        op
    }

    fn err(&self, code: &str) -> Result<Option<String>, xous::Error> {
        let mut ret = String::new();
        write!(ret, "PV ERR {}", code).unwrap();
        Ok(Some(ret))
    }

    fn init(&mut self, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        if self.initialized() {
            return self.err("ALREADY_INIT");
        }
        let mut material = [0u8; SECRET_MATERIAL_LEN];
        loop {
            env.trng.fill_bytes_via_next(&mut material);
            if SigningKey::from_slice(&material[32..]).is_ok() {
                break;
            }
        }
        let wrapped = match self.store.wrap_key(&material) {
            Ok(wrapped) => wrapped,
            Err(_) => {
                material.zeroize();
                return self.err("WRAP");
            }
        };
        material.zeroize();
        match self.write_wrapped_secrets(&wrapped) {
            Ok(()) => Ok(Some(String::from("PV INIT OK"))),
            Err(code) => self.err(code),
        }
    }

    fn status(&mut self, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let live = self.session_live(env);
        let now = env.ticktimer.elapsed_ms();
        let ttl = if live { self.expires_at.saturating_sub(now) } else { 0 };
        let mut ret = String::new();
        write!(
            ret,
            "PV STATUS init={} open={} remaining={} ttl_ms={} session={}",
            if self.initialized() { 1 } else { 0 },
            if live { 1 } else { 0 },
            if live { self.remaining } else { 0 },
            ttl,
            if live { self.session_id } else { 0 }
        )
        .unwrap();
        Ok(Some(ret))
    }

    fn public_key_command(&mut self) -> Result<Option<String>, xous::Error> {
        if !self.initialized() {
            return self.err("NOT_INIT");
        }
        let mut secrets = match self.load_secrets() {
            Ok(secrets) => secrets,
            Err(code) => return self.err(code),
        };
        let result = Self::public_key(&secrets.signing);
        secrets.zeroize();
        match result {
            Ok(public_key) => {
                let mut ret = String::new();
                write!(ret, "PV PUBKEY {}", B64.encode(public_key)).unwrap();
                Ok(Some(ret))
            }
            Err(code) => self.err(code),
        }
    }

    fn open_session(
        &mut self,
        tokens: &mut core::str::SplitWhitespace<'_>,
        env: &mut CommonEnv,
    ) -> Result<Option<String>, xous::Error> {
        if !self.initialized() {
            return self.err("NOT_INIT");
        }
        let ttl_ms = tokens.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let max_ops = tokens.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
        if ttl_ms < 1_000 || ttl_ms > 300_000 || max_ops == 0 || max_ops > 32 {
            return self.err("BAD_POLICY");
        }
        if self.wait_touch().is_err() {
            return self.err("TOUCH_TIMEOUT");
        }
        let mut session_id = env.trng.get_u32().unwrap_or(0);
        if session_id == 0 {
            session_id = 1;
        }
        self.session_id = session_id;
        self.expires_at = env.ticktimer.elapsed_ms().saturating_add(ttl_ms);
        self.remaining = max_ops;
        self.op_count = 0;
        self.open = true;
        let mut ret = String::new();
        write!(ret, "PV OPEN {} {} {}", session_id, ttl_ms, max_ops).unwrap();
        Ok(Some(ret))
    }

    fn encrypt(
        &mut self,
        tokens: &mut core::str::SplitWhitespace<'_>,
        env: &mut CommonEnv,
    ) -> Result<Option<String>, xous::Error> {
        let Some(record_id) = tokens.next() else { return self.err("BAD_ARGS") };
        let Some(record_class) = tokens.next() else { return self.err("BAD_ARGS") };
        let Some(plain64) = tokens.next() else { return self.err("BAD_ARGS") };
        if !Self::valid_record(record_id, record_class) {
            return self.err("BAD_RECORD");
        }
        if plain64.len() > MAX_B64_INPUT {
            return self.err("TOO_LARGE");
        }
        if !self.initialized() {
            return self.err("NOT_INIT");
        }
        let mut plaintext = match B64.decode(plain64) {
            Ok(plaintext) => plaintext,
            Err(_) => return self.err("BAD_B64"),
        };
        if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT {
            plaintext.zeroize();
            return self.err("TOO_LARGE");
        }
        let mut secrets = match self.load_secrets() {
            Ok(secrets) => secrets,
            Err(code) => {
                plaintext.zeroize();
                return self.err(code);
            }
        };
        let cipher = match Self::cipher(&secrets.vault) {
            Ok(cipher) => cipher,
            Err(code) => {
                secrets.zeroize();
                plaintext.zeroize();
                return self.err(code);
            }
        };
        let mut nonce = [0u8; 12];
        env.trng.fill_bytes_via_next(&mut nonce);
        let aad = Self::aad(record_id, record_class);
        let result = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &aad });
        secrets.zeroize();
        plaintext.zeroize();
        let ciphertext = match result {
            Ok(ciphertext) => ciphertext,
            Err(_) => return self.err("ENCRYPT"),
        };
        let mut packet = Vec::with_capacity(12 + ciphertext.len());
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&ciphertext);
        let mut ret = String::new();
        write!(ret, "PV ENC {}", B64.encode(packet)).unwrap();
        Ok(Some(ret))
    }

    fn decrypt(
        &mut self,
        tokens: &mut core::str::SplitWhitespace<'_>,
        env: &mut CommonEnv,
    ) -> Result<Option<String>, xous::Error> {
        let Some(record_id) = tokens.next() else { return self.err("BAD_ARGS") };
        let Some(record_class) = tokens.next() else { return self.err("BAD_ARGS") };
        let Some(packet64) = tokens.next() else { return self.err("BAD_ARGS") };
        if !Self::valid_record(record_id, record_class) {
            return self.err("BAD_RECORD");
        }
        if packet64.len() > MAX_B64_INPUT {
            return self.err("TOO_LARGE");
        }
        if !self.session_live(env) {
            return self.err("LOCKED");
        }
        let packet = match B64.decode(packet64) {
            Ok(packet) => packet,
            Err(_) => return self.err("BAD_B64"),
        };
        if packet.len() < 12 + 16 || packet.len() > MAX_PACKET {
            return self.err("BAD_PACKET");
        }
        if record_class == "secret" {
            if self.wait_touch().is_err() {
                return self.err("TOUCH_TIMEOUT");
            }
            if !self.session_live(env) {
                return self.err("LOCKED");
            }
        }
        let op = self.use_op();
        let mut secrets = match self.load_secrets() {
            Ok(secrets) => secrets,
            Err(code) => return self.err(code),
        };
        let cipher = match Self::cipher(&secrets.vault) {
            Ok(cipher) => cipher,
            Err(code) => {
                secrets.zeroize();
                return self.err(code);
            }
        };
        let aad = Self::aad(record_id, record_class);
        let result = cipher.decrypt(
            Nonce::from_slice(&packet[..12]),
            Payload { msg: &packet[12..], aad: &aad },
        );
        let mut plaintext = match result {
            Ok(plaintext) => plaintext,
            Err(_) => {
                secrets.zeroize();
                return self.err("AUTH");
            }
        };
        let receipt = Self::receipt(
            self.session_id,
            op,
            env.ticktimer.elapsed_ms(),
            record_id,
            record_class,
            &packet,
        );
        let signature = match Self::sign_receipt(&secrets.signing, &receipt) {
            Ok(signature) => signature,
            Err(code) => {
                secrets.zeroize();
                plaintext.zeroize();
                return self.err(code);
            }
        };
        secrets.zeroize();
        let mut ret = String::new();
        write!(
            ret,
            "PV DEC {} {} {} {} {}",
            self.session_id,
            op,
            B64.encode(&plaintext),
            B64.encode(signature),
            B64.encode(&receipt)
        )
        .unwrap();
        plaintext.zeroize();
        Ok(Some(ret))
    }
}

impl<'a> ShellCmdApi<'a> for Pv {
    cmd_api!(pv);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut tokens = args.split_whitespace();
        let Some(sub_cmd) = tokens.next() else {
            return self.err("HELP: pv init|status|pubkey|open ttl_ms max_ops|enc id class b64|dec id class b64|close");
        };
        match sub_cmd {
            "init" => self.init(env),
            "status" => self.status(env),
            "pubkey" => self.public_key_command(),
            "open" => self.open_session(&mut tokens, env),
            "enc" => self.encrypt(&mut tokens, env),
            "dec" => self.decrypt(&mut tokens, env),
            "close" => {
                self.close_session();
                Ok(Some(String::from("PV CLOSE OK")))
            }
            _ => self.err("UNKNOWN"),
        }
    }
}
