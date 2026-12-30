//! Pure-Rust encrypted `tdata` vault (`CLV2` / legacy `CLV1`):
//! - `CLV2`: RFC 9106 Argon2id (64 MiB, t=4, p=1) + domain-separated AAD
//! - `CLV1`: legacy PBKDF2-HMAC-SHA256 (auto-upgrades to `CLV2` on unlock)
//! - RFC 8439 ChaCha20-Poly1305 AEAD
//! - Optional 2nd-factor keyfile (path never stored in metadata)
//! - Persistent on-disk exponential brute-force lockout
//! - OS CSPRNG (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix)
//! - Optional local Windows DPAPI auto-unlock bound to MachineGuid
//! - Atomic JSON metadata (`tdata/clover_vault.json`) and safe `TDF$` -> `CLV!` migration

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::argon2id;

pub const VAULT_FILE_NAME: &str = "clover_vault.json";
pub const VAULT_SCHEMA_VERSION_V1: u32 = 1;
pub const VAULT_SCHEMA_VERSION_V2: u32 = 2;
pub const DEFAULT_KDF_ITERS: u32 = 200_000;
pub const TDF_MAGIC: &[u8; 4] = b"TDF$";
pub const CLV_MAGIC: &[u8; 4] = b"CLV!";
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 32;

const MAX_KDF_ITERS: u32 = 2_000_000;
const MIN_KDF_ITERS: u32 = 10_000;

#[derive(Debug)]
pub enum VaultError {
    NotInitialized,
    AlreadyExists,
    NotFound,
    Locked,
    WrongCode,
    BadFormat,
    InvalidArg,
    KeyfileRequired,
    RateLimited,
    Io(io::Error),
}

impl From<io::Error> for VaultError {
    fn from(err: io::Error) -> Self {
        VaultError::Io(err)
    }
}

#[derive(Debug, Clone)]
struct VaultMeta {
    version: u32,
    kdf_iters: u32,
    mem_kib: u32,
    lanes: u32,
    salt: [u8; SALT_LEN],
    key_nonce: [u8; NONCE_LEN],
    wrapped_key: [u8; KEY_LEN + TAG_LEN],
    dpapi_blob: Option<Vec<u8>>,
    always_ask: bool,
    require_keyfile: bool,
    failed_attempts: u32,
    lockout_until: u64,
}

#[derive(Default)]
struct VaultState {
    storage_dir: Option<PathBuf>,
    master_key: Option<[u8; KEY_LEN]>,
}

static VAULT_STATE: Mutex<VaultState> = Mutex::new(VaultState {
    storage_dir: None,
    master_key: None,
});

fn zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn lock_state() -> std::sync::MutexGuard<'static, VaultState> {
    match VAULT_STATE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub fn set_storage_dir(dir: PathBuf) {
    let mut guard = lock_state();
    if guard.storage_dir.as_deref() != Some(dir.as_path()) {
        if let Some(mut key) = guard.master_key.take() {
            zeroize(&mut key);
        }
        guard.storage_dir = Some(dir);
    }
}

fn current_storage_dir() -> Result<PathBuf, VaultError> {
    let guard = lock_state();
    guard.storage_dir.clone().ok_or(VaultError::NotInitialized)
}

fn vault_meta_path(dir: &Path) -> PathBuf {
    dir.join(VAULT_FILE_NAME)
}

pub fn exists() -> bool {
    let Ok(dir) = current_storage_dir() else {
        return false;
    };
    vault_meta_path(&dir).is_file()
}

pub fn is_unlocked() -> bool {
    lock_state().master_key.is_some()
}

pub fn lock_vault() {
    let mut guard = lock_state();
    if let Some(mut key) = guard.master_key.take() {
        zeroize(&mut key);
    }
}

fn get_master_key() -> Result<[u8; KEY_LEN], VaultError> {
    lock_state().master_key.ok_or(VaultError::Locked)
}

fn set_master_key(key: [u8; KEY_LEN]) {
    let mut guard = lock_state();
    if let Some(mut old) = guard.master_key.replace(key) {
        zeroize(&mut old);
    }
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, VaultError> {
    let raw = s.as_bytes();
    if raw.len() % 2 != 0 {
        return Err(VaultError::BadFormat);
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.chunks_exact(2) {
        let hi = hex_val(chunk[0]).ok_or(VaultError::BadFormat)?;
        let lo = hex_val(chunk[1]).ok_or(VaultError::BadFormat)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// OS CSPRNG
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn random_bytes(out: &mut [u8]) -> Result<(), VaultError> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut std::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    let mut offset = 0usize;
    while offset < out.len() {
        let chunk = (out.len() - offset).min(u32::MAX as usize);
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                out[offset..].as_mut_ptr(),
                chunk as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(VaultError::Io(io::Error::new(
                io::ErrorKind::Other,
                "BCryptGenRandom failed",
            )));
        }
        offset += chunk;
    }
    Ok(())
}

#[cfg(not(windows))]
fn random_bytes(out: &mut [u8]) -> Result<(), VaultError> {
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(out)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows DPAPI bound to MachineGuid (optional same-PC auto-unlock)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod dpapi {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as isize;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn machine_entropy() -> [u8; 32] {
        let subkey = wide_nul("SOFTWARE\\Microsoft\\Cryptography");
        let value = wide_nul("MachineGuid");
        let mut buf = [0u16; 128];
        let mut size = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
            )
        };
        let mut hasher = Sha256::new();
        hasher.update(b"CLV-LOCAL-DPAPI-v1:");
        if rc == 0 && size >= 2 {
            let units = (size as usize / 2).min(buf.len());
            for u in &buf[..units] {
                hasher.update(&u.to_le_bytes());
            }
        }
        hasher.finalize()
    }

    pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
        let mut entropy = machine_entropy();
        let in_blob = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let ent_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &ent_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        zeroize(&mut entropy);
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let result = unsafe {
            std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
        };
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Some(result)
    }

    pub fn unprotect(blob: &[u8]) -> Option<Vec<u8>> {
        let mut entropy = machine_entropy();
        let in_blob = DataBlob {
            cb_data: blob.len() as u32,
            pb_data: blob.as_ptr() as *mut u8,
        };
        let ent_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &ent_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        zeroize(&mut entropy);
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let slice = unsafe {
            std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize)
        };
        let result = slice.to_vec();
        zeroize(slice);
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Some(result)
    }
}

#[cfg(not(windows))]
mod dpapi {
    pub fn protect(_data: &[u8]) -> Option<Vec<u8>> {
        None
    }

    pub fn unprotect(_blob: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

// ---------------------------------------------------------------------------
// FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 + RFC 2898 PBKDF2-HMAC-SHA256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            Self::compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }

    fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

struct HmacSha256 {
    inner: Sha256,
    outer_prefix: Sha256,
}

impl HmacSha256 {
    fn new(key: &[u8]) -> Self {
        let mut k_pad = [0u8; 64];
        if key.len() > 64 {
            let hashed = Sha256::digest(key);
            k_pad[..32].copy_from_slice(&hashed);
        } else {
            k_pad[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k_pad[i];
            opad[i] ^= k_pad[i];
        }
        zeroize(&mut k_pad);

        let mut inner = Sha256::new();
        inner.update(&ipad);
        let mut outer_prefix = Sha256::new();
        outer_prefix.update(&opad);
        zeroize(&mut ipad);
        zeroize(&mut opad);

        Self {
            inner,
            outer_prefix,
        }
    }

    fn mac_two(&self, a: &[u8], b: &[u8]) -> [u8; 32] {
        let mut inner = self.inner.clone();
        inner.update(a);
        inner.update(b);
        let digest = inner.finalize();

        let mut outer = self.outer_prefix.clone();
        outer.update(&digest);
        outer.finalize()
    }

    fn mac_one(&self, a: &[u8]) -> [u8; 32] {
        self.mac_two(a, &[])
    }
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iters: u32) -> [u8; 32] {
    let hmac = HmacSha256::new(password);
    let mut u = hmac.mac_two(salt, &1u32.to_be_bytes());
    let mut t = u;
    for _ in 1..iters {
        u = hmac.mac_one(&u);
        for i in 0..32 {
            t[i] ^= u[i];
        }
    }
    zeroize(&mut u);
    t
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20-Poly1305 AEAD
// ---------------------------------------------------------------------------

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    state[12] = counter;
    state[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    state[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    state[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&working[i].wrapping_add(state[i]).to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut ks = chacha20_block(key, counter, nonce);
        for (dst, &src) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= src;
        }
        zeroize(&mut ks);
        counter = counter.wrapping_add(1);
    }
}

/// Poly1305 authenticator (RFC 8439 Section 2.5, 26-bit limbs, constant-time).
struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    acc: [u32; 5],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

        let r = [
            t0 & 0x3ffffff,
            ((t0 >> 26) | (t1 << 6)) & 0x3ffff03,
            ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff,
            ((t2 >> 14) | (t3 << 18)) & 0x3f03fff,
            (t3 >> 8) & 0x00fffff,
        ];
        let s = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        ];
        Self { r, s, acc: [0; 5] }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u32) {
        let r0 = self.r[0] as u64;
        let r1 = self.r[1] as u64;
        let r2 = self.r[2] as u64;
        let r3 = self.r[3] as u64;
        let r4 = self.r[4] as u64;

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let mut h0 = self.acc[0]
            + (u32::from_le_bytes([block[0], block[1], block[2], block[3]]) & 0x3ffffff);
        let mut h1 = self.acc[1]
            + ((u32::from_le_bytes([block[3], block[4], block[5], block[6]]) >> 2) & 0x3ffffff);
        let mut h2 = self.acc[2]
            + ((u32::from_le_bytes([block[6], block[7], block[8], block[9]]) >> 4) & 0x3ffffff);
        let mut h3 = self.acc[3]
            + ((u32::from_le_bytes([block[9], block[10], block[11], block[12]]) >> 6) & 0x3ffffff);
        let mut h4 = self.acc[4]
            + ((u32::from_le_bytes([block[12], block[13], block[14], block[15]]) >> 8) | hibit);

        let d0 = h0 as u64 * r0
            + h1 as u64 * s4
            + h2 as u64 * s3
            + h3 as u64 * s2
            + h4 as u64 * s1;
        let mut d1 = h0 as u64 * r1
            + h1 as u64 * r0
            + h2 as u64 * s4
            + h3 as u64 * s3
            + h4 as u64 * s2;
        let mut d2 = h0 as u64 * r2
            + h1 as u64 * r1
            + h2 as u64 * r0
            + h3 as u64 * s4
            + h4 as u64 * s3;
        let mut d3 = h0 as u64 * r3
            + h1 as u64 * r2
            + h2 as u64 * r1
            + h3 as u64 * r0
            + h4 as u64 * s4;
        let mut d4 = h0 as u64 * r4
            + h1 as u64 * r3
            + h2 as u64 * r2
            + h3 as u64 * r1
            + h4 as u64 * r0;

        let mut c = (d0 >> 26) as u32;
        h0 = (d0 as u32) & 0x3ffffff;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = (d1 as u32) & 0x3ffffff;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = (d2 as u32) & 0x3ffffff;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = (d3 as u32) & 0x3ffffff;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = (d4 as u32) & 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;

        self.acc = [h0, h1, h2, h3, h4];
    }

    fn update_padded_16(&mut self, data: &[u8]) {
        let full = (data.len() / 16) * 16;
        for chunk in data[..full].chunks_exact(16) {
            let block: &[u8; 16] = chunk.try_into().unwrap();
            self.process_block(block, 1 << 24);
        }
        let rem = data.len() - full;
        if rem > 0 {
            let mut block = [0u8; 16];
            block[..rem].copy_from_slice(&data[full..]);
            self.process_block(&block, 1 << 24);
        }
    }

    fn finalize(self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.acc;
        let mut c = h1 >> 26;
        h1 &= 0x3ffffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3ffffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3ffffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;

        // Compute h + (-p) = h + 5 - 2^130
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x3ffffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x3ffffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x3ffffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x3ffffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 31).wrapping_sub(1);
        let not_mask = !mask;
        h0 = (h0 & not_mask) | (g0 & mask);
        h1 = (h1 & not_mask) | (g1 & mask);
        h2 = (h2 & not_mask) | (g2 & mask);
        h3 = (h3 & not_mask) | (g3 & mask);
        h4 = (h4 & not_mask) | (g4 & mask);

        let mut f0 = h0 | (h1 << 26);
        let mut f1 = (h1 >> 6) | (h2 << 20);
        let mut f2 = (h2 >> 12) | (h3 << 14);
        let mut f3 = (h3 >> 18) | (h4 << 8);

        let mut t = f0 as u64 + self.s[0] as u64;
        f0 = t as u32;
        t = f1 as u64 + self.s[1] as u64 + (t >> 32);
        f1 = t as u32;
        t = f2 as u64 + self.s[2] as u64 + (t >> 32);
        f2 = t as u32;
        t = f3 as u64 + self.s[3] as u64 + (t >> 32);
        f3 = t as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&f0.to_le_bytes());
        tag[4..8].copy_from_slice(&f1.to_le_bytes());
        tag[8..12].copy_from_slice(&f2.to_le_bytes());
        tag[12..16].copy_from_slice(&f3.to_le_bytes());
        tag
    }
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);
    zeroize(&mut block0);

    let mut poly = Poly1305::new(&poly_key);
    zeroize(&mut poly_key);

    poly.update_padded_16(aad);
    poly.update_padded_16(ct);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    poly.process_block(&lens, 1 << 24);
    poly.finalize()
}

pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    chacha20_xor(key, 1, nonce, &mut out);
    let tag = poly1305_aead_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, VaultError> {
    if ct_and_tag.len() < TAG_LEN {
        return Err(VaultError::BadFormat);
    }
    let ct_len = ct_and_tag.len() - TAG_LEN;
    let ct = &ct_and_tag[..ct_len];
    let tag = &ct_and_tag[ct_len..];
    let expected = poly1305_aead_tag(key, nonce, aad, ct);
    if !ct_eq(&expected, tag) {
        return Err(VaultError::WrongCode);
    }
    let mut plain = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut plain);
    Ok(plain)
}

fn clv_aad(version: i32) -> [u8; 8] {
    let mut aad = [0u8; 8];
    aad[0..4].copy_from_slice(b"CLV1");
    aad[4..8].copy_from_slice(&version.to_le_bytes());
    aad
}

const WRAP_AAD_V1: &[u8] = b"CLV1-MASTER-KEY-WRAP";

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn cooldown_secs_for_attempts(attempts: u32) -> u64 {
    match attempts {
        0..=3 => 0,
        4 => 5,
        5 => 15,
        6 => 60,
        7 => 300,
        _ => 900,
    }
}

fn wrap_aad(meta: &VaultMeta) -> Vec<u8> {
    if meta.version == VAULT_SCHEMA_VERSION_V1 {
        return WRAP_AAD_V1.to_vec();
    }
    format!(
        "CLV2-MASTER-KEY-WRAP:m={}:t={}:p={}:kf={}",
        meta.mem_kib,
        meta.kdf_iters,
        meta.lanes,
        u8::from(meta.require_keyfile)
    )
    .into_bytes()
}

fn combine_secret(code: &[u8], keyfile: &[u8]) -> Vec<u8> {
    if keyfile.is_empty() {
        return code.to_vec();
    }
    let mut h = Sha256::new();
    h.update(b"CLV2-KEYFILE-MIX:");
    h.update(&(code.len() as u32).to_le_bytes());
    h.update(code);
    h.update(&(keyfile.len() as u32).to_le_bytes());
    h.update(keyfile);
    h.finalize().to_vec()
}

fn derive_kek(meta: &VaultMeta, code: &[u8], keyfile: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
    if meta.require_keyfile && keyfile.is_empty() {
        return Err(VaultError::KeyfileRequired);
    }
    let mut secret = combine_secret(code, keyfile);
    let res = if meta.version == VAULT_SCHEMA_VERSION_V1 {
        Ok(pbkdf2_hmac_sha256(&secret, &meta.salt, meta.kdf_iters))
    } else {
        argon2id::derive_key_32(&secret, &meta.salt, meta.mem_kib, meta.kdf_iters, meta.lanes)
            .ok_or(VaultError::BadFormat)
    };
    zeroize(&mut secret);
    res
}

pub fn fill_random_bytes(out: &mut [u8]) -> Result<(), VaultError> {
    random_bytes(out)
}

pub fn seal_tdf_payload(version: i32, plain: &[u8]) -> Result<Vec<u8>, VaultError> {
    let mut key = get_master_key()?;
    let mut nonce = [0u8; NONCE_LEN];
    let rng_res = random_bytes(&mut nonce);
    if let Err(err) = rng_res {
        zeroize(&mut key);
        return Err(err);
    }
    let aad = clv_aad(version);
    let ct_tag = aead_encrypt(&key, &nonce, &aad, plain);
    zeroize(&mut key);

    let mut out = Vec::with_capacity(NONCE_LEN + ct_tag.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct_tag);
    Ok(out)
}

pub fn open_clv_payload(version: i32, sealed: &[u8]) -> Result<Vec<u8>, VaultError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(VaultError::BadFormat);
    }
    let mut key = get_master_key()?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sealed[..NONCE_LEN]);
    let aad = clv_aad(version);
    let res = aead_decrypt(&key, &nonce, &aad, &sealed[NONCE_LEN..]);
    zeroize(&mut key);
    res.map_err(|_| VaultError::BadFormat)
}

// ---------------------------------------------------------------------------
// Minimal strict JSON serializer/parser for `clover_vault.json`
// ---------------------------------------------------------------------------

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn serialize_meta(meta: &VaultMeta) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"version\": {},\n", meta.version));
    if meta.version == VAULT_SCHEMA_VERSION_V2 {
        out.push_str("  \"kdf\": \"argon2id\",\n");
        out.push_str(&format!("  \"mem_kib\": {},\n", meta.mem_kib));
        out.push_str(&format!("  \"lanes\": {},\n", meta.lanes));
    }
    out.push_str(&format!("  \"kdf_iters\": {},\n", meta.kdf_iters));
    out.push_str(&format!("  \"salt\": {},\n", json_escape_str(&hex_encode(&meta.salt))));
    out.push_str(&format!("  \"key_nonce\": {},\n", json_escape_str(&hex_encode(&meta.key_nonce))));
    out.push_str(&format!("  \"wrapped_key\": {},\n", json_escape_str(&hex_encode(&meta.wrapped_key))));
    if let Some(blob) = &meta.dpapi_blob {
        out.push_str(&format!("  \"dpapi_blob\": {},\n", json_escape_str(&hex_encode(blob))));
    }
    out.push_str(&format!(
        "  \"require_keyfile\": {},\n",
        if meta.require_keyfile { "true" } else { "false" }
    ));
    out.push_str(&format!("  \"failed_attempts\": {},\n", meta.failed_attempts));
    out.push_str(&format!("  \"lockout_until\": {},\n", meta.lockout_until));
    out.push_str(&format!(
        "  \"always_ask\": {}\n",
        if meta.always_ask { "true" } else { "false" }
    ));
    out.push_str("}\n");
    out
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) -> Result<(), VaultError> {
        if self.peek() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(VaultError::BadFormat)
        }
    }

    fn parse_string(&mut self) -> Result<String, VaultError> {
        self.expect(b'"')?;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| VaultError::BadFormat)?
                        .to_string();
                    self.pos += 1;
                    return Ok(s);
                }
                b'\\' => return Err(VaultError::BadFormat),
                _ => self.pos += 1,
            }
        }
        Err(VaultError::BadFormat)
    }

    fn parse_u32(&mut self) -> Result<u32, VaultError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(VaultError::BadFormat);
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or(VaultError::BadFormat)
    }

    fn parse_u64(&mut self) -> Result<u64, VaultError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(VaultError::BadFormat);
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(VaultError::BadFormat)
    }

    fn parse_bool(&mut self) -> Result<bool, VaultError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(VaultError::BadFormat)
        }
    }

    fn skip_unknown(&mut self) -> Result<(), VaultError> {
        match self.peek().ok_or(VaultError::BadFormat)? {
            b'"' => {
                let _ = self.parse_string()?;
                Ok(())
            }
            b't' | b'f' => {
                let _ = self.parse_bool()?;
                Ok(())
            }
            b'0'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                Ok(())
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            _ => Err(VaultError::BadFormat),
        }
    }
}

fn parse_meta(content: &str) -> Result<VaultMeta, VaultError> {
    let mut p = JsonParser::new(content);
    p.expect(b'{')?;
    let mut version = None;
    let mut kdf_iters = None;
    let mut mem_kib = 0u32;
    let mut lanes = 0u32;
    let mut kdf_name: Option<String> = None;
    let mut salt = None;
    let mut key_nonce = None;
    let mut wrapped_key = None;
    let mut dpapi_blob = None;
    let mut always_ask = true;
    let mut require_keyfile = false;
    let mut failed_attempts = 0u32;
    let mut lockout_until = 0u64;

    loop {
        match p.peek() {
            Some(b'}') => {
                break;
            }
            Some(_) => {}
            None => return Err(VaultError::BadFormat),
        }
        let key = p.parse_string()?;
        p.expect(b':')?;
        match key.as_str() {
            "version" => version = Some(p.parse_u32()?),
            "kdf" => kdf_name = Some(p.parse_string()?),
            "mem_kib" => mem_kib = p.parse_u32()?,
            "lanes" => lanes = p.parse_u32()?,
            "kdf_iters" => kdf_iters = Some(p.parse_u32()?),
            "salt" => {
                let bytes = hex_decode(&p.parse_string()?)?;
                let arr: [u8; SALT_LEN] = bytes.try_into().map_err(|_| VaultError::BadFormat)?;
                salt = Some(arr);
            }
            "key_nonce" => {
                let bytes = hex_decode(&p.parse_string()?)?;
                let arr: [u8; NONCE_LEN] = bytes.try_into().map_err(|_| VaultError::BadFormat)?;
                key_nonce = Some(arr);
            }
            "wrapped_key" => {
                let bytes = hex_decode(&p.parse_string()?)?;
                let arr: [u8; KEY_LEN + TAG_LEN] =
                    bytes.try_into().map_err(|_| VaultError::BadFormat)?;
                wrapped_key = Some(arr);
            }
            "dpapi_blob" => {
                dpapi_blob = Some(hex_decode(&p.parse_string()?)?);
            }
            "always_ask" => always_ask = p.parse_bool()?,
            "require_keyfile" => require_keyfile = p.parse_bool()?,
            "failed_attempts" => failed_attempts = p.parse_u32()?,
            "lockout_until" => lockout_until = p.parse_u64()?,
            _ => p.skip_unknown()?,
        }
        match p.peek() {
            Some(b',') => p.pos += 1,
            Some(b'}') => {}
            _ => return Err(VaultError::BadFormat),
        }
    }

    let version = version.ok_or(VaultError::BadFormat)?;
    let kdf_iters = kdf_iters.ok_or(VaultError::BadFormat)?;
    match version {
        VAULT_SCHEMA_VERSION_V1 => {
            if !(MIN_KDF_ITERS..=MAX_KDF_ITERS).contains(&kdf_iters) {
                return Err(VaultError::BadFormat);
            }
        }
        VAULT_SCHEMA_VERSION_V2 => {
            if kdf_name.as_deref() != Some("argon2id")
                || !(argon2id::MIN_MEM_KIB..=argon2id::MAX_MEM_KIB).contains(&mem_kib)
                || !(1..=argon2id::MAX_ITERS).contains(&kdf_iters)
                || !(1..=argon2id::MAX_LANES).contains(&lanes)
                || mem_kib < 8 * lanes
            {
                return Err(VaultError::BadFormat);
            }
        }
        _ => return Err(VaultError::BadFormat),
    }
    Ok(VaultMeta {
        version,
        kdf_iters,
        mem_kib,
        lanes,
        salt: salt.ok_or(VaultError::BadFormat)?,
        key_nonce: key_nonce.ok_or(VaultError::BadFormat)?,
        wrapped_key: wrapped_key.ok_or(VaultError::BadFormat)?,
        dpapi_blob,
        always_ask,
        require_keyfile,
        failed_attempts,
        lockout_until,
    })
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), VaultError> {
    let tmp = path.with_extension("clvtmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        let src: Vec<u16> = tmp.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let dst: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::Io(err));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

fn read_meta(dir: &Path) -> Result<VaultMeta, VaultError> {
    let path = vault_meta_path(dir);
    if !path.is_file() {
        return Err(VaultError::NotFound);
    }
    let content = fs::read_to_string(path)?;
    parse_meta(&content)
}

fn write_meta(dir: &Path, meta: &VaultMeta) -> Result<(), VaultError> {
    fs::create_dir_all(dir)?;
    let json = serialize_meta(meta);
    atomic_write(&vault_meta_path(dir), json.as_bytes())
}

// ---------------------------------------------------------------------------
// Legacy TDF$ discovery & atomic verified migration -> CLV!
// ---------------------------------------------------------------------------

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        "dumps" | "temp" | "emoji" | "ayu" | "webview" | "dictionaries"
    ) || name.starts_with("user_data")
        || name.starts_with("webview")
        || name.starts_with("clover_")
}

fn collect_tdf_files(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.file_type() else {
            continue;
        };
        if meta.is_dir() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                if !should_skip_dir(name) {
                    collect_tdf_files(&path, depth + 1, out);
                }
            }
        } else if meta.is_file() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                if name.ends_with(".clvtmp") || name.starts_with("clover_") {
                    continue;
                }
            }
            let Ok(mut f) = File::open(&path) else {
                continue;
            };
            let mut magic = [0u8; 4];
            if f.read_exact(&mut magic).is_ok() && &magic == TDF_MAGIC {
                out.push(path);
            }
        }
    }
}

pub fn has_legacy_tdf() -> bool {
    let Ok(dir) = current_storage_dir() else {
        return false;
    };
    let mut files = Vec::new();
    collect_tdf_files(&dir, 0, &mut files);
    !files.is_empty()
}

fn migrate_tdf_file(path: &Path) -> Result<(), VaultError> {
    let raw = fs::read(path)?;
    // Header: TDF$(4) + version(4) + payload + md5(16)
    if raw.len() < 4 + 4 + 16 || &raw[0..4] != TDF_MAGIC {
        return Err(VaultError::BadFormat);
    }
    let version = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let payload_len = raw.len() - 8 - 16;
    let payload = &raw[8..8 + payload_len];

    let sealed = seal_tdf_payload(version, payload)?;
    let roundtrip = open_clv_payload(version, &sealed)?;
    if roundtrip != payload {
        return Err(VaultError::BadFormat);
    }

    let mut out = Vec::with_capacity(4 + 4 + sealed.len());
    out.extend_from_slice(CLV_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&sealed);
    atomic_write(path, &out)
}

pub fn migrate_all_tdf_in_dir(dir: &Path) -> Result<usize, VaultError> {
    let mut files = Vec::new();
    collect_tdf_files(dir, 0, &mut files);
    let mut migrated = 0usize;
    for path in files {
        migrate_tdf_file(&path)?;
        migrated += 1;
    }
    Ok(migrated)
}

// ---------------------------------------------------------------------------
// High-level vault operations
// ---------------------------------------------------------------------------

pub fn vault_version() -> u32 {
    let Ok(dir) = current_storage_dir() else {
        return 0;
    };
    read_meta(&dir).map(|m| m.version).unwrap_or(0)
}

pub fn requires_keyfile() -> bool {
    let Ok(dir) = current_storage_dir() else {
        return false;
    };
    read_meta(&dir).map(|m| m.require_keyfile).unwrap_or(false)
}

pub fn lockout_remaining_secs() -> u32 {
    let Ok(dir) = current_storage_dir() else {
        return 0;
    };
    let Ok(meta) = read_meta(&dir) else {
        return 0;
    };
    let now = unix_now_secs();
    if meta.lockout_until > now {
        (meta.lockout_until - now).min(u32::MAX as u64) as u32
    } else {
        0
    }
}

pub fn get_remember_local() -> bool {
    let Ok(dir) = current_storage_dir() else {
        return false;
    };
    let Ok(meta) = read_meta(&dir) else {
        return false;
    };
    !meta.always_ask && meta.dpapi_blob.is_some()
}

pub fn try_auto_unlock() -> Result<(), VaultError> {
    let dir = current_storage_dir()?;
    let meta = read_meta(&dir)?;
    if meta.always_ask || meta.require_keyfile {
        return Err(VaultError::Locked);
    }
    let blob = meta.dpapi_blob.ok_or(VaultError::Locked)?;
    let mut key_vec = dpapi::unprotect(&blob).ok_or(VaultError::Locked)?;
    if key_vec.len() != KEY_LEN {
        zeroize(&mut key_vec);
        return Err(VaultError::Locked);
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&key_vec);
    zeroize(&mut key_vec);
    set_master_key(key);
    Ok(())
}

fn create_vault_impl(
    code: &[u8],
    keyfile: &[u8],
    remember_local: bool,
    mem_kib: u32,
    iters: u32,
    lanes: u32,
) -> Result<usize, VaultError> {
    if code.is_empty() {
        return Err(VaultError::InvalidArg);
    }
    let dir = current_storage_dir()?;
    if vault_meta_path(&dir).is_file() {
        return Err(VaultError::AlreadyExists);
    }

    let mut master_key = [0u8; KEY_LEN];
    let mut salt = [0u8; SALT_LEN];
    let mut key_nonce = [0u8; NONCE_LEN];
    random_bytes(&mut master_key)?;
    random_bytes(&mut salt)?;
    random_bytes(&mut key_nonce)?;

    let require_keyfile = !keyfile.is_empty();
    let mut meta = VaultMeta {
        version: VAULT_SCHEMA_VERSION_V2,
        kdf_iters: iters,
        mem_kib,
        lanes,
        salt,
        key_nonce,
        wrapped_key: [0u8; KEY_LEN + TAG_LEN],
        dpapi_blob: None,
        always_ask: true,
        require_keyfile,
        failed_attempts: 0,
        lockout_until: 0,
    };

    let aad = wrap_aad(&meta);
    let mut kek = derive_kek(&meta, code, keyfile)?;
    let wrapped_vec = aead_encrypt(&kek, &key_nonce, &aad, &master_key);
    zeroize(&mut kek);
    meta.wrapped_key = wrapped_vec
        .try_into()
        .map_err(|_| VaultError::BadFormat)?;

    if remember_local && !require_keyfile {
        meta.dpapi_blob = dpapi::protect(&master_key);
        meta.always_ask = meta.dpapi_blob.is_none();
    }

    // Unlock in memory before migrating so seal/open verification works.
    set_master_key(master_key);
    let migrated = match migrate_all_tdf_in_dir(&dir) {
        Ok(n) => n,
        Err(err) => {
            lock_vault();
            return Err(err);
        }
    };

    if let Err(err) = write_meta(&dir, &meta) {
        lock_vault();
        return Err(err);
    }
    zeroize(&mut master_key);
    Ok(migrated)
}

pub fn create_vault_v2(
    code: &[u8],
    keyfile: &[u8],
    remember_local: bool,
) -> Result<usize, VaultError> {
    create_vault_impl(
        code,
        keyfile,
        remember_local,
        argon2id::DEFAULT_MEM_KIB,
        argon2id::DEFAULT_ITERS,
        argon2id::DEFAULT_LANES,
    )
}

pub fn create_vault(code: &[u8], remember_local: bool) -> Result<usize, VaultError> {
    create_vault_v2(code, &[], remember_local)
}

fn rewrap_meta_v2(
    meta: &mut VaultMeta,
    master_key: &[u8; KEY_LEN],
    code: &[u8],
    keyfile: &[u8],
    mem_kib: u32,
    iters: u32,
    lanes: u32,
) -> Result<(), VaultError> {
    let mut new_salt = [0u8; SALT_LEN];
    let mut new_nonce = [0u8; NONCE_LEN];
    random_bytes(&mut new_salt)?;
    random_bytes(&mut new_nonce)?;

    let require_keyfile = !keyfile.is_empty();
    meta.version = VAULT_SCHEMA_VERSION_V2;
    meta.mem_kib = mem_kib;
    meta.kdf_iters = iters;
    meta.lanes = lanes;
    meta.salt = new_salt;
    meta.key_nonce = new_nonce;
    meta.require_keyfile = require_keyfile;
    meta.failed_attempts = 0;
    meta.lockout_until = 0;

    let aad = wrap_aad(meta);
    let mut kek = derive_kek(meta, code, keyfile)?;
    let wrapped_vec = aead_encrypt(&kek, &new_nonce, &aad, master_key);
    zeroize(&mut kek);
    meta.wrapped_key = wrapped_vec
        .try_into()
        .map_err(|_| VaultError::BadFormat)?;

    if require_keyfile {
        meta.dpapi_blob = None;
        meta.always_ask = true;
    } else if !meta.always_ask {
        meta.dpapi_blob = dpapi::protect(master_key);
        if meta.dpapi_blob.is_none() {
            meta.always_ask = true;
        }
    }
    Ok(())
}

pub fn unlock_vault_v2(code: &[u8], keyfile: &[u8]) -> Result<(), VaultError> {
    unlock_vault_impl(
        code,
        keyfile,
        argon2id::DEFAULT_MEM_KIB,
        argon2id::DEFAULT_ITERS,
        argon2id::DEFAULT_LANES,
    )
}

fn unlock_vault_impl(
    code: &[u8],
    keyfile: &[u8],
    upgrade_mem_kib: u32,
    upgrade_iters: u32,
    upgrade_lanes: u32,
) -> Result<(), VaultError> {
    if code.is_empty() {
        return Err(VaultError::WrongCode);
    }
    let dir = current_storage_dir()?;
    let mut meta = read_meta(&dir)?;
    let now = unix_now_secs();
    if meta.lockout_until > now {
        return Err(VaultError::RateLimited);
    }
    if meta.require_keyfile && keyfile.is_empty() {
        return Err(VaultError::KeyfileRequired);
    }

    let aad = wrap_aad(&meta);
    let mut kek = derive_kek(&meta, code, keyfile)?;
    let res = aead_decrypt(&kek, &meta.key_nonce, &aad, &meta.wrapped_key);
    zeroize(&mut kek);

    let mut key_vec = match res {
        Ok(v) => v,
        Err(VaultError::WrongCode) => {
            meta.failed_attempts = meta.failed_attempts.saturating_add(1);
            let wait = cooldown_secs_for_attempts(meta.failed_attempts);
            meta.lockout_until = if wait > 0 { now.saturating_add(wait) } else { 0 };
            let _ = write_meta(&dir, &meta);
            return Err(VaultError::WrongCode);
        }
        Err(err) => return Err(err),
    };
    if key_vec.len() != KEY_LEN {
        zeroize(&mut key_vec);
        return Err(VaultError::BadFormat);
    }
    let mut master_key = [0u8; KEY_LEN];
    master_key.copy_from_slice(&key_vec);
    zeroize(&mut key_vec);

    let mut dirty = false;
    if meta.failed_attempts != 0 || meta.lockout_until != 0 {
        meta.failed_attempts = 0;
        meta.lockout_until = 0;
        dirty = true;
    }
    // Seamlessly upgrade legacy CLV1 (PBKDF2) vaults to CLV2 (Argon2id).
    if meta.version == VAULT_SCHEMA_VERSION_V1 {
        let mut upgraded = meta.clone();
        if rewrap_meta_v2(
            &mut upgraded,
            &master_key,
            code,
            keyfile,
            upgrade_mem_kib,
            upgrade_iters,
            upgrade_lanes,
        )
        .is_ok()
        {
            meta = upgraded;
            dirty = true;
        }
    }
    if dirty {
        let _ = write_meta(&dir, &meta);
    }
    set_master_key(master_key);
    zeroize(&mut master_key);
    Ok(())
}

pub fn unlock_vault(code: &[u8]) -> Result<(), VaultError> {
    unlock_vault_v2(code, &[])
}

pub fn change_code_v2(
    old_code: &[u8],
    old_keyfile: &[u8],
    new_code: &[u8],
    new_keyfile: &[u8],
) -> Result<(), VaultError> {
    change_code_impl(
        old_code,
        old_keyfile,
        new_code,
        new_keyfile,
        argon2id::DEFAULT_MEM_KIB,
        argon2id::DEFAULT_ITERS,
        argon2id::DEFAULT_LANES,
    )
}

fn change_code_impl(
    old_code: &[u8],
    old_keyfile: &[u8],
    new_code: &[u8],
    new_keyfile: &[u8],
    mem_kib: u32,
    iters: u32,
    lanes: u32,
) -> Result<(), VaultError> {
    if new_code.is_empty() {
        return Err(VaultError::InvalidArg);
    }
    let dir = current_storage_dir()?;
    let mut meta = read_meta(&dir)?;
    let now = unix_now_secs();
    if meta.lockout_until > now {
        return Err(VaultError::RateLimited);
    }
    if meta.require_keyfile && old_keyfile.is_empty() {
        return Err(VaultError::KeyfileRequired);
    }

    let old_aad = wrap_aad(&meta);
    let mut old_kek = derive_kek(&meta, old_code, old_keyfile)?;
    let res = aead_decrypt(&old_kek, &meta.key_nonce, &old_aad, &meta.wrapped_key);
    zeroize(&mut old_kek);
    let mut key_vec = match res {
        Ok(v) => v,
        Err(VaultError::WrongCode) => {
            meta.failed_attempts = meta.failed_attempts.saturating_add(1);
            let wait = cooldown_secs_for_attempts(meta.failed_attempts);
            meta.lockout_until = if wait > 0 { now.saturating_add(wait) } else { 0 };
            let _ = write_meta(&dir, &meta);
            return Err(VaultError::WrongCode);
        }
        Err(err) => return Err(err),
    };
    if key_vec.len() != KEY_LEN {
        zeroize(&mut key_vec);
        return Err(VaultError::BadFormat);
    }
    let mut master_key = [0u8; KEY_LEN];
    master_key.copy_from_slice(&key_vec);
    zeroize(&mut key_vec);

    rewrap_meta_v2(
        &mut meta,
        &master_key,
        new_code,
        new_keyfile,
        mem_kib,
        iters,
        lanes,
    )?;
    set_master_key(master_key);
    zeroize(&mut master_key);
    write_meta(&dir, &meta)
}

pub fn change_code(old_code: &[u8], new_code: &[u8]) -> Result<(), VaultError> {
    change_code_v2(old_code, &[], new_code, &[])
}

pub fn set_remember_local(remember_local: bool) -> Result<(), VaultError> {
    let dir = current_storage_dir()?;
    let mut key = get_master_key()?;
    let mut meta = read_meta(&dir)?;
    if remember_local {
        if meta.require_keyfile {
            zeroize(&mut key);
            return Err(VaultError::InvalidArg);
        }
        let blob = dpapi::protect(&key);
        zeroize(&mut key);
        let blob = blob.ok_or(VaultError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "DPAPI unavailable",
        )))?;
        meta.dpapi_blob = Some(blob);
        meta.always_ask = false;
    } else {
        zeroize(&mut key);
        meta.dpapi_blob = None;
        meta.always_ask = true;
    }
    write_meta(&dir, &meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "clover_vault_test_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn sha256_fips_vector() {
        let digest = Sha256::digest(b"abc");
        assert_eq!(
            hex_encode(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_tc2() {
        let mac = HmacSha256::new(b"Jefe").mac_one(b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn pbkdf2_hmac_sha256_rfc7914_vector() {
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex_encode(&dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 4096);
        assert_eq!(
            hex_encode(&dk2),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn chacha20_poly1305_rfc8439_vector() {
        let key_bytes = hex_decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap();
        let nonce_bytes = hex_decode("070000004041424344454647").unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let key: [u8; 32] = key_bytes.try_into().unwrap();
        let nonce: [u8; 12] = nonce_bytes.try_into().unwrap();

        let ct_tag = aead_encrypt(&key, &nonce, &aad, pt);
        let expected_tag = "1ae10b594f09e26a7e902ecbd0600691";
        assert_eq!(hex_encode(&ct_tag[pt.len()..]), expected_tag);
        assert_eq!(
            hex_encode(&ct_tag[..16]),
            "d31a8d34648e60db7b86afbc53ef7ec2"
        );

        let dec = aead_decrypt(&key, &nonce, &aad, &ct_tag).unwrap();
        assert_eq!(dec, pt);

        // Tamper flips tag check
        let mut tampered = ct_tag.clone();
        tampered[0] ^= 1;
        assert!(matches!(
            aead_decrypt(&key, &nonce, &aad, &tampered),
            Err(VaultError::WrongCode)
        ));
    }

    #[test]
    fn vault_create_migrate_lock_unlock_and_change_code() {
        let _guard = crate::tests::FFI_TEST_LOCK.lock().unwrap();
        let dir = temp_dir("flow");
        fs::create_dir_all(dir.join("D877F783D5D3EF8C")).unwrap();
        let sample_payload = b"hello-clovergram-tdata-session-bytes-1234567890";
        let version: i32 = 7004007;
        let mut legacy = Vec::new();
        legacy.extend_from_slice(TDF_MAGIC);
        legacy.extend_from_slice(&version.to_le_bytes());
        legacy.extend_from_slice(sample_payload);
        legacy.extend_from_slice(&[0x42u8; 16]); // dummy MD5 tail
        let key_path = dir.join("key_datas");
        let map_path = dir.join("D877F783D5D3EF8C").join("maps");
        fs::write(&key_path, &legacy).unwrap();
        fs::write(&map_path, &legacy).unwrap();

        set_storage_dir(dir.clone());
        assert!(!exists());
        assert!(has_legacy_tdf());

        let migrated = create_vault(b"7391-secret", false).unwrap();
        assert_eq!(migrated, 2);
        assert!(exists());
        assert!(is_unlocked());
        assert!(!has_legacy_tdf());

        // On disk magic must be CLV!, never TDF$
        let disk_key = fs::read(&key_path).unwrap();
        assert_eq!(&disk_key[0..4], CLV_MAGIC);
        let disk_ver = i32::from_le_bytes([disk_key[4], disk_key[5], disk_key[6], disk_key[7]]);
        assert_eq!(disk_ver, version);
        assert_eq!(
            open_clv_payload(disk_ver, &disk_key[8..]).unwrap(),
            sample_payload
        );

        // Lock wipes key and prevents auto-unlock when always_ask=true
        lock_vault();
        assert!(!is_unlocked());
        assert!(try_auto_unlock().is_err());
        assert!(matches!(
            unlock_vault(b"wrong-code"),
            Err(VaultError::WrongCode)
        ));
        assert!(!is_unlocked());

        // Unlock with right code succeeds
        unlock_vault(b"7391-secret").unwrap();
        assert!(is_unlocked());
        assert_eq!(
            open_clv_payload(disk_ver, &disk_key[8..]).unwrap(),
            sample_payload
        );

        // Change code keeps existing CLV! files readable
        change_code(b"7391-secret", b"new-pass-2026").unwrap();
        lock_vault();
        assert!(matches!(
            unlock_vault(b"7391-secret"),
            Err(VaultError::WrongCode)
        ));
        unlock_vault(b"new-pass-2026").unwrap();
        assert_eq!(
            open_clv_payload(disk_ver, &disk_key[8..]).unwrap(),
            sample_payload
        );

        // Optional local DPAPI remember works on Windows
        #[cfg(windows)]
        {
            set_remember_local(true).unwrap();
            assert!(get_remember_local());
            lock_vault();
            try_auto_unlock().unwrap();
            assert!(is_unlocked());
            set_remember_local(false).unwrap();
            assert!(!get_remember_local());
            lock_vault();
            assert!(try_auto_unlock().is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clv1_auto_upgrades_to_clv2_argon2id_on_unlock() {
        let _guard = crate::tests::FFI_TEST_LOCK.lock().unwrap();
        let dir = temp_dir("v1_upgrade");
        fs::create_dir_all(&dir).unwrap();
        set_storage_dir(dir.clone());

        let mut master_key = [0x11u8; KEY_LEN];
        let salt = [0x22u8; SALT_LEN];
        let nonce = [0x33u8; NONCE_LEN];
        let mut kek = pbkdf2_hmac_sha256(b"legacy-pass", &salt, 10_000);
        let wrapped = aead_encrypt(&kek, &nonce, WRAP_AAD_V1, &master_key);
        zeroize(&mut kek);
        let v1_json = format!(
            "{{\n  \"version\": 1,\n  \"kdf_iters\": 10000,\n  \"salt\": \"{}\",\n  \"key_nonce\": \"{}\",\n  \"wrapped_key\": \"{}\",\n  \"always_ask\": true\n}}\n",
            hex_encode(&salt),
            hex_encode(&nonce),
            hex_encode(&wrapped)
        );
        fs::write(vault_meta_path(&dir), v1_json).unwrap();
        assert_eq!(vault_version(), 1);

        // Encrypt a sample payload under master_key
        set_master_key(master_key);
        let sealed = seal_tdf_payload(7004007, b"session-v1").unwrap();
        lock_vault();
        zeroize(&mut master_key);

        // Unlock upgrades v1 -> v2 (small test params so debug runs fast)
        unlock_vault_impl(b"legacy-pass", &[], 8_192, 1, 1).unwrap();
        assert_eq!(vault_version(), 2);
        assert_eq!(open_clv_payload(7004007, &sealed).unwrap(), b"session-v1");

        // Re-unlock under v2 works
        lock_vault();
        unlock_vault_impl(b"legacy-pass", &[], 8_192, 1, 1).unwrap();
        assert_eq!(open_clv_payload(7004007, &sealed).unwrap(), b"session-v1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clv2_keyfile_aad_tamper_and_persistent_lockout() {
        let _guard = crate::tests::FFI_TEST_LOCK.lock().unwrap();
        let dir = temp_dir("v2_sec");
        fs::create_dir_all(&dir).unwrap();
        set_storage_dir(dir.clone());

        let keyfile = b"usb-second-factor-64-bytes-secret-keyfile-material-1234567890ab";
        create_vault_impl(b"strong-pass", keyfile, true, 8_192, 1, 1).unwrap();
        assert_eq!(vault_version(), 2);
        assert!(requires_keyfile());
        // DPAPI remember must stay disabled whenever keyfile is required
        assert!(!get_remember_local());

        lock_vault();
        assert!(try_auto_unlock().is_err());
        assert!(matches!(
            unlock_vault_impl(b"strong-pass", &[], 8_192, 1, 1),
            Err(VaultError::KeyfileRequired)
        ));
        // Wrong keyfile fails 4 times -> persistent lockout activates
        for _ in 0..4 {
            assert!(matches!(
                unlock_vault_impl(b"strong-pass", b"wrong-keyfile", 8_192, 1, 1),
                Err(VaultError::WrongCode)
            ));
        }
        assert!(lockout_remaining_secs() > 0);
        // Simulate process restart
        set_storage_dir(dir.clone());
        assert!(matches!(
            unlock_vault_impl(b"strong-pass", keyfile, 8_192, 1, 1),
            Err(VaultError::RateLimited)
        ));

        // Clear lockout for tamper test
        let mut meta = read_meta(&dir).unwrap();
        meta.failed_attempts = 0;
        meta.lockout_until = 0;
        // Tamper require_keyfile -> AAD mismatch must reject even with matching KEK
        let mut tampered = meta.clone();
        tampered.require_keyfile = false;
        write_meta(&dir, &tampered).unwrap();
        assert!(matches!(
            unlock_vault_impl(b"strong-pass", &[], 8_192, 1, 1),
            Err(VaultError::WrongCode)
        ));

        // Restore valid meta and unlock with both factors
        write_meta(&dir, &meta).unwrap();
        unlock_vault_impl(b"strong-pass", keyfile, 8_192, 1, 1).unwrap();
        assert!(is_unlocked());
        let _ = fs::remove_dir_all(&dir);
    }
}