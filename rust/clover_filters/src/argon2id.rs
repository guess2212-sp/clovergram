//! Pure-Rust RFC 7693 Blake2b + RFC 9106 Argon2id (version 0x13, type 2).
//! Verified against official RFC 7693 and RFC 9106 Section 5.3 test vectors.

use std::sync::atomic::{compiler_fence, Ordering};

pub const DEFAULT_MEM_KIB: u32 = 65_536; // 64 MiB
pub const DEFAULT_ITERS: u32 = 4;
pub const DEFAULT_LANES: u32 = 1;
pub const MIN_MEM_KIB: u32 = 8_192;
pub const MAX_MEM_KIB: u32 = 262_144;
pub const MAX_ITERS: u32 = 32;
pub const MAX_LANES: u32 = 16;

const BLOCK_WORDS: usize = 128; // 1024 bytes = 128 x u64
const BLOCK_BYTES: usize = 1024;
const ARGON2_VERSION: u32 = 0x13;
const ARGON2_TYPE_ID: u32 = 2;

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(w, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

struct Blake2b {
    h: [u64; 8],
    t: u128,
    buf: [u8; 128],
    buf_len: usize,
    out_len: usize,
}

impl Blake2b {
    fn new(out_len: usize) -> Self {
        assert!((1..=64).contains(&out_len));
        let mut h = BLAKE2B_IV;
        h[0] ^= 0x0101_0000 ^ (out_len as u64);
        Self {
            h,
            t: 0,
            buf: [0u8; 128],
            buf_len: 0,
            out_len,
        }
    }

    #[inline(always)]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    fn compress(&mut self, block: &[u8; 128], last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            let o = i * 8;
            m[i] = u64::from_le_bytes([
                block[o],
                block[o + 1],
                block[o + 2],
                block[o + 3],
                block[o + 4],
                block[o + 5],
                block[o + 6],
                block[o + 7],
            ]);
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= self.t as u64;
        v[13] ^= (self.t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for s in &BLAKE2B_SIGMA {
            Self::g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 128 {
                self.t += 128;
                let block = self.buf;
                self.compress(&block, false);
                self.buf_len = 0;
            }
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    fn finalize(mut self) -> Vec<u8> {
        self.t += self.buf_len as u128;
        for b in &mut self.buf[self.buf_len..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);
        let mut out = vec![0u8; self.out_len];
        for i in 0..self.out_len {
            out[i] = ((self.h[i / 8] >> ((i % 8) * 8)) & 0xff) as u8;
        }
        zeroize_u64s(&mut self.h);
        zeroize_bytes(&mut self.buf);
        out
    }

    fn digest(out_len: usize, data: &[u8]) -> Vec<u8> {
        let mut h = Self::new(out_len);
        h.update(data);
        h.finalize()
    }
}

/// RFC 9106 Section 3.3 variable-length hash `H'`.
fn blake2b_long(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut len_prefixed = Vec::with_capacity(4 + input.len());
    len_prefixed.extend_from_slice(&(out_len as u32).to_le_bytes());
    len_prefixed.extend_from_slice(input);

    if out_len <= 64 {
        let res = Blake2b::digest(out_len, &len_prefixed);
        zeroize_bytes(&mut len_prefixed);
        return res;
    }

    let r = out_len.div_ceil(32) - 2;
    let mut out = Vec::with_capacity(out_len);
    let mut v = Blake2b::digest(64, &len_prefixed);
    zeroize_bytes(&mut len_prefixed);
    out.extend_from_slice(&v[..32]);

    for _ in 2..=r {
        let next = Blake2b::digest(64, &v);
        zeroize_bytes(&mut v);
        v = next;
        out.extend_from_slice(&v[..32]);
    }
    let rem = out_len - 32 * r;
    let tail = Blake2b::digest(rem, &v);
    zeroize_bytes(&mut v);
    out.extend_from_slice(&tail);
    out
}

#[inline(always)]
fn f_bla_mka(x: u64, y: u64) -> u64 {
    let x_lo = x & 0xffff_ffff;
    let y_lo = y & 0xffff_ffff;
    x.wrapping_add(y).wrapping_add(2u64.wrapping_mul(x_lo.wrapping_mul(y_lo)))
}

#[inline(always)]
fn gb(a: u64, b: u64, c: u64, d: u64) -> (u64, u64, u64, u64) {
    let mut a = f_bla_mka(a, b);
    let mut d = (d ^ a).rotate_right(32);
    let mut c = f_bla_mka(c, d);
    let mut b = (b ^ c).rotate_right(24);
    a = f_bla_mka(a, b);
    d = (d ^ a).rotate_right(16);
    c = f_bla_mka(c, d);
    b = (b ^ c).rotate_right(63);
    (a, b, c, d)
}

#[inline(always)]
fn permute_16(v: &mut [u64; 16]) {
    let (v0, v4, v8, v12) = gb(v[0], v[4], v[8], v[12]);
    v[0] = v0; v[4] = v4; v[8] = v8; v[12] = v12;
    let (v1, v5, v9, v13) = gb(v[1], v[5], v[9], v[13]);
    v[1] = v1; v[5] = v5; v[9] = v9; v[13] = v13;
    let (v2, v6, v10, v14) = gb(v[2], v[6], v[10], v[14]);
    v[2] = v2; v[6] = v6; v[10] = v10; v[14] = v14;
    let (v3, v7, v11, v15) = gb(v[3], v[7], v[11], v[15]);
    v[3] = v3; v[7] = v7; v[11] = v11; v[15] = v15;

    let (v0, v5, v10, v15) = gb(v[0], v[5], v[10], v[15]);
    v[0] = v0; v[5] = v5; v[10] = v10; v[15] = v15;
    let (v1, v6, v11, v12) = gb(v[1], v[6], v[11], v[12]);
    v[1] = v1; v[6] = v6; v[11] = v11; v[12] = v12;
    let (v2, v7, v8, v13) = gb(v[2], v[7], v[8], v[13]);
    v[2] = v2; v[7] = v7; v[8] = v8; v[13] = v13;
    let (v3, v4, v9, v14) = gb(v[3], v[4], v[9], v[14]);
    v[3] = v3; v[4] = v4; v[9] = v9; v[14] = v14;
}

fn fill_block(prev: &[u64; BLOCK_WORDS], ref_blk: &[u64; BLOCK_WORDS], dst: &mut [u64; BLOCK_WORDS], xor_dst: bool) {
    let mut r = [0u64; BLOCK_WORDS];
    for i in 0..BLOCK_WORDS {
        r[i] = prev[i] ^ ref_blk[i];
    }
    let mut z = r;

    // 8 rows of 16 u64s
    for row in 0..8 {
        let base = row * 16;
        let mut v = [0u64; 16];
        v.copy_from_slice(&z[base..base + 16]);
        permute_16(&mut v);
        z[base..base + 16].copy_from_slice(&v);
    }

    // 8 columns of 8 pairs of u64s
    for col in 0..8 {
        let mut v = [0u64; 16];
        for row in 0..8 {
            let base = row * 16 + col * 2;
            v[row * 2] = z[base];
            v[row * 2 + 1] = z[base + 1];
        }
        permute_16(&mut v);
        for row in 0..8 {
            let base = row * 16 + col * 2;
            z[base] = v[row * 2];
            z[base + 1] = v[row * 2 + 1];
        }
    }

    if xor_dst {
        for i in 0..BLOCK_WORDS {
            dst[i] ^= z[i] ^ r[i];
        }
    } else {
        for i in 0..BLOCK_WORDS {
            dst[i] = z[i] ^ r[i];
        }
    }
}

fn bytes_to_block(bytes: &[u8]) -> [u64; BLOCK_WORDS] {
    debug_assert_eq!(bytes.len(), BLOCK_BYTES);
    let mut out = [0u64; BLOCK_WORDS];
    for i in 0..BLOCK_WORDS {
        let o = i * 8;
        out[i] = u64::from_le_bytes([
            bytes[o],
            bytes[o + 1],
            bytes[o + 2],
            bytes[o + 3],
            bytes[o + 4],
            bytes[o + 5],
            bytes[o + 6],
            bytes[o + 7],
        ]);
    }
    out
}

fn next_addresses(
    zero_block: &[u64; BLOCK_WORDS],
    input_block: &mut [u64; BLOCK_WORDS],
    address_block: &mut [u64; BLOCK_WORDS],
) {
    input_block[6] = input_block[6].wrapping_add(1);
    let mut tmp = [0u64; BLOCK_WORDS];
    fill_block(zero_block, input_block, &mut tmp, false);
    fill_block(zero_block, &tmp, address_block, false);
}

fn compute_ref_index(
    pass: u32,
    slice: u32,
    index: usize,
    segment_len: usize,
    lane_len: usize,
    same_lane: bool,
    j1: u32,
) -> usize {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            index - 1
        } else if same_lane {
            slice as usize * segment_len + index - 1
        } else {
            slice as usize * segment_len - usize::from(index == 0)
        }
    } else if same_lane {
        lane_len - segment_len + index - 1
    } else {
        lane_len - segment_len - usize::from(index == 0)
    };

    let rel_pos = ((j1 as u64).wrapping_mul(j1 as u64)) >> 32;
    let rel_pos = (ref_area_size as u64) - 1 - (((ref_area_size as u64) * rel_pos) >> 32);

    let start_pos = if pass != 0 && slice != 3 {
        (slice as usize + 1) * segment_len
    } else {
        0
    };
    (start_pos + rel_pos as usize) % lane_len
}

/// Core RFC 9106 Argon2id function (supports arbitrary secret/ad for vector verification).
pub fn argon2id_raw(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    mem_kib: u32,
    iters: u32,
    lanes: u32,
    tag_len: usize,
) -> Option<Vec<u8>> {
    if lanes == 0 || iters == 0 || tag_len < 4 || mem_kib < 8 * lanes {
        return None;
    }

    let segment_len = (mem_kib / (4 * lanes)) as usize;
    let lane_len = segment_len * 4;
    let total_blocks = lane_len * lanes as usize;

    let mut h0_in = Blake2b::new(64);
    h0_in.update(&lanes.to_le_bytes());
    h0_in.update(&(tag_len as u32).to_le_bytes());
    h0_in.update(&mem_kib.to_le_bytes());
    h0_in.update(&iters.to_le_bytes());
    h0_in.update(&ARGON2_VERSION.to_le_bytes());
    h0_in.update(&ARGON2_TYPE_ID.to_le_bytes());
    h0_in.update(&(password.len() as u32).to_le_bytes());
    h0_in.update(password);
    h0_in.update(&(salt.len() as u32).to_le_bytes());
    h0_in.update(salt);
    h0_in.update(&(secret.len() as u32).to_le_bytes());
    h0_in.update(secret);
    h0_in.update(&(ad.len() as u32).to_le_bytes());
    h0_in.update(ad);
    let mut h0 = h0_in.finalize();

    let mut blocks = vec![[0u64; BLOCK_WORDS]; total_blocks];

    // Initialize first 2 blocks of each lane
    let mut seed = Vec::with_capacity(64 + 8);
    seed.extend_from_slice(&h0);
    seed.extend_from_slice(&[0u8; 8]);
    for lane in 0..lanes as usize {
        seed[68..72].copy_from_slice(&(lane as u32).to_le_bytes());
        for block_idx in 0u32..2 {
            seed[64..68].copy_from_slice(&block_idx.to_le_bytes());
            let mut raw = blake2b_long(&seed, BLOCK_BYTES);
            blocks[lane * lane_len + block_idx as usize] = bytes_to_block(&raw);
            zeroize_bytes(&mut raw);
        }
    }
    zeroize_bytes(&mut seed);
    zeroize_bytes(&mut h0);

    let zero_block = [0u64; BLOCK_WORDS];
    for pass in 0..iters {
        for slice in 0..4u32 {
            for lane in 0..lanes {
                let data_independent = pass == 0 && slice < 2;
                let mut input_block = [0u64; BLOCK_WORDS];
                let mut address_block = [0u64; BLOCK_WORDS];
                if data_independent {
                    input_block[0] = pass as u64;
                    input_block[1] = lane as u64;
                    input_block[2] = slice as u64;
                    input_block[3] = total_blocks as u64;
                    input_block[4] = iters as u64;
                    input_block[5] = ARGON2_TYPE_ID as u64;
                }

                let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
                let lane_base = lane as usize * lane_len;
                for index in start_idx..segment_len {
                    let cur_lane_idx = slice as usize * segment_len + index;
                    let prev_lane_idx = if cur_lane_idx == 0 {
                        lane_len - 1
                    } else {
                        cur_lane_idx - 1
                    };
                    let prev_block = blocks[lane_base + prev_lane_idx];

                    let pseudo_rand = if data_independent {
                        if index % BLOCK_WORDS == 0 {
                            next_addresses(&zero_block, &mut input_block, &mut address_block);
                        }
                        address_block[index % BLOCK_WORDS]
                    } else {
                        prev_block[0]
                    };

                    let j1 = pseudo_rand as u32;
                    let j2 = (pseudo_rand >> 32) as u32;
                    let ref_lane = if pass == 0 && slice == 0 {
                        lane as usize
                    } else {
                        (j2 % lanes) as usize
                    };
                    let ref_idx = compute_ref_index(
                        pass,
                        slice,
                        index,
                        segment_len,
                        lane_len,
                        ref_lane == lane as usize,
                        j1,
                    );
                    let ref_block = blocks[ref_lane * lane_len + ref_idx];
                    let dst = &mut blocks[lane_base + cur_lane_idx];
                    fill_block(&prev_block, &ref_block, dst, pass > 0);
                }
            }
        }
    }

    // XOR final column across all lanes
    let mut final_block = blocks[lane_len - 1];
    for lane in 1..lanes as usize {
        let last = &blocks[lane * lane_len + lane_len - 1];
        for i in 0..BLOCK_WORDS {
            final_block[i] ^= last[i];
        }
    }
    for blk in &mut blocks {
        zeroize_u64s(blk);
    }

    let mut final_bytes = [0u8; BLOCK_BYTES];
    for i in 0..BLOCK_WORDS {
        final_bytes[i * 8..i * 8 + 8].copy_from_slice(&final_block[i].to_le_bytes());
    }
    zeroize_u64s(&mut final_block);

    let out = blake2b_long(&final_bytes, tag_len);
    zeroize_bytes(&mut final_bytes);
    Some(out)
}

/// Derive a 32-byte key with Argon2id (empty secret/ad).
pub fn derive_key_32(
    password: &[u8],
    salt: &[u8],
    mem_kib: u32,
    iters: u32,
    lanes: u32,
) -> Option<[u8; 32]> {
    let mut out = argon2id_raw(password, salt, &[], &[], mem_kib, iters, lanes, 32)?;
    let arr: [u8; 32] = out.as_slice().try_into().ok()?;
    zeroize_bytes(&mut out);
    Some(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(H[(b >> 4) as usize] as char);
            s.push(H[(b & 0xf) as usize] as char);
        }
        s
    }

    #[test]
    fn blake2b_rfc7693_abc_vector() {
        let digest = Blake2b::digest(64, b"abc");
        assert_eq!(
            hex(&digest),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn argon2id_rfc9106_section_5_3_vector() {
        let pwd = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let tag = argon2id_raw(&pwd, &salt, &secret, &ad, 32, 3, 4, 32).unwrap();
        assert_eq!(
            hex(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }
}
