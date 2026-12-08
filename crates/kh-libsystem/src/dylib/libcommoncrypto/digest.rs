//! MD5 (RFC 1321), SHA-1 and SHA-256 (FIPS 180-4) behind `CCDigest` and the
//! corecrypto calls Apple `ld` uses for UUIDs and code signature page hashes.
//! Behaviour follows `tests/golden/digest`.

// The round functions index fixed-size tables with loop counters, split input
// into whole blocks and count the bytes buffered (always below 64).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::many_single_char_names
)]

use core::ffi::{c_int, c_void};

const BLOCK: usize = 64;

const PARAM_ERROR: c_int = -4300;
const UNIMPLEMENTED: c_int = -4305;

const ALG_MD5: u32 = 3;
const ALG_SHA1: u32 = 8;
const ALG_SHA256: u32 = 10;

type Compress = unsafe extern "C" fn(*mut u32, usize, *const u8);
type Final = unsafe extern "C" fn(*const Info, *mut u8, *mut u8);

/// `struct ccdigest_info`, the leading fields.
#[repr(C)]
pub(crate) struct Info {
    output_size: usize,
    state_size: usize,
    block_size: usize,
    oid_size: usize,
    oid: *const u8,
    initial_state: *const u32,
    compress: Compress,
    final_digest: Final,
}

// SAFETY: immutable tables of constants and code.
unsafe impl Sync for Info {}

// ── compression functions ───────────────────────────────────────────────────

const MD5_INITIAL: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
const SHA1_INITIAL: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];
const SHA256_INITIAL: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[rustfmt::skip]
const MD5_K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
    0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
    0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
    0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed, 0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
    0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
    0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
    0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
];

#[rustfmt::skip]
const MD5_SHIFT: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

/// The sixteen words of one block.
unsafe fn words(block: *const u8, big_endian: bool) -> [u32; 16] {
    core::array::from_fn(|i| {
        // SAFETY: the block is 64 bytes.
        let raw = unsafe { block.add(i * 4).cast::<[u8; 4]>().read() };
        if big_endian {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        }
    })
}

/// Add the working variables back into the state.
unsafe fn fold<const N: usize>(state: *mut u32, work: [u32; N]) {
    for (i, value) in work.into_iter().enumerate() {
        // SAFETY: the state holds `N` words (possibly unaligned inside a context).
        unsafe {
            let slot = state.add(i);
            slot.write_unaligned(slot.read_unaligned().wrapping_add(value));
        }
    }
}

unsafe fn load<const N: usize>(state: *const u32) -> [u32; N] {
    // SAFETY: the state holds `N` words.
    core::array::from_fn(|i| unsafe { state.add(i).read_unaligned() })
}

unsafe extern "C" fn md5_compress(state: *mut u32, blocks: usize, data: *const u8) {
    for n in 0..blocks {
        // SAFETY: `blocks` blocks of input and a four-word state.
        unsafe {
            let m = words(data.add(n * BLOCK), false);
            let [mut a, mut b, mut c, mut d] = load::<4>(state);
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | (!b & d), i),
                    1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
                a = d;
                d = c;
                c = b;
                b = b.wrapping_add(sum.rotate_left(MD5_SHIFT[(i / 16) * 4 + i % 4]));
            }
            fold(state, [a, b, c, d]);
        }
    }
}

unsafe extern "C" fn sha1_compress(state: *mut u32, blocks: usize, data: *const u8) {
    for n in 0..blocks {
        // SAFETY: `blocks` blocks of input and a five-word state.
        unsafe {
            let mut w = words(data.add(n * BLOCK), true);
            let [mut a, mut b, mut c, mut d, mut e] = load::<5>(state);
            for i in 0..80 {
                if i >= 16 {
                    w[i % 16] = (w[(i + 13) % 16] ^ w[(i + 8) % 16] ^ w[(i + 2) % 16] ^ w[i % 16])
                        .rotate_left(1);
                }
                let (f, k) = match i / 20 {
                    0 => ((b & c) | (!b & d), 0x5a82_7999),
                    1 => (b ^ c ^ d, 0x6ed9_eba1),
                    2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                    _ => (b ^ c ^ d, 0xca62_c1d6),
                };
                let next = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(w[i % 16]);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = next;
            }
            fold(state, [a, b, c, d, e]);
        }
    }
}

unsafe extern "C" fn sha256_compress(state: *mut u32, blocks: usize, data: *const u8) {
    for n in 0..blocks {
        // SAFETY: `blocks` blocks of input and an eight-word state.
        unsafe {
            let mut w = words(data.add(n * BLOCK), true);
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = load::<8>(state);
            for i in 0..64 {
                if i >= 16 {
                    let x = w[(i + 1) % 16];
                    let y = w[(i + 14) % 16];
                    let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
                    let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
                    w[i % 16] = w[i % 16]
                        .wrapping_add(s0)
                        .wrapping_add(w[(i + 9) % 16])
                        .wrapping_add(s1);
                }
                let big1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let choose = (e & f) ^ (!e & g);
                let t1 = h
                    .wrapping_add(big1)
                    .wrapping_add(choose)
                    .wrapping_add(SHA256_K[i])
                    .wrapping_add(w[i % 16]);
                let big0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let majority = (a & b) ^ (a & c) ^ (b & c);
                let t2 = big0.wrapping_add(majority);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            fold(state, [a, b, c, d, e, f, g, h]);
        }
    }
}

// ── streaming ───────────────────────────────────────────────────────────────
//
// A context is the size programs declare for it: the state, a 64-bit count of
// bits compressed, one block of buffer and the number of bytes in it.

struct Context {
    state: *mut u32,
    bits: *mut u64,
    buffer: *mut u8,
    buffered: *mut u32,
}

unsafe fn context(info: &Info, ctx: *mut u8) -> Context {
    // SAFETY: caller storage of the declared size.
    unsafe {
        let bits = ctx.add(info.state_size);
        let buffer = bits.add(8);
        Context {
            state: ctx.cast(),
            bits: bits.cast(),
            buffer,
            buffered: buffer.add(BLOCK).cast(),
        }
    }
}

unsafe fn init(info: &Info, ctx: *mut u8) {
    // SAFETY: context storage and the algorithm's initial state.
    unsafe {
        let c = context(info, ctx);
        core::ptr::copy_nonoverlapping(info.initial_state.cast::<u8>(), ctx, info.state_size);
        c.bits.write_unaligned(0);
        c.buffered.write_unaligned(0);
    }
}

unsafe fn update(info: &Info, ctx: *mut u8, mut data: *const u8, mut len: usize) {
    // SAFETY: context storage and `len` readable bytes.
    unsafe {
        let c = context(info, ctx);
        let mut held = (c.buffered.read_unaligned() as usize).min(BLOCK - 1);
        let mut bits = c.bits.read_unaligned();
        if held != 0 {
            let take = len.min(BLOCK - held);
            core::ptr::copy_nonoverlapping(data, c.buffer.add(held), take);
            held += take;
            data = data.add(take);
            len -= take;
            if held == BLOCK {
                (info.compress)(c.state, 1, c.buffer);
                bits = bits.wrapping_add(512);
                held = 0;
            }
        }
        let whole = len / BLOCK;
        if whole != 0 {
            (info.compress)(c.state, whole, data);
            bits = bits.wrapping_add(whole as u64 * 512);
            data = data.add(whole * BLOCK);
            len -= whole * BLOCK;
        }
        if len != 0 {
            core::ptr::copy_nonoverlapping(data, c.buffer.add(held), len);
            held += len;
        }
        c.bits.write_unaligned(bits);
        c.buffered.write_unaligned(held as u32);
    }
}

/// Pad, compress what is left and write the digest. MD5 is little endian.
unsafe fn finish(info: &Info, ctx: *mut u8, out: *mut u8, big_endian: bool) {
    // SAFETY: context storage and `output_size` writable bytes.
    unsafe {
        let c = context(info, ctx);
        let mut held = (c.buffered.read_unaligned() as usize).min(BLOCK - 1);
        let bits = c.bits.read_unaligned().wrapping_add(held as u64 * 8);
        c.buffer.add(held).write(0x80);
        held += 1;
        if held > BLOCK - 8 {
            core::ptr::write_bytes(c.buffer.add(held), 0, BLOCK - held);
            (info.compress)(c.state, 1, c.buffer);
            held = 0;
        }
        core::ptr::write_bytes(c.buffer.add(held), 0, BLOCK - 8 - held);
        let length = if big_endian {
            bits.to_be_bytes()
        } else {
            bits.to_le_bytes()
        };
        core::ptr::copy_nonoverlapping(length.as_ptr(), c.buffer.add(BLOCK - 8), 8);
        (info.compress)(c.state, 1, c.buffer);
        for i in 0..info.output_size / 4 {
            let word = c.state.add(i).read_unaligned();
            let bytes = if big_endian {
                word.to_be_bytes()
            } else {
                word.to_le_bytes()
            };
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.add(i * 4), 4);
        }
    }
}

unsafe extern "C" fn sha_final(info: *const Info, ctx: *mut u8, out: *mut u8) {
    // SAFETY: one of the tables below, as `di->final` is called.
    if let Some(info) = unsafe { info.as_ref() }
        && !ctx.is_null()
        && !out.is_null()
    {
        unsafe { finish(info, ctx, out, true) };
    }
}

unsafe extern "C" fn md5_final(info: *const Info, ctx: *mut u8, out: *mut u8) {
    // SAFETY: as above.
    if let Some(info) = unsafe { info.as_ref() }
        && !ctx.is_null()
        && !out.is_null()
    {
        unsafe { finish(info, ctx, out, false) };
    }
}

const fn info(initial: &'static [u32], compress: Compress, final_digest: Final) -> Info {
    Info {
        output_size: initial.len() * 4,
        state_size: initial.len() * 4,
        block_size: BLOCK,
        oid_size: 0,
        oid: core::ptr::null(),
        initial_state: initial.as_ptr(),
        compress,
        final_digest,
    }
}

static MD5: Info = info(&MD5_INITIAL, md5_compress, md5_final);
static SHA1: Info = info(&SHA1_INITIAL, sha1_compress, sha_final);
static SHA256: Info = info(&SHA256_INITIAL, sha256_compress, sha_final);

// ── exports ─────────────────────────────────────────────────────────────────

/// `ccsha256_di` (a function: programs call it).
#[unsafe(no_mangle)]
pub(crate) extern "C" fn ccsha256_di() -> *const Info {
    &raw const SHA256
}

/// `ccsha1_di`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn ccsha1_di() -> *const Info {
    &raw const SHA1
}

/// `ccdigest_init`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ccdigest_init(di: *const Info, ctx: *mut c_void) {
    // SAFETY: a table from above and context storage, or NULL.
    if let Some(di) = unsafe { di.as_ref() }
        && !ctx.is_null()
    {
        unsafe { init(di, ctx.cast()) };
    }
}

/// `ccdigest_update`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ccdigest_update(
    di: *const Info,
    ctx: *mut c_void,
    len: usize,
    data: *const c_void,
) {
    // SAFETY: a table from above, context storage and `len` bytes.
    if let Some(di) = unsafe { di.as_ref() }
        && !ctx.is_null()
        && !data.is_null()
    {
        unsafe { update(di, ctx.cast(), data.cast(), len) };
    }
}

/// `ccdigest_final`: the same as calling `di->final`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ccdigest_final(di: *const Info, ctx: *mut c_void, out: *mut u8) {
    // SAFETY: a table from above or NULL.
    if let Some(table) = unsafe { di.as_ref() } {
        unsafe { (table.final_digest)(di, ctx.cast(), out) };
    }
}

/// `CCDigest` for MD5, SHA-1 and SHA-256.
#[unsafe(export_name = "CCDigest")]
pub(crate) unsafe extern "C" fn cc_digest(
    algorithm: u32,
    data: *const u8,
    length: usize,
    output: *mut u8,
) -> c_int {
    let (table, big_endian) = match algorithm {
        ALG_MD5 => (&MD5, false),
        ALG_SHA1 => (&SHA1, true),
        ALG_SHA256 => (&SHA256, true),
        _ => return UNIMPLEMENTED,
    };
    if output.is_null() || data.is_null() {
        return PARAM_ERROR;
    }
    // Large enough for the biggest context here.
    let mut storage = [0_u64; 16];
    let ctx = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: local context, `length` input bytes, `output_size` output bytes.
    unsafe {
        init(table, ctx);
        update(table, ctx, data, length);
        finish(table, ctx, output, big_endian);
    }
    0
}
