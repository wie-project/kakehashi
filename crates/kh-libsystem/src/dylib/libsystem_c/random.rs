//! Pseudo-random generators: `rand`/`srand`, `random` family, `*rand48` family.
//!
//! The sequences are the ones macOS produces (`tests/golden/memenv`), so
//! programs seeded with a fixed value behave the same:
//! * `rand` is Park–Miller (`x = 16807 * x mod 2^31-1`) over the stored seed,
//!   with a zero state replaced by 123459876 at the next call;
//! * `random` is the additive feedback generator with 31 words and separation
//!   3 (as in BSD), seeded through the same Park–Miller step, 310 values
//!   discarded;
//! * `*rand48` is the POSIX 48-bit linear congruential generator.

// Indices are bounded by the fixed state size and the arithmetic wraps by design.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::integer_division
)]

use core::ffi::{c_int, c_long};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const MODULUS: i64 = 0x7fff_ffff;

/// Spin lock around the generator state (guest threads may share the PRNG).
struct Lock(AtomicBool);

impl Lock {
    const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    fn with<T>(&self, f: impl FnOnce() -> T) -> T {
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let r = f();
        self.0.store(false, Ordering::Release);
        r
    }
}

/// One Park–Miller step (Schrage's decomposition, signed 64-bit).
fn park_miller(x: i64) -> i64 {
    let hi = x / 127_773;
    let lo = x % 127_773;
    let t = 16_807_i64
        .saturating_mul(lo)
        .saturating_sub(2_836_i64.saturating_mul(hi));
    if t < 0 { t.saturating_add(MODULUS) } else { t }
}

static RAND_STATE: AtomicU32 = AtomicU32::new(1);

/// C `srand` → nlist `_srand`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn srand(seed: u32) {
    RAND_STATE.store(seed, Ordering::Relaxed);
}

/// C `rand` → nlist `_rand`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn rand() -> c_int {
    static LOCK: Lock = Lock::new();
    LOCK.with(|| {
        let cur = RAND_STATE.load(Ordering::Relaxed);
        let x = if cur == 0 {
            123_459_876
        } else {
            i64::from(cur)
        };
        let next = park_miller(x);
        RAND_STATE.store(u32::try_from(next).unwrap_or(1), Ordering::Relaxed);
        c_int::try_from(next).unwrap_or(0)
    })
}

const DEG: usize = 31;
const SEP: usize = 3;

struct Additive {
    state: [u32; DEG],
    front: usize,
    rear: usize,
}

static mut RANDOM: Additive = Additive {
    state: [0; DEG],
    front: SEP,
    rear: 0,
};
static RANDOM_SEEDED: AtomicBool = AtomicBool::new(false);
static RANDOM_LOCK: Lock = Lock::new();

/// BSD `good_rand`: Park–Miller on a signed word, zero mapped to 123459876.
fn good_rand(word: u32) -> u32 {
    let mut x = i64::from(i32::from_ne_bytes(word.to_ne_bytes()));
    if x == 0 {
        x = 123_459_876;
    }
    let hi = x / 127_773;
    let lo = x % 127_773;
    let mut t = 16_807_i64
        .saturating_mul(lo)
        .saturating_sub(2_836_i64.saturating_mul(hi));
    if t < 0 {
        t = t.saturating_add(MODULUS);
    }
    u32::try_from(t & 0xffff_ffff).unwrap_or(0)
}

fn next_additive(g: &mut Additive) -> u32 {
    let sum = g.state[g.front].wrapping_add(g.state[g.rear]);
    g.state[g.front] = sum;
    g.front = (g.front + 1) % DEG;
    g.rear = (g.rear + 1) % DEG;
    (sum >> 1) & 0x7fff_ffff
}

fn seed_additive(g: &mut Additive, seed: u32) {
    g.state[0] = seed;
    for i in 1..DEG {
        g.state[i] = good_rand(g.state[i - 1]);
    }
    g.front = SEP;
    g.rear = 0;
    for _ in 0..(10 * DEG) {
        let _ = next_additive(g);
    }
}

/// C `srandom` → nlist `_srandom`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn srandom(seed: u32) {
    RANDOM_LOCK.with(|| {
        // SAFETY: guarded by `RANDOM_LOCK`.
        let g = unsafe { &mut *core::ptr::addr_of_mut!(RANDOM) };
        seed_additive(g, seed);
        RANDOM_SEEDED.store(true, Ordering::Relaxed);
    });
}

/// C `random` → nlist `_random`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn random() -> c_long {
    RANDOM_LOCK.with(|| {
        // SAFETY: guarded by `RANDOM_LOCK`.
        let g = unsafe { &mut *core::ptr::addr_of_mut!(RANDOM) };
        if !RANDOM_SEEDED.swap(true, Ordering::Relaxed) {
            seed_additive(g, 1);
        }
        c_long::from(next_additive(g))
    })
}

// ── *rand48 ─────────────────────────────────────────────────────────────────

const MASK48: u64 = (1 << 48) - 1;
static RAND48_LOCK: Lock = Lock::new();
static mut RAND48: [u16; 3] = [0x330e, 0xabcd, 0x1234];
static mut RAND48_A: u64 = 0x5_DEEC_E66D;
static mut RAND48_C: u64 = 0xb;
/// Returned by `seed48`: the previous state.
static mut RAND48_PREV: [u16; 3] = [0; 3];

fn pack(x: [u16; 3]) -> u64 {
    u64::from(x[0]) | (u64::from(x[1]) << 16) | (u64::from(x[2]) << 32)
}

fn unpack(v: u64) -> [u16; 3] {
    [
        u16::try_from(v & 0xffff).unwrap_or(0),
        u16::try_from((v >> 16) & 0xffff).unwrap_or(0),
        u16::try_from((v >> 32) & 0xffff).unwrap_or(0),
    ]
}

/// Advances `x` one step and returns the new 48-bit value.
fn step48(x: &mut [u16; 3]) -> u64 {
    // SAFETY: multiplier and addend are only written under `RAND48_LOCK`.
    let (a, c) = unsafe { (RAND48_A, RAND48_C) };
    let next = pack(*x).wrapping_mul(a).wrapping_add(c) & MASK48;
    *x = unpack(next);
    next
}

fn global48<T>(f: impl FnOnce(&mut [u16; 3]) -> T) -> T {
    RAND48_LOCK.with(|| {
        // SAFETY: guarded by `RAND48_LOCK`.
        let x = unsafe { &mut *core::ptr::addr_of_mut!(RAND48) };
        f(x)
    })
}

fn to_unit(v: u64) -> f64 {
    // 2^-48 scaling is exact for a 48-bit integer.
    #[allow(clippy::as_conversions, clippy::cast_precision_loss)]
    let f = v as f64;
    f * (1.0 / 281_474_976_710_656.0)
}

fn signed32(v: u64) -> c_long {
    let top = u32::try_from((v >> 16) & 0xffff_ffff).unwrap_or(0);
    c_long::from(i32::from_ne_bytes(top.to_ne_bytes()))
}

/// C `srand48` → nlist `_srand48`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn srand48(seed: c_long) {
    let low = u64::from(u32::try_from(seed & 0xffff_ffff).unwrap_or(0));
    RAND48_LOCK.with(|| {
        // SAFETY: guarded by `RAND48_LOCK`.
        unsafe {
            RAND48 = [
                0x330e,
                u16::try_from(low & 0xffff).unwrap_or(0),
                u16::try_from(low >> 16).unwrap_or(0),
            ];
            RAND48_A = 0x5_DEEC_E66D;
            RAND48_C = 0xb;
        }
    });
}

/// C `seed48` → nlist `_seed48`: returns the previous state (static buffer).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn seed48(seed16v: *mut u16) -> *mut u16 {
    RAND48_LOCK.with(|| {
        // SAFETY: guarded by `RAND48_LOCK`; `seed16v` has three elements per the API.
        unsafe {
            RAND48_PREV = RAND48;
            RAND48 = [*seed16v, *seed16v.add(1), *seed16v.add(2)];
            RAND48_A = 0x5_DEEC_E66D;
            RAND48_C = 0xb;
            core::ptr::addr_of_mut!(RAND48_PREV).cast::<u16>()
        }
    })
}

/// C `lcong48` → nlist `_lcong48`: `param` = 3 state words, 3 multiplier words, addend.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn lcong48(param: *mut u16) {
    RAND48_LOCK.with(|| {
        // SAFETY: guarded by `RAND48_LOCK`; `param` has seven elements per the API.
        unsafe {
            RAND48 = [*param, *param.add(1), *param.add(2)];
            RAND48_A = pack([*param.add(3), *param.add(4), *param.add(5)]);
            RAND48_C = u64::from(*param.add(6));
        }
    });
}

/// C `lrand48` → nlist `_lrand48`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn lrand48() -> c_long {
    global48(|x| c_long::try_from(step48(x) >> 17).unwrap_or(0))
}

/// C `mrand48` → nlist `_mrand48`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn mrand48() -> c_long {
    global48(|x| signed32(step48(x)))
}

/// C `drand48` → nlist `_drand48`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn drand48() -> f64 {
    global48(|x| to_unit(step48(x)))
}

fn with_caller_state<T>(xsubi: *mut u16, f: impl FnOnce(u64) -> T) -> T {
    RAND48_LOCK.with(|| {
        // SAFETY: the caller passes three state words; the multiplier is read under the lock.
        let mut x = unsafe { [*xsubi, *xsubi.add(1), *xsubi.add(2)] };
        let v = step48(&mut x);
        // SAFETY: as above.
        unsafe {
            *xsubi = x[0];
            *xsubi.add(1) = x[1];
            *xsubi.add(2) = x[2];
        }
        f(v)
    })
}

/// C `erand48` → nlist `_erand48`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn erand48(xsubi: *mut u16) -> f64 {
    with_caller_state(xsubi, to_unit)
}

/// C `nrand48` → nlist `_nrand48`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nrand48(xsubi: *mut u16) -> c_long {
    with_caller_state(xsubi, |v| c_long::try_from(v >> 17).unwrap_or(0))
}

/// C `jrand48` → nlist `_jrand48`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn jrand48(xsubi: *mut u16) -> c_long {
    with_caller_state(xsubi, signed32)
}
