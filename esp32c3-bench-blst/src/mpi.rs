//! Minimal raw-register driver for the ESP32-C3 RSA accelerator.
//!
//! The C3's RSA peripheral lives at 0x6003_C000 and supports 384-bit modular
//! arithmetic. We expose two paths for `(X · Y) mod M` at 384 bits:
//!
//! - `mul_mod_default` — standard modular_multiplication path. On C3/S3 this
//!   actually performs *two* Montgomery muls back-to-back (the second
//!   reduction multiplies by R^-1 again), so the canonical output is
//!   `X · Y · R^-2 mod M`. This is the "double-mul" quirk.
//!
//! - `mul_mod_workaround` — modexp path with `Y = 0`, `CONSTANT_TIME = 0`,
//!   `SEARCH_ENABLE = 1`, `SEARCH_POS = 0`. The peripheral produces
//!   `X · Z · R^-1 mod M` (single Montgomery mul) and exits early. Result lands
//!   in X memory, not Z memory. Per the [forum thread][1] this recovers ~50%
//!   of the lost time on C3/S3.
//!
//! [1]: https://www.esp32.com/viewtopic.php?t=23830
//!
//! Both paths are timed against `blst_fp_mul` (blst's Montgomery mul through
//! the portable C path) for the comparison point.
//!
//! Caveat: this driver is written for the bench specifically. We assume the
//! peripheral has been clocked on / released from reset by `esp_hal::init`
//! taking ownership and dropping it (which ungates the clock for us).

use core::ptr::{read_volatile, write_volatile};

const RSA_BASE: usize = 0x6003_C000;

const M_MEM_BASE: usize = RSA_BASE + 0x000;
const Z_MEM_BASE: usize = RSA_BASE + 0x200;
const Y_MEM_BASE: usize = RSA_BASE + 0x400;
const X_MEM_BASE: usize = RSA_BASE + 0x600;
const M_PRIME: usize = RSA_BASE + 0x800;
const MODE: usize = RSA_BASE + 0x804;
const QUERY_CLEAN: usize = RSA_BASE + 0x808;
const SET_START_MODEXP: usize = RSA_BASE + 0x80C;
const SET_START_MODMULT: usize = RSA_BASE + 0x810;
const QUERY_IDLE: usize = RSA_BASE + 0x818;
const INT_CLR: usize = RSA_BASE + 0x81C;
const CONSTANT_TIME: usize = RSA_BASE + 0x820;
const SEARCH_ENABLE: usize = RSA_BASE + 0x824;
const SEARCH_POS: usize = RSA_BASE + 0x828;

pub const N_WORDS: usize = 12; // 384 bits

/// BLS12-381 base-field prime, little-endian 32-bit limbs.
pub const BLS12_381_P: [u32; N_WORDS] = [
    0xFFFF_AAAB, 0xB9FE_FFFF, 0xB153_FFFF, 0x1EAB_FFFE,
    0xF6B0_F624, 0x6730_D2A0, 0xF385_12BF, 0x6477_4B84,
    0x434B_ACD7, 0x4B1B_A7B6, 0x397F_E69A, 0x1A01_11EA,
];

/// `-p^-1 mod 2^32` for BLS12-381 (lower 32 bits of blst's `p0`).
pub const BLS12_381_M_PRIME: u32 = 0xFFFC_FFFD;

#[inline(always)]
unsafe fn write_word(addr: usize, val: u32) {
    write_volatile(addr as *mut u32, val);
}

#[inline(always)]
unsafe fn read_word(addr: usize) -> u32 {
    read_volatile(addr as *const u32)
}

/// Write `src` into the operand RAM at `base`. Higher words of the 96-word
/// region are left as-is (they don't matter for our 384-bit ops because MODE
/// tells the peripheral the operand length).
#[inline(always)]
unsafe fn write_operand(base: usize, src: &[u32; N_WORDS]) {
    for i in 0..N_WORDS {
        write_word(base + i * 4, src[i]);
    }
}

#[inline(always)]
unsafe fn read_operand(base: usize, dst: &mut [u32; N_WORDS]) {
    for i in 0..N_WORDS {
        dst[i] = read_word(base + i * 4);
    }
}

#[inline(always)]
fn wait_idle() {
    unsafe {
        while read_word(QUERY_IDLE) == 0 {}
        write_word(INT_CLR, 1);
    }
}

/// Power-up + clock-gate-enable + de-reset the RSA peripheral, then wait for
/// the post-reset memory clean and set MODE for 384-bit ops.
///
/// We do this directly via the SYSTEM register block (base 0x600C_0000)
/// because we bypassed `esp_hal::rsa::Rsa::new` (which normally handles all
/// of this). The bit positions come from the C3 SVD/PAC.
pub fn init() {
    const SYSTEM_PERIP_CLK_EN1: usize = 0x600C_0014;
    const SYSTEM_PERIP_RST_EN1: usize = 0x600C_001C;
    const SYSTEM_RSA_PD_CTRL: usize = 0x600C_0038;
    const RSA_BIT: u32 = 1 << 3;

    unsafe {
        // Power up the RSA memory: force_pu = 1, force_pd = 0, mem_pd = 0.
        let pd = read_word(SYSTEM_RSA_PD_CTRL);
        let pd = (pd & !((1 << 0) | (1 << 2))) | (1 << 1); // clear pd + force_pd, set force_pu
        write_word(SYSTEM_RSA_PD_CTRL, pd);

        // Enable the RSA clock.
        let v = read_word(SYSTEM_PERIP_CLK_EN1);
        write_word(SYSTEM_PERIP_CLK_EN1, v | RSA_BIT);

        // De-assert reset (write 1 then 0 to ensure a clean release).
        let v = read_word(SYSTEM_PERIP_RST_EN1);
        write_word(SYSTEM_PERIP_RST_EN1, v & !RSA_BIT);

        // Now wait for the peripheral to be ready post-power-up.
        while read_word(QUERY_CLEAN) == 0 {}

        write_word(MODE, (N_WORDS - 1) as u32);
        write_word(CONSTANT_TIME, 1);
        write_word(SEARCH_ENABLE, 0);
    }
}

/// Default modular_multiplication path. On C3 this produces `X · Y · R^-2 mod M`.
/// Used as the "what we'd get if we naively used the peripheral" reference.
pub fn mul_mod_default(
    x: &[u32; N_WORDS],
    y: &[u32; N_WORDS],
    m: &[u32; N_WORDS],
    m_prime: u32,
    out: &mut [u32; N_WORDS],
) {
    unsafe {
        write_word(MODE, (N_WORDS - 1) as u32);
        write_operand(X_MEM_BASE, x);
        write_operand(Y_MEM_BASE, y);
        write_operand(M_MEM_BASE, m);
        write_word(M_PRIME, m_prime);
        write_word(SET_START_MODMULT, 1);
        wait_idle();
        read_operand(Z_MEM_BASE, out);
    }
}

/// Workaround single-mul path. Produces `X · Z · R^-1 mod M`, where `Z` is
/// fed via Z_MEM (we put `y` there). Result lands in X_MEM, not Z_MEM.
pub fn mul_mod_workaround(
    x: &[u32; N_WORDS],
    y: &[u32; N_WORDS],
    m: &[u32; N_WORDS],
    m_prime: u32,
    out: &mut [u32; N_WORDS],
) {
    unsafe {
        write_word(MODE, (N_WORDS - 1) as u32);
        // Magic registers: kill constant time + force early exit at search_pos = 0.
        write_word(CONSTANT_TIME, 0);
        write_word(SEARCH_ENABLE, 1);
        write_word(SEARCH_POS, 0);

        // Operands. The modexp peripheral does X = X · Z · R^-1 as its first
        // step, then would loop on the bits of Y; with search_pos = 0 it
        // exits immediately after that first multiply.
        write_operand(X_MEM_BASE, x);
        write_operand(Z_MEM_BASE, y);
        let zero = [0u32; N_WORDS];
        write_operand(Y_MEM_BASE, &zero); // exponent = 0
        write_operand(M_MEM_BASE, m);
        write_word(M_PRIME, m_prime);

        write_word(SET_START_MODEXP, 1);
        wait_idle();

        // Reset the magic so the next default-path call isn't perturbed.
        write_word(SEARCH_ENABLE, 0);
        write_word(CONSTANT_TIME, 1);

        // Result is in X memory.
        read_operand(X_MEM_BASE, out);
    }
}

// ===========================================================================
// blst integration: `mpi_mul_mont_n` is the symbol our patched no_asm.h calls
// in place of blst's own `mul_mont_n`. Semantics must match exactly:
//   ret = a * b * R^-1 mod p,  R = 2^(32*n),  fully reduced into [0, p).
//
// For n == 12 (384-bit Fp — the BLS12-381 base field, ~95% of all calls in
// pairing/G1 work) we drive the MPI peripheral via the modexp+early-exit
// workaround, which computes exactly X*Z*R^-1 mod M in one peripheral cycle.
//
// I/O is amortised: the modulus (always BLS12-381's p in this workload), n0,
// MODE, the magic registers, and the zero exponent are written to peripheral
// RAM once and left resident. Per call we only push operand A → X_MEM (skipped
// when it already matches the resident X, which happens on `t = t*x` chains),
// push operand B → Z_MEM (Z gets clobbered to 1 by the early-exit so it's
// always rewritten), kick, poll, read X_MEM back.
//
// For n != 12 (the rare 256-bit Fr mul_mont calls) we fall back to a portable
// Rust schoolbook Montgomery multiply — a direct port of blst's `mul_mont_n`.
// ===========================================================================

struct MontState {
    initialized: bool,
    cached_p: [u32; N_WORDS],
    cached_n0: u32,
    resident_x: [u32; N_WORDS],
    resident_x_valid: bool,
}

static mut MONT_STATE: MontState = MontState {
    initialized: false,
    cached_p: [0; N_WORDS],
    cached_n0: 0,
    resident_x: [0; N_WORDS],
    resident_x_valid: false,
};

#[inline]
unsafe fn mpi_mont_mul_384(ret: *mut u32, a: *const u32, b: *const u32, p: *const u32, n0: u32) {
    #[allow(static_mut_refs)]
    let st = &mut MONT_STATE;

    // Always re-assert MODE + the modexp-early-exit "magic" registers. These
    // are only 4 register writes; cheap relative to the operand copies, and
    // it makes us robust against any other peripheral user (the microbench's
    // mul_mod_default / mul_mod_workaround paths flip these). Without this, a
    // call that landed after one of those would do a slow full modexp with a
    // zero exponent and return 1·R instead of a·b·R^-1.
    write_word(MODE, (N_WORDS - 1) as u32);
    write_word(CONSTANT_TIME, 0);
    write_word(SEARCH_ENABLE, 1);
    write_word(SEARCH_POS, 0);

    // (Re)load the resident operands — modulus, n0, zero exponent — only when
    // the modulus changes (i.e. once, for BLS12-381's p).
    let p_changed = !st.initialized
        || st.cached_n0 != n0
        || (0..N_WORDS).any(|i| st.cached_p[i] != *p.add(i));
    if p_changed {
        for i in 0..N_WORDS {
            let v = *p.add(i);
            write_word(M_MEM_BASE + i * 4, v);
            st.cached_p[i] = v;
            write_word(Y_MEM_BASE + i * 4, 0); // exponent = 0
        }
        write_word(M_PRIME, n0);
        st.cached_n0 = n0;
        st.initialized = true;
        st.resident_x_valid = false;
    }

    // Operand A → X_MEM, unless it already matches what's resident there.
    let a_resident =
        st.resident_x_valid && (0..N_WORDS).all(|i| st.resident_x[i] == *a.add(i));
    if !a_resident {
        for i in 0..N_WORDS {
            write_word(X_MEM_BASE + i * 4, *a.add(i));
        }
    }

    // Operand B → Z_MEM (always: the early-exit writes 1 to Z each time).
    for i in 0..N_WORDS {
        write_word(Z_MEM_BASE + i * 4, *b.add(i));
    }

    write_word(SET_START_MODEXP, 1);
    wait_idle();

    // Result is in X_MEM; capture it both into `ret` and as the resident-X shadow.
    for i in 0..N_WORDS {
        let v = read_word(X_MEM_BASE + i * 4);
        *ret.add(i) = v;
        st.resident_x[i] = v;
    }
    st.resident_x_valid = true;
}

/// Portable schoolbook Montgomery multiply — exact port of blst's `mul_mont_n`,
/// used for limb counts the MPI fast path doesn't cover (i.e. 256-bit Fr).
/// Handles n up to 16.
unsafe fn sw_mul_mont_n(ret: *mut u32, a: *const u32, b: *const u32, p: *const u32, n0: u32, n: usize) {
    debug_assert!(n != 0 && n % 2 == 0 && n <= 16);
    let a = core::slice::from_raw_parts(a, n);
    let b = core::slice::from_raw_parts(b, n);
    let p = core::slice::from_raw_parts(p, n);
    let mut tmp = [0u32; 17]; // n+1

    let mut hi = 0u32;
    let mx0 = b[0];
    for i in 0..n {
        let v = (mx0 as u64) * (a[i] as u64) + hi as u64;
        tmp[i] = v as u32;
        hi = (v >> 32) as u32;
    }
    let mut mx = n0.wrapping_mul(tmp[0]);
    tmp[n] = hi;

    let mut carry = 0u32;
    let mut j = 0usize;
    loop {
        let v = (mx as u64) * (p[0] as u64) + tmp[0] as u64;
        let mut hi = (v >> 32) as u32;
        for i in 1..n {
            let v = (mx as u64) * (p[i] as u64) + hi as u64 + tmp[i] as u64;
            tmp[i - 1] = v as u32;
            hi = (v >> 32) as u32;
        }
        let v = tmp[n] as u64 + hi as u64 + carry as u64;
        tmp[n - 1] = v as u32;
        carry = (v >> 32) as u32;

        j += 1;
        if j == n {
            break;
        }

        let bj = b[j];
        let mut hi2 = 0u32;
        for i in 0..n {
            let v = (bj as u64) * (a[i] as u64) + hi2 as u64 + tmp[i] as u64;
            tmp[i] = v as u32;
            hi2 = (v >> 32) as u32;
        }
        mx = n0.wrapping_mul(tmp[0]);
        let v = hi2 as u64 + carry as u64;
        tmp[n] = v as u32;
        carry = (v >> 32) as u32;
    }

    let mut borrow = 0u32;
    let mut sub = [0u32; 16];
    for i in 0..n {
        let v = (tmp[i] as u64).wrapping_sub(p[i] as u64 + borrow as u64);
        sub[i] = v as u32;
        borrow = ((v >> 32) & 1) as u32;
    }
    let mut mask = carry.wrapping_sub(borrow);
    mask = core::hint::black_box(mask);
    for i in 0..n {
        *ret.add(i) = (sub[i] & !mask) | (tmp[i] & mask);
    }
}

/// The symbol blst's patched `no_asm.h` calls in place of its own `mul_mont_n`.
#[no_mangle]
pub unsafe extern "C" fn mpi_mul_mont_n(
    ret: *mut u32,
    a: *const u32,
    b: *const u32,
    p: *const u32,
    n0: u32,
    n: usize,
) {
    if n == N_WORDS {
        mpi_mont_mul_384(ret, a, b, p, n0);
    } else {
        sw_mul_mont_n(ret, a, b, p, n0, n);
    }
}

// --- diagnostics for the bench ---

/// Software Montgomery mul (faithful port of blst's `mul_mont_n`), 384-bit.
pub fn sw_mont_mul_384(a: &[u32; N_WORDS], b: &[u32; N_WORDS], p: &[u32; N_WORDS], n0: u32) -> [u32; N_WORDS] {
    let mut out = [0u32; N_WORDS];
    unsafe { sw_mul_mont_n(out.as_mut_ptr(), a.as_ptr(), b.as_ptr(), p.as_ptr(), n0, N_WORDS) };
    out
}

/// MPI-peripheral Montgomery mul, 384-bit (the path blst uses via mpi_mul_mont_n).
pub fn mpi_mont_mul_384_pub(a: &[u32; N_WORDS], b: &[u32; N_WORDS], p: &[u32; N_WORDS], n0: u32) -> [u32; N_WORDS] {
    let mut out = [0u32; N_WORDS];
    unsafe { mpi_mont_mul_384(out.as_mut_ptr(), a.as_ptr(), b.as_ptr(), p.as_ptr(), n0) };
    out
}
