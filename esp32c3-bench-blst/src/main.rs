//! Cashu-on-BLS bench mirroring the nutshell fork at
//! a1denvalu3/nutshell@feature/bls12-381-crypto.
//!
//! Differences from the previous bench (which mocked an additive-blinding
//! BDHKE plus optional Schnorr-style DLEQ):
//!
//! - **Multiplicative blinding.** `step1_alice` does `B' = r·Y`; `step3_alice`
//!   does `C = r⁻¹ · C'`. No point additions. The `r⁻¹` uses `blst_fr_inverse`.
//! - **Mint pubkey lives in G2.** `K2 = sk·G2`. Wallet verifies by pairing.
//! - **DLEQ is removed.** No NUT-12 proof is generated or checked. The wallet
//!   verifies issuance directly via `e(C, G2) == e(Y, K2)`.
//! - **Batch verify.** The fork's `batch_pairing_verification` collapses N
//!   pairings into 2 miller loops + 1 final_exp via random linear combinations.
//!   We bench it across a range of N so the linear-in-N preprocessing and the
//!   constant pairing tail can be separated.
//!
//! Terminology note: a Cashu wallet operation handles many *proofs* (each
//! proof is one ecash coin of one binary denomination). A user-facing
//! "token" is a serialised bundle of proofs. All "N" values here count
//! proofs, not tokens.

#![no_std]
#![no_main]

extern crate alloc;

esp_bootloader_esp_idf::esp_app_desc!();

mod mpi;

use alloc::vec::Vec;
use core::hint::black_box;
use core::mem::{size_of, MaybeUninit};
use esp_hal::clock::CpuClock;
use esp_hal::time::Instant;
use esp_println::println;

use blst::{
    blst_bendian_from_scalar, blst_fp, blst_fp12, blst_fp12_finalverify, blst_fp12_mul,
    blst_fp12_one, blst_fp_from_uint32, blst_fp_mul, blst_fp_sqr, blst_fr, blst_fr_from_scalar,
    blst_fr_inverse, blst_hash_to_g1, blst_lendian_from_scalar, blst_miller_loop, blst_p1,
    blst_p1_add, blst_p1_affine, blst_p1_compress, blst_p1_mult, blst_p1_to_affine, blst_p2,
    blst_p2_affine, blst_p2_generator, blst_p2_mult, blst_p2_to_affine, blst_scalar,
    blst_scalar_from_be_bytes, blst_scalar_from_fr,
};

const DST: &[u8] = b"CASHU_BLS12_381_G1_XMD:SHA-256_SSWU_RO_";

// ---------------------------------------------------------------------------
// Heap (same shape as the previous bench).
// ---------------------------------------------------------------------------
const HEAP_SIZE: usize = 96 * 1024;

#[global_allocator]
static ALLOCATOR: ZeroTolerantAllocator = ZeroTolerantAllocator {
    inner: critical_section::Mutex::new(core::cell::RefCell::new(
        linked_list_allocator::Heap::empty(),
    )),
};

struct ZeroTolerantAllocator {
    inner: critical_section::Mutex<core::cell::RefCell<linked_list_allocator::Heap>>,
}

unsafe impl core::alloc::GlobalAlloc for ZeroTolerantAllocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let real = if layout.size() == 0 {
            core::alloc::Layout::from_size_align_unchecked(1, layout.align())
        } else {
            layout
        };
        critical_section::with(|cs| {
            self.inner
                .borrow_ref_mut(cs)
                .allocate_first_fit(real)
                .ok()
                .map_or(core::ptr::null_mut(), |p| p.as_ptr())
        })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        let real = if layout.size() == 0 {
            core::alloc::Layout::from_size_align_unchecked(1, layout.align())
        } else {
            layout
        };
        critical_section::with(|cs| {
            if let Some(nn) = core::ptr::NonNull::new(ptr) {
                self.inner.borrow_ref_mut(cs).deallocate(nn, real);
            }
        })
    }
}

fn init_heap() {
    static mut HEAP: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
    #[allow(static_mut_refs)]
    unsafe {
        critical_section::with(|cs| {
            ALLOCATOR
                .inner
                .borrow_ref_mut(cs)
                .init(HEAP.as_mut_ptr() as *mut u8, HEAP_SIZE);
        });
    }
}

// ---------------------------------------------------------------------------
// Tiny timing helper. `label` is a fmt::Arguments so callers can build
// dynamic labels like "batch_verify_same_key N=8" without an alloc dance.
// ---------------------------------------------------------------------------
fn time_it<F>(label: core::fmt::Arguments<'_>, iters: u32, mut f: F)
where
    F: FnMut(),
{
    f(); // warmup

    const CAP: usize = 32;
    let n = (iters as usize).min(CAP);
    let mut samples = [0u64; CAP];

    for i in 0..n {
        let t0 = Instant::now();
        f();
        let dt = Instant::now() - t0;
        samples[i] = dt.as_micros();
    }

    samples[..n].sort_unstable();
    let min = samples[0];
    let max = samples[n - 1];
    let median = samples[n / 2];

    println!(
        "{:<36} n={:<3}  min={:>9} us  median={:>9} us  max={:>9} us",
        label, n, min, median, max
    );
}

// ---------------------------------------------------------------------------
// Helpers — small wrappers around blst's FFI.
// ---------------------------------------------------------------------------

fn det_scalar(seed: u64) -> blst_scalar {
    let mut be = [0u8; 32];
    be[24..32].copy_from_slice(&seed.to_be_bytes());
    be[0] = 0xab;
    let mut s = blst_scalar::default();
    unsafe { blst_scalar_from_be_bytes(&mut s, be.as_ptr(), be.len()) };
    s
}

fn fr_from_scalar(s: &blst_scalar) -> blst_fr {
    let mut fr = blst_fr::default();
    unsafe { blst_fr_from_scalar(&mut fr, s) };
    fr
}

fn scalar_from_fr(fr: &blst_fr) -> blst_scalar {
    let mut s = blst_scalar::default();
    unsafe { blst_scalar_from_fr(&mut s, fr) };
    s
}

fn scalar_to_be(s: &blst_scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { blst_bendian_from_scalar(out.as_mut_ptr(), s) };
    out
}

/// blst's `blst_p1_mult` / `blst_p2_mult` take the scalar as a *little-endian*
/// byte array (matching `blst_scalar`'s internal layout). Using big-endian here
/// silently byte-reverses the scalar — which made the BDHKE blinding fail to
/// cancel (`reverse(r⁻¹)·reverse(r) ≠ 1`) and broke verification.
fn scalar_to_le(s: &blst_scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { blst_lendian_from_scalar(out.as_mut_ptr(), s) };
    out
}

fn invert_scalar(r: &blst_scalar) -> blst_scalar {
    let r_fr = fr_from_scalar(r);
    let mut inv_fr = blst_fr::default();
    unsafe { blst_fr_inverse(&mut inv_fr, &r_fr) };
    scalar_from_fr(&inv_fr)
}

fn hash_to_g1(msg: &[u8]) -> blst_p1 {
    let mut p = blst_p1::default();
    unsafe {
        blst_hash_to_g1(
            &mut p,
            msg.as_ptr(),
            msg.len(),
            DST.as_ptr(),
            DST.len(),
            core::ptr::null(),
            0,
        );
    }
    p
}

fn p1_mul(p: &blst_p1, scalar: &blst_scalar) -> blst_p1 {
    let bytes = scalar_to_le(scalar);
    let mut out = blst_p1::default();
    unsafe { blst_p1_mult(&mut out, p, bytes.as_ptr(), 256) };
    out
}

fn p2_mul(p: &blst_p2, scalar: &blst_scalar) -> blst_p2 {
    let bytes = scalar_to_le(scalar);
    let mut out = blst_p2::default();
    unsafe { blst_p2_mult(&mut out, p, bytes.as_ptr(), 256) };
    out
}

fn p1_add(a: &blst_p1, b: &blst_p1) -> blst_p1 {
    let mut out = blst_p1::default();
    unsafe { blst_p1_add(&mut out, a, b) };
    out
}

fn p1_to_affine(p: &blst_p1) -> blst_p1_affine {
    let mut out = blst_p1_affine::default();
    unsafe { blst_p1_to_affine(&mut out, p) };
    out
}

fn p2_to_affine(p: &blst_p2) -> blst_p2_affine {
    let mut out = blst_p2_affine::default();
    unsafe { blst_p2_to_affine(&mut out, p) };
    out
}

// ---------------------------------------------------------------------------
// Cashu-on-BLS primitives, matching nutshell's b_dhke.py.
// ---------------------------------------------------------------------------

/// `step1_alice`: `B' = r · Y` where `Y = hash_to_g1(secret)`.
fn step1_alice(secret: &[u8], r: &blst_scalar) -> blst_p1 {
    let y = hash_to_g1(secret);
    p1_mul(&y, r)
}

/// `step2_bob`: `C' = a · B'` (mint side, just one G1 mul).
fn step2_bob(b_blinded: &blst_p1, sk: &blst_scalar) -> blst_p1 {
    p1_mul(b_blinded, sk)
}

/// `step3_alice`: `C = r⁻¹ · C'`.
fn step3_alice(c_blinded: &blst_p1, r: &blst_scalar) -> blst_p1 {
    let r_inv = invert_scalar(r);
    p1_mul(c_blinded, &r_inv)
}

/// Mint-side `keyed_verification`: `C == a · Y`.
fn keyed_verification(sk: &blst_scalar, c: &blst_p1, secret: &[u8]) -> bool {
    let y = hash_to_g1(secret);
    let expected = p1_mul(&y, sk);
    // Equality: compress and compare bytes (constant-time enough for a bench).
    let mut a = [0u8; 48];
    let mut b = [0u8; 48];
    unsafe {
        blst_p1_compress(a.as_mut_ptr(), &expected);
        blst_p1_compress(b.as_mut_ptr(), c);
    }
    a == b
}

/// `pairing_verification`: `e(C, G2) == e(Y, K2)`. Two miller loops, one
/// final-verify. This is the wallet's per-proof verification path.
fn pairing_verification(k2: &blst_p2, c: &blst_p1, secret: &[u8]) -> bool {
    let y = hash_to_g1(secret);
    let g2 = unsafe { *blst_p2_generator() };

    let c_aff = p1_to_affine(c);
    let y_aff = p1_to_affine(&y);
    let g2_aff = p2_to_affine(&g2);
    let k2_aff = p2_to_affine(k2);

    let mut ml1 = blst_fp12::default();
    let mut ml2 = blst_fp12::default();
    unsafe {
        blst_miller_loop(&mut ml1, &g2_aff, &c_aff); // e(C, G2)
        blst_miller_loop(&mut ml2, &k2_aff, &y_aff); // e(Y, K2)
        blst_fp12_finalverify(&ml1, &ml2)
    }
}

/// `batch_pairing_verification`: random-linear-combination batch verify.
/// Mirrors the fork's algorithm — random scalar rs[i], grouped by unique K2.
fn batch_pairing_verification(
    k2s: &[blst_p2],
    cs: &[blst_p1],
    secrets: &[&[u8]],
    rs: &[blst_scalar],
) -> bool {
    let n = cs.len();
    if n == 0 {
        return true;
    }
    debug_assert_eq!(k2s.len(), n);
    debug_assert_eq!(secrets.len(), n);
    debug_assert_eq!(rs.len(), n);

    // sum_C = Σ rs[i] · Cs[i]
    let mut sum_c = p1_mul(&cs[0], &rs[0]);
    for i in 1..n {
        let term = p1_mul(&cs[i], &rs[i]);
        sum_c = p1_add(&sum_c, &term);
    }

    // Group rs[i]·Y(secrets[i]) by unique K2 key. We compare K2s by
    // compressed bytes (96 bytes for G2). We expect at most a handful of
    // unique keys in practice (one per binary denomination).
    let mut groups: Vec<([u8; 192], blst_p2_affine, blst_p1)> = Vec::with_capacity(n);
    for i in 0..n {
        let y = hash_to_g1(secrets[i]);
        let r_y = p1_mul(&y, &rs[i]);

        // Serialize K2 to a key. (Affine encoding is 96 bytes; we use 192
        // here just to keep the type aligned to a fixed size.)
        let k2_aff_i = p2_to_affine(&k2s[i]);
        let mut key_bytes = [0u8; 192];
        let aff_ptr = &k2_aff_i as *const blst_p2_affine as *const u8;
        unsafe {
            core::ptr::copy_nonoverlapping(
                aff_ptr,
                key_bytes.as_mut_ptr(),
                size_of::<blst_p2_affine>(),
            );
        }

        if let Some(existing) = groups.iter_mut().find(|(k, _, _)| *k == key_bytes) {
            existing.2 = p1_add(&existing.2, &r_y);
        } else {
            groups.push((key_bytes, k2_aff_i, r_y));
        }
    }

    // Left side: e(sum_C, G2) — miller_loop only
    let g2_aff = p2_to_affine(unsafe { &*blst_p2_generator() });
    let sum_c_aff = p1_to_affine(&sum_c);
    let mut left_ml = blst_fp12::default();
    unsafe { blst_miller_loop(&mut left_ml, &g2_aff, &sum_c_aff) };

    // Right side: ∏ over unique keys: miller_loop(K2_j, sum_rY_j)
    let mut right_ml = unsafe { *blst_fp12_one() };
    for (_k, k2_aff, sum_ry) in &groups {
        let sum_ry_aff = p1_to_affine(sum_ry);
        let mut ml = blst_fp12::default();
        unsafe { blst_miller_loop(&mut ml, k2_aff, &sum_ry_aff) };
        let mut combined = blst_fp12::default();
        unsafe { blst_fp12_mul(&mut combined, &right_ml, &ml) };
        right_ml = combined;
    }

    // final_exp(left) == final_exp(right) — fp12_finalverify is the optimised
    // form (effectively one final_exp instead of two).
    unsafe { blst_fp12_finalverify(&left_ml, &right_ml) }
}

// ---------------------------------------------------------------------------
// Setup helpers for the batch bench.
// ---------------------------------------------------------------------------

/// Make N proofs all under the same mint key.
fn build_proofs_same_key(
    n: usize,
    k2: &blst_p2,
    sk: &blst_scalar,
) -> (Vec<blst_p1>, Vec<alloc::string::String>, Vec<blst_p2>, Vec<blst_scalar>) {
    use alloc::format;
    let mut cs = Vec::with_capacity(n);
    let mut secrets = Vec::with_capacity(n);
    let mut k2s = Vec::with_capacity(n);
    let mut rs = Vec::with_capacity(n);
    for i in 0..n {
        let secret = format!("proof-{i}");
        let r = det_scalar(0x1000 + i as u64);
        let b_ = step1_alice(secret.as_bytes(), &r);
        let c_ = step2_bob(&b_, sk);
        let c = step3_alice(&c_, &r);

        cs.push(c);
        secrets.push(secret);
        k2s.push(*k2);
        // random scalar for batch verification (the rs the verifier picks,
        // not the wallet's blinding factor)
        rs.push(det_scalar(0x2000 + i as u64));
    }
    (cs, secrets, k2s, rs)
}

/// Make N proofs each under a *different* mint key (so the RHS has N unique
/// miller loops). Mirrors the worst case for batch verification.
fn build_proofs_distinct_keys(
    n: usize,
) -> (Vec<blst_p1>, Vec<alloc::string::String>, Vec<blst_p2>, Vec<blst_scalar>) {
    use alloc::format;
    let mut cs = Vec::with_capacity(n);
    let mut secrets = Vec::with_capacity(n);
    let mut k2s = Vec::with_capacity(n);
    let mut rs = Vec::with_capacity(n);
    for i in 0..n {
        let sk = det_scalar(0x3000 + i as u64);
        let mut k2 = blst_p2::default();
        let sk_be = scalar_to_le(&sk);
        unsafe { blst_p2_mult(&mut k2, blst_p2_generator(), sk_be.as_ptr(), 256) };

        let secret = format!("proof-d-{i}");
        let r = det_scalar(0x4000 + i as u64);
        let b_ = step1_alice(secret.as_bytes(), &r);
        let c_ = step2_bob(&b_, &sk);
        let c = step3_alice(&c_, &r);

        cs.push(c);
        secrets.push(secret);
        k2s.push(k2);
        rs.push(det_scalar(0x5000 + i as u64));
    }
    (cs, secrets, k2s, rs)
}

// ---------------------------------------------------------------------------
// MPI microbench. Times `blst_fp_mul` and `blst_fp_sqr` (the user-facing
// canonical-form mul/sqr — each does 2-3 internal Mont muls including in/out
// conversion) against the C3 RSA peripheral driven directly:
//
//   - `mul_mod_default`    (1 peripheral call = 2× kernel mul_mont_384)
//   - `mul_mod_workaround` (1 peripheral call = 1× kernel mul_mont_384)
//
// Outputs raw per-call µs. Ratio interpretation is in RESULTS.md.
// ---------------------------------------------------------------------------
fn mpi_microbench() {
    println!();
    println!("===============================================================");
    println!("MPI peripheral microbench — Fp mul over the BLS12-381 prime");
    println!("===============================================================");

    mpi::init();

    // Two non-trivial 384-bit operands (canonical form, < p).
    // Take a := 0x...DEAD..., b := 0x...BEEF...; both well below p.
    let a_words: [u32; 12] = [
        0xDEAD_BEEF, 0x1234_5678, 0xCAFE_F00D, 0xDEAD_BABE,
        0x0123_4567, 0x89AB_CDEF, 0x5555_AAAA, 0x3333_5555,
        0x7777_8888, 0x1111_2222, 0x4444_6666, 0x0000_FACE,
    ];
    let b_words: [u32; 12] = [
        0xBEEF_DEAD, 0x8765_4321, 0xF00D_CAFE, 0xBABE_DEAD,
        0x7654_3210, 0xFEDC_BA98, 0xAAAA_5555, 0x5555_3333,
        0x8888_7777, 0x2222_1111, 0x6666_4444, 0x0000_F00D,
    ];

    let mut a_fp = blst_fp::default();
    let mut b_fp = blst_fp::default();
    unsafe {
        blst_fp_from_uint32(&mut a_fp, a_words.as_ptr());
        blst_fp_from_uint32(&mut b_fp, b_words.as_ptr());
    }

    println!();
    println!("--- software (blst portable C, canonical-form Fp ops) ---");

    time_it(format_args!("blst_fp_mul (canonical)"), 32, || {
        let mut out = blst_fp::default();
        unsafe { blst_fp_mul(&mut out, black_box(&a_fp), black_box(&b_fp)) };
        let _ = black_box(out);
    });

    time_it(format_args!("blst_fp_sqr (canonical)"), 32, || {
        let mut out = blst_fp::default();
        unsafe { blst_fp_sqr(&mut out, black_box(&a_fp)) };
        let _ = black_box(out);
    });

    println!();
    println!("--- diagnostic: is the MPI mul_mont bit-exact vs blst's software? ---");
    {
        // BLS12-381 RR = (1<<768) mod p, 32-bit limbs (from blst consts.c).
        const RR: [u32; 12] = [
            0x1c341746, 0xf4df1f34, 0x09d104f1, 0x0a76e6a6,
            0x4c95b6d5, 0x8de5476c, 0x939d83c0, 0x67eb88a9,
            0xb519952d, 0x9a793e85, 0x92cae3aa, 0x11988fe5,
        ];
        const ONE: [u32; 12] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        let sw_ab = mpi::sw_mont_mul_384(&a_words, &b_words, &mpi::BLS12_381_P, mpi::BLS12_381_M_PRIME);
        let mpi_ab = mpi::mpi_mont_mul_384_pub(&a_words, &b_words, &mpi::BLS12_381_P, mpi::BLS12_381_M_PRIME);
        println!(
            "sw  mul_mont(a,b)[0..2] = {:08X} {:08X}",
            sw_ab[0], sw_ab[1]
        );
        println!(
            "mpi mul_mont(a,b)[0..2] = {:08X} {:08X}   match={}",
            mpi_ab[0], mpi_ab[1], sw_ab == mpi_ab
        );

        // Radix check: mont_mul(mont_mul(a, 1), RR) should == a if the op is
        // x*y*R^-1 (blst's convention). If it's x*y*R^-2, the round-trip
        // leaves a*R^-2 instead.
        let sw_rt = mpi::sw_mont_mul_384(
            &mpi::sw_mont_mul_384(&a_words, &ONE, &mpi::BLS12_381_P, mpi::BLS12_381_M_PRIME),
            &RR, &mpi::BLS12_381_P, mpi::BLS12_381_M_PRIME,
        );
        let mpi_rt = mpi::mpi_mont_mul_384_pub(
            &mpi::mpi_mont_mul_384_pub(&a_words, &ONE, &mpi::BLS12_381_P, mpi::BLS12_381_M_PRIME),
            &RR, &mpi::BLS12_381_P, mpi::BLS12_381_M_PRIME,
        );
        println!(
            "sw  round-trip == a? {}   (sw_rt[0]={:08X}, a[0]={:08X})",
            sw_rt == a_words, sw_rt[0], a_words[0]
        );
        println!(
            "mpi round-trip == a? {}   (mpi_rt[0]={:08X})",
            mpi_rt == a_words, mpi_rt[0]
        );
    }

    println!();
    println!("--- C3 RSA peripheral, 384-bit modular mul ---");

    let mut out = [0u32; mpi::N_WORDS];

    // Sanity check: peripheral produces *something* nonzero.
    mpi::mul_mod_default(
        &a_words,
        &b_words,
        &mpi::BLS12_381_P,
        mpi::BLS12_381_M_PRIME,
        &mut out,
    );
    let any_nonzero = out.iter().any(|&w| w != 0);
    let in_range = out.iter().rev().zip(mpi::BLS12_381_P.iter().rev()).any(|(o, p)| o < p);
    println!(
        "MPI default sanity:    nonzero={} in_range_lt_p={} first_word=0x{:08X}",
        any_nonzero, in_range, out[0]
    );

    mpi::mul_mod_workaround(
        &a_words,
        &b_words,
        &mpi::BLS12_381_P,
        mpi::BLS12_381_M_PRIME,
        &mut out,
    );
    let any_nonzero = out.iter().any(|&w| w != 0);
    let in_range = out.iter().rev().zip(mpi::BLS12_381_P.iter().rev()).any(|(o, p)| o < p);
    println!(
        "MPI workaround sanity: nonzero={} in_range_lt_p={} first_word=0x{:08X}",
        any_nonzero, in_range, out[0]
    );

    time_it(format_args!("MPI default    (X·Y·R^-2 mod p)"), 32, || {
        mpi::mul_mod_default(
            black_box(&a_words),
            black_box(&b_words),
            &mpi::BLS12_381_P,
            mpi::BLS12_381_M_PRIME,
            &mut out,
        );
        let _ = black_box(out);
    });

    time_it(format_args!("MPI workaround (X·Y·R^-1 mod p)"), 32, || {
        mpi::mul_mod_workaround(
            black_box(&a_words),
            black_box(&b_words),
            &mpi::BLS12_381_P,
            mpi::BLS12_381_M_PRIME,
            &mut out,
        );
        let _ = black_box(out);
    });

    // Chained 100× to amortize per-call peripheral start-up cost so we see
    // closer to steady-state per-mul cost.
    time_it(format_args!("MPI workaround × 100 chained"), 8, || {
        let mut acc = a_words;
        for _ in 0..100 {
            mpi::mul_mod_workaround(
                &acc,
                black_box(&b_words),
                &mpi::BLS12_381_P,
                mpi::BLS12_381_M_PRIME,
                &mut out,
            );
            acc = out;
        }
        let _ = black_box(acc);
    });

    time_it(format_args!("blst_fp_mul × 100 chained"), 8, || {
        let mut acc = a_fp;
        for _ in 0..100 {
            let mut tmp = blst_fp::default();
            unsafe { blst_fp_mul(&mut tmp, &acc, black_box(&b_fp)) };
            acc = tmp;
        }
        let _ = black_box(acc);
    });
}

#[esp_hal::main]
fn main() -> ! {
    let _peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    init_heap();

    mpi_microbench();

    println!();
    println!("===============================================================");
    println!("nutshell-fork-shaped Cashu-on-BLS, ESP32-C3 @ 160 MHz, blst");
    println!("===============================================================");

    // --- shared setup ---
    println!("setup: mint key");
    let sk = det_scalar(0xCA5);
    let mut k2 = blst_p2::default();
    let sk_be = scalar_to_le(&sk);
    unsafe { blst_p2_mult(&mut k2, blst_p2_generator(), sk_be.as_ptr(), 256) };

    println!("setup: one issued proof");
    let secret_one: &[u8] = b"proof-single-test";
    let r_one = det_scalar(0xBEEF);
    let b_one = step1_alice(secret_one, &r_one);
    let c_blinded_one = step2_bob(&b_one, &sk);
    let c_one = step3_alice(&c_blinded_one, &r_one);

    println!("setup: done");

    // Correctness gate: with MPI-backed mul_mont these must still hold. If the
    // peripheral path were wrong, blst's arithmetic would be garbage and these
    // would be false (or the issued proof wouldn't round-trip).
    let kv_ok = keyed_verification(&sk, &c_one, secret_one);
    let pv_ok = pairing_verification(&k2, &c_one, secret_one);
    println!("correctness: keyed_verification={kv_ok}  pairing_verification={pv_ok}");

    println!();
    println!("--- primitives ---");

    // hash_to_curve into G1: RFC 9380 SSWU, expand_message_xmd<SHA-256>, with
    // Cashu's DST. This is the building block underneath step1_alice,
    // keyed_verification, pairing_verification and batch_verify.
    time_it(format_args!("hash_to_g1 (RFC 9380 SSWU)"), 16, || {
        let _ = black_box(hash_to_g1(black_box(secret_one)));
    });
    // One G1 scalar mul of an arbitrary point (= step2_bob, isolated here so
    // step1_alice ≈ hash_to_g1 + g1_scalar_mul can be checked directly).
    time_it(format_args!("g1_scalar_mul (arbitrary point)"), 16, || {
        let _ = black_box(p1_mul(black_box(&b_one), black_box(&sk)));
    });

    println!();
    println!("--- per-proof BDHKE ops (multiplicative blinding) ---");

    time_it(format_args!("step1_alice (blind)"), 8, || {
        let _ = black_box(step1_alice(black_box(secret_one), black_box(&r_one)));
    });
    time_it(format_args!("step2_bob   (mint sign)"), 8, || {
        let _ = black_box(step2_bob(black_box(&b_one), black_box(&sk)));
    });
    time_it(format_args!("step3_alice (unblind = inv + mul)"), 8, || {
        let _ = black_box(step3_alice(black_box(&c_blinded_one), black_box(&r_one)));
    });
    time_it(format_args!("keyed_verification (mint side)"), 8, || {
        let _ = black_box(keyed_verification(
            black_box(&sk),
            black_box(&c_one),
            black_box(secret_one),
        ));
    });
    time_it(format_args!("bdhke_full_round"), 5, || {
        let b_ = step1_alice(black_box(secret_one), black_box(&r_one));
        let c_ = step2_bob(&b_, black_box(&sk));
        let _ = black_box(step3_alice(&c_, black_box(&r_one)));
    });

    println!();
    println!("--- wallet pairing verification (per proof) ---");

    time_it(format_args!("pairing_verification (1 proof)"), 5, || {
        let _ = black_box(pairing_verification(
            black_box(&k2),
            black_box(&c_one),
            black_box(secret_one),
        ));
    });

    println!();
    println!("--- batch_pairing_verification, all proofs same K2 ---");

    for &n in &[1usize, 2, 4, 8, 16, 32] {
        let (cs, secrets, k2s, rs) = build_proofs_same_key(n, &k2, &sk);
        let secret_refs: Vec<&[u8]> = secrets.iter().map(|s| s.as_bytes()).collect();
        time_it(format_args!("batch_verify_same_key  N={n:<2}"), 3, || {
            let _ = black_box(batch_pairing_verification(
                black_box(&k2s),
                black_box(&cs),
                black_box(&secret_refs),
                black_box(&rs),
            ));
        });
    }

    println!();
    println!("--- batch_pairing_verification, every proof under a distinct K2 ---");

    for &n in &[1usize, 2, 4, 8, 16] {
        let (cs, secrets, k2s, rs) = build_proofs_distinct_keys(n);
        let secret_refs: Vec<&[u8]> = secrets.iter().map(|s| s.as_bytes()).collect();
        time_it(format_args!("batch_verify_distinct  N={n:<2}"), 3, || {
            let _ = black_box(batch_pairing_verification(
                black_box(&k2s),
                black_box(&cs),
                black_box(&secret_refs),
                black_box(&rs),
            ));
        });
    }

    println!();
    println!("===============================================================");
    println!("done");
    println!("===============================================================");

    loop {
        unsafe { core::arch::asm!("wfi") };
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("panic: {info}");
    loop {
        unsafe { core::arch::asm!("wfi") };
    }
}

