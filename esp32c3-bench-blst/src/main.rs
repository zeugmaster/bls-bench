//! Cashu-on-BLS bench implementing **NUT-00's BLS12-381 (v3) protocol** — the
//! pairing-based BDHKE specified in cashubtc/nuts PR #371, for keysets with
//! version byte `02`.
//!
//! What the v3 protocol does (and this bench measures):
//!
//! - **Multiplicative blinding.** `step1_alice` does `B_ = r·Y`; `step3_alice`
//!   does `C = r⁻¹·C_`. No point additions. The `r⁻¹` uses `blst_fr_inverse`.
//! - **Mint pubkey lives in G2.** `K = a·G2` (the spec calls it `K`; the code
//!   names the local `k2` to signal the group). Wallet verifies by pairing
//!   `e(C, G2) == e(Y, K)`. No DLEQ — NUT-12 scopes DLEQ to secp256k1 only.
//! - **Mandatory point validation.** Per NUT-00 §Point Validation (flagged
//!   CRITICAL), every *received* `B_`, `C_`, `C`, `K` is deserialised from
//!   canonical compressed bytes and rejected if non-canonical, identity,
//!   off-curve, or not in the prime-order subgroup (`uncompress` + `is_inf` +
//!   `in_g1`/`in_g2`). The timed ops take the wire (compressed) bytes and do
//!   this inside the timed region, matching a mint/wallet validating on receipt.
//! - **Deterministic batch verify.** `batch_pairing_verification` collapses N
//!   pairings into a single multi-pairing via a Fiat-Shamir random linear
//!   combination: weights are derived from a SHA-256 transcript over the proofs
//!   (`BLS_BATCH_DST`) with per-proof rejection sampling in `Fr*`, not chosen
//!   arbitrarily. We bench it across a range of N so the linear-in-N
//!   preprocessing and the constant pairing tail can be separated.
//! - **Spec-conformance gate.** Startup checks the NUT-00 test vectors
//!   (`tests/00-tests.md`) byte-for-byte: the single-proof round-trip
//!   (`Y/K/B_/C_/C`) and the batch challenge + rejection-sampled weights.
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
use core::mem::MaybeUninit;
use esp_hal::clock::CpuClock;
use esp_hal::time::Instant;
use esp_println::println;

use blst::{
    blst_bendian_from_scalar, blst_fp, blst_fp12, blst_fp12_finalverify, blst_fp12_mul,
    blst_fp12_one, blst_fp_from_uint32, blst_fp_mul, blst_fp_sqr, blst_fr, blst_fr_from_scalar,
    blst_fr_inverse, blst_hash_to_g1, blst_lendian_from_scalar, blst_miller_loop, blst_p1,
    blst_p1_add, blst_p1_affine, blst_p1_affine_in_g1, blst_p1_affine_is_inf, blst_p1_compress,
    blst_p1_from_affine, blst_p1_mult, blst_p1_to_affine, blst_p1_uncompress, blst_p2,
    blst_p2_affine, blst_p2_affine_in_g2, blst_p2_affine_is_inf, blst_p2_compress,
    blst_p2_generator, blst_p2_mult, blst_p2_to_affine, blst_p2_uncompress,
    blst_scalar, blst_scalar_from_be_bytes, blst_scalar_from_fr, blst_sha256, BLST_ERROR,
};

/// Hash-to-curve DST for the v3 G1 random-oracle suite (NUT-00). ASCII bytes,
/// no trailing null.
const DST: &[u8] = b"CASHU_BLS12_381_G1_XMD:SHA-256_SSWU_RO_";

/// Domain-separation tag for the batch-verification Fiat-Shamir transcript
/// (NUT-00 §Batch Verification).
const BLS_BATCH_DST: &[u8] = b"Cashu_BLS_Batch_v1";

/// BLS12-381 Fr (G1 scalar-field) order, big-endian:
///   52435875175126190479447740508185965837690552500527637822603658699938581184513
/// A 32-byte hash is a valid batch weight iff it is non-zero and strictly less
/// than this (NUT-00 rejection sampling). We compare against it directly:
/// `blst_scalar_from_be_bytes` *reduces* an out-of-range input modulo the order
/// (and reports success), so its boolean cannot serve as the `< order` test.
const BLS_FR_ORDER_BE: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, //
    0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05, //
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, //
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Big-endian 256-bit comparison `a < b`.
fn be_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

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

/// Build the canonical `blst_scalar` for a small integer `n` (test vectors).
fn small_scalar(n: u8) -> blst_scalar {
    let mut be = [0u8; 32];
    be[31] = n;
    let mut s = blst_scalar::default();
    unsafe { blst_scalar_from_be_bytes(&mut s, be.as_ptr(), be.len()) };
    s
}

/// Lowercase hex of a byte slice (for comparing against spec test vectors).
fn to_hex(bytes: &[u8]) -> alloc::string::String {
    use core::fmt::Write;
    let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{:02x}", b);
    }
    out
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
// Serialisation + point validation (NUT-00 §Point Validation, CRITICAL).
//
// Every *received* point is deserialised from canonical compressed bytes and
// rejected unless it is on-curve, not the identity, and in the prime-order
// subgroup. `blst_p{1,2}_uncompress` already enforces canonical encoding +
// on-curve; we add the infinity and subgroup (`in_g1`/`in_g2`) checks.
// ---------------------------------------------------------------------------

fn compress_g1(p: &blst_p1) -> [u8; 48] {
    let mut out = [0u8; 48];
    unsafe { blst_p1_compress(out.as_mut_ptr(), p) };
    out
}

fn compress_g2(p: &blst_p2) -> [u8; 96] {
    let mut out = [0u8; 96];
    unsafe { blst_p2_compress(out.as_mut_ptr(), p) };
    out
}

/// Validate a received G1 point (`B_`, `C_`, `C`): canonical compressed decode
/// → on-curve → not identity → in the prime-order subgroup. `None` on any
/// rejection.
fn validate_g1(comp: &[u8; 48]) -> Option<blst_p1_affine> {
    let mut aff = blst_p1_affine::default();
    let err = unsafe { blst_p1_uncompress(&mut aff, comp.as_ptr()) };
    if err != BLST_ERROR::BLST_SUCCESS {
        return None; // non-canonical encoding or off-curve
    }
    if unsafe { blst_p1_affine_is_inf(&aff) } {
        return None; // identity (point at infinity)
    }
    if !unsafe { blst_p1_affine_in_g1(&aff) } {
        return None; // not in the prime-order subgroup
    }
    Some(aff)
}

/// Validate a received G2 point (the mint key `K`).
fn validate_g2(comp: &[u8; 96]) -> Option<blst_p2_affine> {
    let mut aff = blst_p2_affine::default();
    let err = unsafe { blst_p2_uncompress(&mut aff, comp.as_ptr()) };
    if err != BLST_ERROR::BLST_SUCCESS {
        return None;
    }
    if unsafe { blst_p2_affine_is_inf(&aff) } {
        return None;
    }
    if !unsafe { blst_p2_affine_in_g2(&aff) } {
        return None;
    }
    Some(aff)
}

/// Validate + decompress a received G1 point to projective form.
fn g1_from_comp(comp: &[u8; 48]) -> Option<blst_p1> {
    let aff = validate_g1(comp)?;
    let mut p = blst_p1::default();
    unsafe { blst_p1_from_affine(&mut p, &aff) };
    Some(p)
}

// ---------------------------------------------------------------------------
// Cashu-on-BLS v3 primitives (NUT-00 §Pairing-based BDHKE). Each timed op
// takes the wire (compressed) bytes the corresponding actor would receive,
// validates them, and returns the bytes it would send on — so the spec's
// mandatory point validation is inside the measured cost.
// ---------------------------------------------------------------------------

/// `step1_alice` (wallet): `B_ = r · Y`, `Y = hash_to_g1(secret)`. Returns the
/// compressed `B_` the wallet sends to the mint. (No received point to check.)
fn step1_alice(secret: &[u8], r: &blst_scalar) -> [u8; 48] {
    let y = hash_to_g1(secret);
    compress_g1(&p1_mul(&y, r))
}

/// `step2_bob` (mint): validate the received `B_`, then `C_ = a · B_`. Returns
/// compressed `C_`.
fn step2_bob(b_comp: &[u8; 48], a: &blst_scalar) -> [u8; 48] {
    let b_blinded = g1_from_comp(b_comp).expect("invalid B_ (NUT-00 point validation)");
    compress_g1(&p1_mul(&b_blinded, a))
}

/// `step3_alice` (wallet): validate the received `C_`, then `C = r⁻¹ · C_`.
/// Returns compressed `C`.
fn step3_alice(c_blinded_comp: &[u8; 48], r: &blst_scalar) -> [u8; 48] {
    let c_blinded = g1_from_comp(c_blinded_comp).expect("invalid C_ (NUT-00 point validation)");
    let r_inv = invert_scalar(r);
    compress_g1(&p1_mul(&c_blinded, &r_inv))
}

/// Mint-side `keyed_verification`: validate the received `C`, then check
/// `C == a · Y`.
fn keyed_verification(a: &blst_scalar, c_comp: &[u8; 48], secret: &[u8]) -> bool {
    if validate_g1(c_comp).is_none() {
        return false;
    }
    let y = hash_to_g1(secret);
    let expected = compress_g1(&p1_mul(&y, a));
    &expected == c_comp
}

/// `pairing_verification` (wallet): validate the received `K` and `C`, then
/// check `e(C, G2) == e(Y, K)`. Two miller loops, one final-verify.
fn pairing_verification(k_comp: &[u8; 96], c_comp: &[u8; 48], secret: &[u8]) -> bool {
    let c_aff = match validate_g1(c_comp) {
        Some(a) => a,
        None => return false,
    };
    let k_aff = match validate_g2(k_comp) {
        Some(a) => a,
        None => return false,
    };
    let y = hash_to_g1(secret);
    let y_aff = p1_to_affine(&y);
    let g2_aff = p2_to_affine(unsafe { &*blst_p2_generator() });

    let mut ml1 = blst_fp12::default();
    let mut ml2 = blst_fp12::default();
    unsafe {
        blst_miller_loop(&mut ml1, &g2_aff, &c_aff); // e(C, G2)
        blst_miller_loop(&mut ml2, &k_aff, &y_aff); // e(Y, K)
        blst_fp12_finalverify(&ml1, &ml2)
    }
}

/// Derive the per-proof batch weights `r_i ∈ Fr*` deterministically, per
/// NUT-00 §Batch Verification:
///
///   transcript = BLS_BATCH_DST || for each i: C_i(48) || K_i(96)
///                                 || u32_BE(len secret_i) || secret_i
///   challenge  = SHA256(transcript)
///   r_i        = first SHA256(challenge || u32_BE(i) || u32_BE(ctr)), ctr=0,1,…
///                whose big-endian value is in (0, BLS_FR_ORDER)  [rejection sampling]
///
/// The compressed `C_i`/`K_i` passed in are exactly the transcript bytes.
fn derive_batch_weights(cs: &[[u8; 48]], ks: &[[u8; 96]], secrets: &[&[u8]]) -> Vec<blst_scalar> {
    let n = cs.len();

    let mut transcript: Vec<u8> = Vec::with_capacity(BLS_BATCH_DST.len() + n * 152);
    transcript.extend_from_slice(BLS_BATCH_DST);
    for i in 0..n {
        transcript.extend_from_slice(&cs[i]);
        transcript.extend_from_slice(&ks[i]);
        transcript.extend_from_slice(&(secrets[i].len() as u32).to_be_bytes());
        transcript.extend_from_slice(secrets[i]);
    }
    let mut challenge = [0u8; 32];
    unsafe { blst_sha256(challenge.as_mut_ptr(), transcript.as_ptr(), transcript.len()) };

    let mut weights = Vec::with_capacity(n);
    for i in 0..n {
        let mut ctr: u32 = 0;
        loop {
            let mut buf = [0u8; 40]; // 32 (challenge) + 4 (i) + 4 (ctr)
            buf[0..32].copy_from_slice(&challenge);
            buf[32..36].copy_from_slice(&(i as u32).to_be_bytes());
            buf[36..40].copy_from_slice(&ctr.to_be_bytes());

            let mut h = [0u8; 32];
            unsafe { blst_sha256(h.as_mut_ptr(), buf.as_ptr(), buf.len()) };

            // NUT-00 rejection sampling: accept iff 0 < OS2IP(h) < BLS_FR_ORDER.
            let is_zero = h.iter().all(|&b| b == 0);
            if !is_zero && be_lt(&h, &BLS_FR_ORDER_BE) {
                // h is already canonical (< order), so the scalar value is h.
                let mut s = blst_scalar::default();
                unsafe { blst_scalar_from_be_bytes(&mut s, h.as_ptr(), 32) };
                weights.push(s);
                break;
            }
            ctr += 1;
        }
    }
    weights
}

/// `batch_pairing_verification` (NUT-00 §Batch Verification): validate every
/// received `C_i`/`K_i`, derive the Fiat-Shamir weights, then check the single
/// multi-pairing
///
///   e( Σ r_i·C_i , G2 ) == Π_k e( Σ_{i:K_i=K_k} r_i·Y_i , K_k )
///
/// grouped by distinct mint key. One final-verify for the whole equation.
fn batch_pairing_verification(ks: &[[u8; 96]], cs: &[[u8; 48]], secrets: &[&[u8]]) -> bool {
    let n = cs.len();
    if n == 0 {
        return true;
    }
    debug_assert_eq!(ks.len(), n);
    debug_assert_eq!(secrets.len(), n);

    let weights = derive_batch_weights(cs, ks, secrets);

    // sum_C = Σ r_i · C_i  (each C_i validated as it is decompressed).
    let mut sum_c = match g1_from_comp(&cs[0]) {
        Some(c) => p1_mul(&c, &weights[0]),
        None => return false,
    };
    for i in 1..n {
        match g1_from_comp(&cs[i]) {
            Some(c) => sum_c = p1_add(&sum_c, &p1_mul(&c, &weights[i])),
            None => return false,
        }
    }

    // Group Σ r_i·Y_i by distinct mint key K (keyed on its 96-byte compressed
    // form — at most one per binary denomination in practice). Each distinct K
    // is validated once, when first seen: keyset keys are validated once at
    // load and cached, so re-checking the same key per proof isn't realistic.
    let mut groups: Vec<([u8; 96], blst_p2_affine, blst_p1)> = Vec::with_capacity(n);
    for i in 0..n {
        let r_y = p1_mul(&hash_to_g1(secrets[i]), &weights[i]);
        if let Some(existing) = groups.iter_mut().find(|(k, _, _)| *k == ks[i]) {
            existing.2 = p1_add(&existing.2, &r_y);
        } else {
            let k_aff = match validate_g2(&ks[i]) {
                Some(a) => a,
                None => return false,
            };
            groups.push((ks[i], k_aff, r_y));
        }
    }

    // Left: e(Σ r_i·C_i, G2) — miller loop only.
    let g2_aff = p2_to_affine(unsafe { &*blst_p2_generator() });
    let sum_c_aff = p1_to_affine(&sum_c);
    let mut left_ml = blst_fp12::default();
    unsafe { blst_miller_loop(&mut left_ml, &g2_aff, &sum_c_aff) };

    // Right: ∏ over distinct keys e(Σ r_i·Y_i, K_k) — miller loops, multiplied.
    let mut right_ml = unsafe { *blst_fp12_one() };
    for (_k, k_aff, sum_ry) in &groups {
        let sum_ry_aff = p1_to_affine(sum_ry);
        let mut ml = blst_fp12::default();
        unsafe { blst_miller_loop(&mut ml, k_aff, &sum_ry_aff) };
        let mut combined = blst_fp12::default();
        unsafe { blst_fp12_mul(&mut combined, &right_ml, &ml) };
        right_ml = combined;
    }

    // One final_exp for the whole equation (finalverify is the optimised form).
    unsafe { blst_fp12_finalverify(&left_ml, &right_ml) }
}

// ---------------------------------------------------------------------------
// Setup helpers for the batch bench.
// ---------------------------------------------------------------------------

/// Make N proofs all under the same mint key `k_comp` (compressed `K`).
fn build_proofs_same_key(
    n: usize,
    k_comp: &[u8; 96],
    a: &blst_scalar,
) -> (Vec<[u8; 48]>, Vec<alloc::string::String>, Vec<[u8; 96]>) {
    use alloc::format;
    let mut cs = Vec::with_capacity(n);
    let mut secrets = Vec::with_capacity(n);
    let mut ks = Vec::with_capacity(n);
    for i in 0..n {
        let secret = format!("proof-{i}");
        let r = det_scalar(0x1000 + i as u64);
        let b_ = step1_alice(secret.as_bytes(), &r);
        let c_ = step2_bob(&b_, a);
        let c = step3_alice(&c_, &r);

        cs.push(c);
        secrets.push(secret);
        ks.push(*k_comp);
    }
    (cs, secrets, ks)
}

/// Make N proofs each under a *different* mint key (so the RHS has N distinct
/// miller loops). Mirrors the worst case for batch verification.
fn build_proofs_distinct_keys(
    n: usize,
) -> (Vec<[u8; 48]>, Vec<alloc::string::String>, Vec<[u8; 96]>) {
    use alloc::format;
    let mut cs = Vec::with_capacity(n);
    let mut secrets = Vec::with_capacity(n);
    let mut ks = Vec::with_capacity(n);
    for i in 0..n {
        let a = det_scalar(0x3000 + i as u64);
        let mut k = blst_p2::default();
        let a_le = scalar_to_le(&a);
        unsafe { blst_p2_mult(&mut k, blst_p2_generator(), a_le.as_ptr(), 256) };
        let k_comp = compress_g2(&k);

        let secret = format!("proof-d-{i}");
        let r = det_scalar(0x4000 + i as u64);
        let b_ = step1_alice(secret.as_bytes(), &r);
        let c_ = step2_bob(&b_, &a);
        let c = step3_alice(&c_, &r);

        cs.push(c);
        secrets.push(secret);
        ks.push(k_comp);
    }
    (cs, secrets, ks)
}

// ---------------------------------------------------------------------------
// Spec-conformance gate — NUT-00 (nuts#371) test vectors (tests/00-tests.md).
// Proves this implementation matches the spec byte-for-byte. Prints `match=…`
// per field; the run is only meaningful if every line is true.
// ---------------------------------------------------------------------------
fn spec_conformance() {
    println!();
    println!("--- spec-conformance: NUT-00 test vectors (nuts#371) ---");

    // ---- single-proof round-trip (Test 1): secret "test_message", r=3, a=2.
    let secret: &[u8] = b"test_message";
    let r = small_scalar(3);
    let a = small_scalar(2);

    let y = compress_g1(&hash_to_g1(secret));
    let mut k = blst_p2::default();
    let a_le = scalar_to_le(&a);
    unsafe { blst_p2_mult(&mut k, blst_p2_generator(), a_le.as_ptr(), 256) };
    let k_comp = compress_g2(&k);

    let b_ = step1_alice(secret, &r);
    let c_ = step2_bob(&b_, &a);
    let c = step3_alice(&c_, &r);

    const Y_EXP: &str = "860d58e5aeda1376185436ed96412313424cc079e056d1dab595e6db4c2c9685fec7da052c8db68d88985b75a42388ad";
    const K_EXP: &str = "aa4edef9c1ed7f729f520e47730a124fd70662a904ba1074728114d1031e1572c6c886f6b57ec72a6178288c47c335771638533957d540a9d2370f17cc7ed5863bc0b995b8825e0ee1ea1e1e4d00dbae81f14b0bf3611b78c952aacab827a053";
    const B_EXP: &str = "8e88c5f6a93f653784a66b033a00e52128499e18b095c2a56f080d1c2a937ffc9ef4600804a48d087bbd1f662f6b068f";
    const C_BLINDED_EXP: &str = "8d52d7a6cbe5e99858d5c15c092d11a0c387c78917471211082a6e5afc2a79680dfa188fafe5d4a51c5398ce160e7a16";
    const C_EXP: &str = "b7a4881059133fd91a8753600d9a5e524c65d6224f6fe2d5aef9e59f1507fdad90b3b4d48ee46da5c8dfaa0b88e28b69";

    println!("  Y  match={}", to_hex(&y) == Y_EXP);
    println!("  K  match={}", to_hex(&k_comp) == K_EXP);
    println!("  B_ match={}", to_hex(&b_) == B_EXP);
    println!("  C_ match={}", to_hex(&c_) == C_BLINDED_EXP);
    println!("  C  match={}", to_hex(&c) == C_EXP);
    println!("  pairing_verification={}", pairing_verification(&k_comp, &c, secret));

    // ---- batch verification: two proofs under K = 2·G2.
    let secret1: &[u8] = b"batch_proof_1";
    let secret2: &[u8] = b"batch_proof_2";
    let r1 = small_scalar(5);
    let r2 = small_scalar(7);
    let c1 = step3_alice(&step2_bob(&step1_alice(secret1, &r1), &a), &r1);
    let c2 = step3_alice(&step2_bob(&step1_alice(secret2, &r2), &a), &r2);

    const C1_EXP: &str = "acebf797506a7031cef3189904715cb22792528f1ea0e6ab25341401d245539438ed97122f00e38ee6185cc20b09ba11";
    const C2_EXP: &str = "9776497ad47a00f8a56233fb88f939b0572cf174a4c6d2446c0b1060434e305fae6845fd1f68b70376ba53ffe67f0414";
    println!("  C_1 match={}", to_hex(&c1) == C1_EXP);
    println!("  C_2 match={}", to_hex(&c2) == C2_EXP);

    let cs = [c1, c2];
    let ks = [k_comp, k_comp];
    let secrets: [&[u8]; 2] = [secret1, secret2];

    // Recompute the challenge the same way as derive_batch_weights, to check
    // the transcript layout directly.
    let mut transcript: Vec<u8> = Vec::new();
    transcript.extend_from_slice(BLS_BATCH_DST);
    for i in 0..2 {
        transcript.extend_from_slice(&cs[i]);
        transcript.extend_from_slice(&ks[i]);
        transcript.extend_from_slice(&(secrets[i].len() as u32).to_be_bytes());
        transcript.extend_from_slice(secrets[i]);
    }
    let mut challenge = [0u8; 32];
    unsafe { blst_sha256(challenge.as_mut_ptr(), transcript.as_ptr(), transcript.len()) };

    let weights = derive_batch_weights(&cs, &ks, &secrets);
    let w1 = scalar_to_be(&weights[0]);
    let w2 = scalar_to_be(&weights[1]);

    const CHALLENGE_EXP: &str = "539b5df396e82adab0760459590d38122d2552bc74f6bd860e915ff3b95e550a";
    const W1_EXP: &str = "0e7ff8be2ccb756d4ef390991bdd77eb65e8db624a2729fa1657c3cf8d7d4b55";
    const W2_EXP: &str = "6d026a181a6215b233e73b121d01908a1a1eb6911955bea5130bbf2f2966554d";
    println!("  challenge match={}", to_hex(&challenge) == CHALLENGE_EXP);
    println!("  weight_1  match={}", to_hex(&w1) == W1_EXP);
    println!("  weight_2  match={}", to_hex(&w2) == W2_EXP);
    println!("  batch verify={}", batch_pairing_verification(&ks, &cs, &secrets));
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
    println!("NUT-00 BLS12-381 (v3) Cashu-on-BLS, ESP32-C3 @ 160 MHz, blst");
    println!("(cashubtc/nuts#371)");
    println!("===============================================================");

    // --- shared setup ---
    println!("setup: mint key K = a·G2");
    let a = det_scalar(0xCA5); // mint secret scalar (spec: `a`)
    let mut k2 = blst_p2::default(); // K (named k2 to signal the G2 group)
    let a_le = scalar_to_le(&a);
    unsafe { blst_p2_mult(&mut k2, blst_p2_generator(), a_le.as_ptr(), 256) };
    let k_comp = compress_g2(&k2);

    println!("setup: one issued proof");
    let secret_one: &[u8] = b"proof-single-test";
    let r_one = det_scalar(0xBEEF);
    let b_comp_one = step1_alice(secret_one, &r_one);
    let c_blinded_one = step2_bob(&b_comp_one, &a);
    let c_one = step3_alice(&c_blinded_one, &r_one);
    let arb_g1 = g1_from_comp(&b_comp_one).expect("setup B_ must validate");

    println!("setup: done");

    // Spec-conformance gate (NUT-00 test vectors) + a quick round-trip on the
    // issued proof. With MPI-backed mul_mont these must hold; a wrong
    // peripheral path would make blst's arithmetic garbage and fail them.
    spec_conformance();
    let kv_ok = keyed_verification(&a, &c_one, secret_one);
    let pv_ok = pairing_verification(&k_comp, &c_one, secret_one);
    println!("correctness: keyed_verification={kv_ok}  pairing_verification={pv_ok}");

    println!();
    println!("--- primitives ---");

    // hash_to_curve into G1: RFC 9380 SSWU, expand_message_xmd<SHA-256>, with
    // Cashu's DST. This is the building block underneath step1_alice,
    // keyed_verification, pairing_verification and batch_verify.
    time_it(format_args!("hash_to_g1 (RFC 9380 SSWU)"), 16, || {
        let _ = black_box(hash_to_g1(black_box(secret_one)));
    });
    // One G1 scalar mul of an arbitrary point (the bare multiply underneath the
    // BDHKE steps, isolated so step1_alice ≈ hash_to_g1 + g1_scalar_mul holds).
    time_it(format_args!("g1_scalar_mul (arbitrary point)"), 16, || {
        let _ = black_box(p1_mul(black_box(&arb_g1), black_box(&a)));
    });
    // Mandatory NUT-00 point validation: uncompress + is_inf + in_g{1,2}. The
    // per-op surcharge every received C/B_/C_ (G1) and K (G2) now pays.
    time_it(format_args!("point_validate_g1 (uncompress+in_g1)"), 16, || {
        let _ = black_box(validate_g1(black_box(&c_one)));
    });
    time_it(format_args!("point_validate_g2 (uncompress+in_g2)"), 16, || {
        let _ = black_box(validate_g2(black_box(&k_comp)));
    });

    println!();
    println!("--- per-proof BDHKE ops (multiplicative blinding, v3) ---");
    println!("    (mint/wallet ops include the NUT-00 point validation they owe)");

    time_it(format_args!("step1_alice (blind)"), 8, || {
        let _ = black_box(step1_alice(black_box(secret_one), black_box(&r_one)));
    });
    time_it(format_args!("step2_bob   (validate B_ + sign)"), 8, || {
        let _ = black_box(step2_bob(black_box(&b_comp_one), black_box(&a)));
    });
    time_it(format_args!("step3_alice (validate C_ + unblind)"), 8, || {
        let _ = black_box(step3_alice(black_box(&c_blinded_one), black_box(&r_one)));
    });
    time_it(format_args!("keyed_verification (mint side)"), 8, || {
        let _ = black_box(keyed_verification(
            black_box(&a),
            black_box(&c_one),
            black_box(secret_one),
        ));
    });
    time_it(format_args!("bdhke_full_round"), 5, || {
        let b_ = step1_alice(black_box(secret_one), black_box(&r_one));
        let c_ = step2_bob(&b_, black_box(&a));
        let _ = black_box(step3_alice(&c_, black_box(&r_one)));
    });

    println!();
    println!("--- wallet pairing verification (per proof) ---");

    time_it(format_args!("pairing_verification (1 proof)"), 5, || {
        let _ = black_box(pairing_verification(
            black_box(&k_comp),
            black_box(&c_one),
            black_box(secret_one),
        ));
    });

    println!();
    println!("--- batch_pairing_verification, all proofs same K ---");

    for &n in &[1usize, 2, 4, 8, 16, 32] {
        let (cs, secrets, ks) = build_proofs_same_key(n, &k_comp, &a);
        let secret_refs: Vec<&[u8]> = secrets.iter().map(|s| s.as_bytes()).collect();
        time_it(format_args!("batch_verify_same_key  N={n:<2}"), 3, || {
            let _ = black_box(batch_pairing_verification(
                black_box(&ks),
                black_box(&cs),
                black_box(&secret_refs),
            ));
        });
    }

    println!();
    println!("--- batch_pairing_verification, every proof under a distinct K ---");

    for &n in &[1usize, 2, 4, 8, 16] {
        let (cs, secrets, ks) = build_proofs_distinct_keys(n);
        let secret_refs: Vec<&[u8]> = secrets.iter().map(|s| s.as_bytes()).collect();
        time_it(format_args!("batch_verify_distinct  N={n:<2}"), 3, || {
            let _ = black_box(batch_pairing_verification(
                black_box(&ks),
                black_box(&cs),
                black_box(&secret_refs),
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

