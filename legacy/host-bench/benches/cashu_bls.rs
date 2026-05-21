//! SUPERSEDED — host baseline for the *additive-blinding* mock (the `crypto`
//! crate), which does NOT match the NUT-00 BLS12-381 (v3) spec. Kept only for
//! the historical pure-Rust-vs-`blst` comparison. See `crypto/src/lib.rs` and
//! RESULTS.md; the current, NUT-00-v3-accurate bench is `esp32c3-bench-blst`.
//!
//! Host baseline for the BLS-on-Cashu primitive bench.
//!
//! Run: `cargo bench -p host-bench`. Numbers print into target/criterion/.
//! Mirrors the operations in esp32c3-bench/src/main.rs so the two reports
//! can be compared apples-to-apples.

use bls12_381::{G1Projective, G2Projective, Scalar};
use bls_cashu_crypto::*;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ff::Field;
use group::Group;

fn det_scalar(seed: u64) -> Scalar {
    // Deterministic, non-zero scalar from a small seed. Avoids adding a
    // random source dep just for the bench.
    let mut wide = [0u8; 64];
    wide[..8].copy_from_slice(&seed.to_le_bytes());
    wide[63] = 0xab;
    Scalar::from_bytes_wide(&wide)
}

fn bench_primitives(c: &mut Criterion) {
    let secret = b"00112233445566778899aabbccddeeff";
    let r = det_scalar(101);
    let k = det_scalar(202);
    let mint_pk_g1 = G1Projective::generator() * k;
    let (b_blinded, _) = blind_message(secret, r);
    let c_blinded = sign_message(&k, &b_blinded);
    let unblinded = unblind_message(&c_blinded, &r, &mint_pk_g1);

    // BLS sig precomputed inputs
    let sk = det_scalar(303);
    let pk_g2 = bls_pubkey(&sk);
    let msg = b"some signed message";
    let sig = bls_sign(&sk, msg);

    // DLEQ inputs
    let nonce = det_scalar(404);
    let a = G1Projective::generator() * k;
    let k_g2 = G2Projective::generator() * k;
    let (e_dleq, s_dleq) = dleq_prove_schnorr_style(&k, &nonce, &b_blinded, &c_blinded);

    // ---- low-level primitives ----
    c.bench_function("hash_to_g1", |bencher| {
        bencher.iter(|| hash_to_g1(black_box(secret)))
    });

    c.bench_function("g1_scalar_mul", |bencher| {
        let p = G1Projective::generator() * det_scalar(7);
        bencher.iter(|| black_box(&p) * black_box(&k))
    });

    c.bench_function("g1_add", |bencher| {
        let p = G1Projective::generator() * det_scalar(7);
        let q = G1Projective::generator() * det_scalar(9);
        bencher.iter(|| black_box(&p) + black_box(&q))
    });

    c.bench_function("g2_scalar_mul", |bencher| {
        let p = G2Projective::generator() * det_scalar(7);
        bencher.iter(|| black_box(&p) * black_box(&k))
    });

    c.bench_function("pairing_single", |bencher| {
        let g1a = (G1Projective::generator() * det_scalar(11)).into();
        let g2a = (G2Projective::generator() * det_scalar(13)).into();
        bencher.iter(|| bls12_381::pairing(black_box(&g1a), black_box(&g2a)))
    });

    // ---- BDHKE-on-BLS (mint flow): pairing-free ----
    c.bench_function("bdhke_blind", |bencher| {
        bencher.iter(|| blind_message(black_box(secret), black_box(r)))
    });

    c.bench_function("bdhke_sign", |bencher| {
        bencher.iter(|| sign_message(black_box(&k), black_box(&b_blinded)))
    });

    c.bench_function("bdhke_unblind", |bencher| {
        bencher.iter(|| unblind_message(black_box(&c_blinded), black_box(&r), black_box(&mint_pk_g1)))
    });

    c.bench_function("bdhke_verify_mint", |bencher| {
        bencher.iter(|| verify_message(black_box(&k), black_box(&unblinded), black_box(secret)))
    });

    c.bench_function("bdhke_full_round", |bencher| {
        bencher.iter(|| {
            let (b_, r_) = blind_message(black_box(secret), black_box(r));
            let c_ = sign_message(black_box(&k), &b_);
            let _c = unblind_message(&c_, &r_, black_box(&mint_pk_g1));
        })
    });

    // ---- BLS signatures: pairing-using ----
    c.bench_function("bls_sign", |bencher| {
        bencher.iter(|| bls_sign(black_box(&sk), black_box(msg)))
    });

    c.bench_function("bls_verify", |bencher| {
        bencher.iter(|| bls_verify(black_box(&pk_g2), black_box(msg), black_box(&sig)))
    });

    // ---- DLEQ proofs ----
    c.bench_function("dleq_verify_schnorr", |bencher| {
        bencher.iter(|| {
            dleq_verify_schnorr_style(
                black_box(&a),
                black_box(&b_blinded),
                black_box(&c_blinded),
                black_box(&e_dleq),
                black_box(&s_dleq),
            )
        })
    });

    c.bench_function("dleq_verify_pairing", |bencher| {
        bencher.iter(|| {
            dleq_verify_pairing(black_box(&k_g2), black_box(&b_blinded), black_box(&c_blinded))
        })
    });
}

criterion_group!(benches, bench_primitives);
criterion_main!(benches);
