//! ╔══════════════════════════════════════════════════════════════════════╗
//! ║ SUPERSEDED — do not use for protocol-accurate numbers.               ║
//! ╠══════════════════════════════════════════════════════════════════════╣
//! ║ This crate predates the NUT-00 BLS12-381 (v3) spec. It mocks an      ║
//! ║ *additive*-blinding BDHKE (`B' = Y + r·G`, `C = C' − r·K`), which is ║
//! ║ NOT what NUT-00 (v3) does — the spec uses *multiplicative* blinding  ║
//! ║ (`B' = r·Y`, `C = r⁻¹·C' = a·Y`). Additive blinding would force the  ║
//! ║ mint key onto both G1 (for the `− r·K` unblind) and G2 (for the      ║
//! ║ pairing check) = 144-byte keyset keys; multiplicative needs only     ║
//! ║ `K = a·G2` on G2 (96 bytes).                                         ║
//! ║                                                                      ║
//! ║ Kept only for the historical pure-Rust (zkcrypto `bls12_381`) vs     ║
//! ║ `blst` comparison. The current, NUT-00-v3-accurate bench is the      ║
//! ║ `esp32c3-bench-blst` crate; see RESULTS.md.                          ║
//! ╚══════════════════════════════════════════════════════════════════════╝
//!
//! Mocked Cashu primitives expressed in the BLS12-381 paradigm.
//!
//! Mirrors the operations from `cashu/src/dhke.rs` and `cashu/src/nuts/nut11`,
//! `nut12`, but on a pairing-friendly curve. None of this is a real protocol;
//! it exists so we can time the primitives that any BLS-shaped Cashu would
//! have to perform.
//!
//! Design choices we make explicit, since they bias the timing numbers:
//!
//! - **G1 hosts the message points and signatures.** That is the standard
//!   "minimal signature size" choice (Ethereum, Filecoin): sigs in G1,
//!   pubkeys in G2. Wallets pass around far more sigs than keys.
//! - **Hash-to-curve is RFC 9380 SSWU** with `expand_message_xmd<Sha256>`.
//! - **Pairings appear only where they would in a real BLS scheme:** sig
//!   verify and the BLS-native form of DLEQ verify. The BDHKE-shaped
//!   primitives (`blind`, `unblind`, `sign_message`) stay pairing-free, which
//!   matches secp256k1 Cashu's structure.

#![no_std]

extern crate alloc;

use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{
    multi_miller_loop, pairing, G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Scalar,
};
use ff::Field;
use group::Curve;
use sha2::{Digest, Sha256};

/// Domain separator for our hash-to-curve. Mirrors Cashu's
/// `Secp256k1_HashToCurve_Cashu_` separator.
pub const DST: &[u8] = b"BLS12381G1_XMD:SHA-256_SSWU_RO_CashuMock_v1";

/// Domain separator used for BLS signatures (so sig hash and BDHKE hash are
/// distinct).
pub const SIG_DST: &[u8] = b"BLS12381G1_XMD:SHA-256_SSWU_RO_CashuMockSig_v1";

// ---------------------------------------------------------------------------
// Primitive 1: hash_to_g1 (analog of Cashu's hash_to_curve)
// ---------------------------------------------------------------------------

/// RFC 9380 hash-to-curve into G1, using SHA-256.
#[inline]
pub fn hash_to_g1(msg: &[u8]) -> G1Projective {
    <G1Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(msg, DST)
}

/// Same, but for BLS signatures: distinct DST.
#[inline]
pub fn hash_to_g1_sig(msg: &[u8]) -> G1Projective {
    <G1Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(msg, SIG_DST)
}

// ---------------------------------------------------------------------------
// Primitive 2: BDHKE-on-BLS — analog of Cashu's NUT-00 mint flow
// ---------------------------------------------------------------------------
//
// This is structurally identical to secp256k1 BDHKE; only the underlying
// group changes. *No pairings are needed* — verification on the mint side
// reuses `k * H(x) == C`, which is just a G1 scalar mul + equality test.
//
//   wallet:   Y = H(x)
//             B_ = Y + r*G
//   mint:     C_ = k * B_
//   wallet:   C  = C_ - r*K       where K = k*G
//   mint:     verify k*Y == C
// ---------------------------------------------------------------------------

/// `(B_, r)`: blind a secret `x` with random factor `r`.
#[inline]
pub fn blind_message(x: &[u8], r: Scalar) -> (G1Projective, Scalar) {
    let y = hash_to_g1(x);
    let blinded = y + G1Projective::generator() * r;
    (blinded, r)
}

/// `C_ = k * B_`: mint signs a blinded message.
#[inline]
pub fn sign_message(k: &Scalar, b_blinded: &G1Projective) -> G1Projective {
    b_blinded * k
}

/// `C = C_ - r*K`: wallet unblinds.
#[inline]
pub fn unblind_message(
    c_blinded: &G1Projective,
    r: &Scalar,
    mint_pk: &G1Projective,
) -> G1Projective {
    c_blinded - mint_pk * r
}

/// Mint-side check: `k * H(x) == C`.
#[inline]
pub fn verify_message(k: &Scalar, c: &G1Projective, x: &[u8]) -> bool {
    let y = hash_to_g1(x);
    let expected = y * k;
    bool::from((expected - c).is_identity())
}

// ---------------------------------------------------------------------------
// Primitive 3: BLS signatures — analog of NUT-11 P2PK / NUT-14 HTLC witnesses
// ---------------------------------------------------------------------------
//
// This is where pairings appear. We use the "minimal signature size" variant
// of BLS: sigs in G1, pubkeys in G2.
//
//   keygen:   sk = random scalar; pk = sk * G2
//   sign:     σ  = sk * H(m)        (G1 mul)
//   verify:   e(σ, G2) == e(H(m), pk)   (one pairing check, two pairings)
//   aggregate: σ_agg = Σ σ_i        (G1 adds)
//   agg verify (same msg):  e(σ_agg, G2) == e(H(m), Σ pk_i)   (still 2 pairings)
//   agg verify (distinct messages):
//       e(σ_agg, G2) == ∏ e(H(m_i), pk_i)              (n+1 pairings)
// ---------------------------------------------------------------------------

/// `pk = sk * G2`.
#[inline]
pub fn bls_pubkey(sk: &Scalar) -> G2Projective {
    G2Projective::generator() * sk
}

/// `σ = sk * H(m)`.
#[inline]
pub fn bls_sign(sk: &Scalar, msg: &[u8]) -> G1Projective {
    hash_to_g1_sig(msg) * sk
}

/// Single-signature verify: `e(σ, G2) == e(H(m), pk)`.
///
/// Implemented as `e(σ, G2) * e(-H(m), pk) == 1`, evaluated as a single
/// `multi_miller_loop` + final exponentiation, which is the standard fast
/// path.
#[inline]
pub fn bls_verify(pk: &G2Projective, msg: &[u8], sig: &G1Projective) -> bool {
    let h = hash_to_g1_sig(msg).to_affine();
    let sig_aff = sig.to_affine();
    let pk_prep = G2Prepared::from(pk.to_affine());
    let g2_prep = G2Prepared::from(G2Affine::generator());

    let neg_h: G1Affine = (-h).into();
    let res = multi_miller_loop(&[(&sig_aff, &g2_prep), (&neg_h, &pk_prep)])
        .final_exponentiation();
    use bls12_381::Gt;
    res == Gt::identity()
}

/// Same-message aggregate signature verify: still **two** pairings regardless
/// of how many signers contributed.
#[inline]
pub fn bls_aggregate_verify_same_msg(
    agg_pk: &G2Projective,
    msg: &[u8],
    agg_sig: &G1Projective,
) -> bool {
    bls_verify(agg_pk, msg, agg_sig)
}

/// Distinct-message aggregate verify: requires **n+1 pairings** (one per
/// signer plus one for σ_agg).
pub fn bls_aggregate_verify_distinct_msgs(
    pks: &[G2Projective],
    msgs: &[&[u8]],
    agg_sig: &G1Projective,
) -> bool {
    if pks.len() != msgs.len() {
        return false;
    }
    use alloc::vec::Vec;
    let g2_prep = G2Prepared::from(G2Affine::generator());

    let mut h_aff: Vec<G1Affine> = Vec::with_capacity(msgs.len());
    for m in msgs {
        h_aff.push(hash_to_g1_sig(m).to_affine());
    }
    let neg_sig = (-*agg_sig).to_affine();
    let mut pk_prep: Vec<G2Prepared> = Vec::with_capacity(pks.len());
    for pk in pks {
        pk_prep.push(G2Prepared::from(pk.to_affine()));
    }

    let mut terms: Vec<(&G1Affine, &G2Prepared)> = Vec::with_capacity(msgs.len() + 1);
    terms.push((&neg_sig, &g2_prep));
    for (h, p) in h_aff.iter().zip(pk_prep.iter()) {
        terms.push((h, p));
    }
    let res = multi_miller_loop(&terms).final_exponentiation();
    use bls12_381::Gt;
    res == Gt::identity()
}

// ---------------------------------------------------------------------------
// Primitive 4: DLEQ proofs (NUT-12 analog), in two shapes
// ---------------------------------------------------------------------------
//
// Schnorr-style DLEQ ports unchanged from secp256k1: 5 G1 scalar mults to
// verify, no pairings. A "BLS-native" rewrite uses pairings: `e(C_, G2) ==
// e(B_, K2)` where `K2 = k*G2`. We benchmark both so the trade-off is
// visible.
// ---------------------------------------------------------------------------

/// Schnorr-style DLEQ verify (same scheme as secp256k1 NUT-12, ported to
/// BLS12-381 G1). 4 scalar mults + 1 hash, no pairings.
#[inline]
pub fn dleq_verify_schnorr_style(
    a: &G1Projective,         // A = k*G
    b_blinded: &G1Projective, // B_
    c_blinded: &G1Projective, // C_ = k*B_
    e: &Scalar,
    s: &Scalar,
) -> bool {
    let r1 = G1Projective::generator() * s - a * e;
    let r2 = b_blinded * s - c_blinded * e;
    let recomputed = fiat_shamir_challenge(&r1, &r2, a, c_blinded);
    bool::from((recomputed - e).is_zero())
}

/// Pairing-based DLEQ verify (BLS-native form): `e(C_, G2) == e(B_, K2)`.
/// Two pairings.
#[inline]
pub fn dleq_verify_pairing(
    k_g2: &G2Projective,
    b_blinded: &G1Projective,
    c_blinded: &G1Projective,
) -> bool {
    let lhs = pairing(&c_blinded.to_affine(), &G2Affine::generator());
    let rhs = pairing(&b_blinded.to_affine(), &k_g2.to_affine());
    lhs == rhs
}

/// Schnorr-style DLEQ prover (mint side). Used by tests; not benchmarked on
/// the wallet path.
pub fn dleq_prove_schnorr_style(
    k: &Scalar,
    nonce: &Scalar,
    b_blinded: &G1Projective,
    c_blinded: &G1Projective,
) -> (Scalar, Scalar) {
    let a = G1Projective::generator() * k;
    let r1 = G1Projective::generator() * nonce;
    let r2 = b_blinded * nonce;
    let e = fiat_shamir_challenge(&r1, &r2, &a, c_blinded);
    let s = nonce + e * k;
    (e, s)
}

fn fiat_shamir_challenge(
    r1: &G1Projective,
    r2: &G1Projective,
    a: &G1Projective,
    c_blinded: &G1Projective,
) -> Scalar {
    let mut h = Sha256::new();
    h.update(r1.to_affine().to_compressed());
    h.update(r2.to_affine().to_compressed());
    h.update(a.to_affine().to_compressed());
    h.update(c_blinded.to_affine().to_compressed());
    let digest = h.finalize();
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&digest);
    Scalar::from_bytes_wide(&wide)
}

// ---------------------------------------------------------------------------
// Sanity tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn s(seed: u64) -> Scalar {
        let mut wide = [0u8; 64];
        wide[..8].copy_from_slice(&seed.to_le_bytes());
        // Domain-separate so we don't accidentally produce repeated scalars
        // from small seeds.
        wide[63] = 0xab;
        Scalar::from_bytes_wide(&wide)
    }

    #[test]
    fn bdhke_round_trip() {
        let secret = b"deadbeef";
        let r = s(1);
        let k = s(2);
        let mint_pk = G1Projective::generator() * k;

        let (b_blinded, r_back) = blind_message(secret, r);
        assert_eq!(r, r_back);

        let c_blinded = sign_message(&k, &b_blinded);
        let c = unblind_message(&c_blinded, &r, &mint_pk);

        assert!(verify_message(&k, &c, secret));
    }

    #[test]
    fn bls_sig_round_trip() {
        let sk = s(7);
        let pk = bls_pubkey(&sk);
        let msg = b"hello";
        let sig = bls_sign(&sk, msg);
        assert!(bls_verify(&pk, msg, &sig));
    }

    #[test]
    fn bls_sig_rejects_wrong_msg() {
        let sk = s(7);
        let pk = bls_pubkey(&sk);
        let sig = bls_sign(&sk, b"hello");
        assert!(!bls_verify(&pk, b"world", &sig));
    }

    #[test]
    fn dleq_pairing_round_trip() {
        let k = s(11);
        let r = s(12);
        let secret = b"x";
        let k_g2 = G2Projective::generator() * k;
        let (b_blinded, _) = blind_message(secret, r);
        let c_blinded = sign_message(&k, &b_blinded);
        assert!(dleq_verify_pairing(&k_g2, &b_blinded, &c_blinded));
    }

    #[test]
    fn dleq_schnorr_round_trip() {
        let k = s(11);
        let r = s(12);
        let nonce = s(13);
        let secret = b"x";
        let a = G1Projective::generator() * k;
        let (b_blinded, _) = blind_message(secret, r);
        let c_blinded = sign_message(&k, &b_blinded);
        let (e, s_proof) = dleq_prove_schnorr_style(&k, &nonce, &b_blinded, &c_blinded);
        assert!(dleq_verify_schnorr_style(&a, &b_blinded, &c_blinded, &e, &s_proof));
    }
}
