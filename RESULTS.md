# Results — Cashu-on-BLS (NUT-00 v3) on ESP32-C3, MPI-accelerated

All numbers below are from **`esp32c3-bench-blst/`** — the bench that implements
[NUT-00's BLS12-381 (v3) protocol][pr] (cashubtc/nuts PR #371): multiplicative
blinding (`B_ = r·Y`, `C = r⁻¹·C_ = a·Y`), mint pubkey `K = a·G2` on G2 only
(96-byte keyset keys), RFC 9380 SSWU hash-to-G1 with DST
`CASHU_BLS12_381_G1_XMD:SHA-256_SSWU_RO_`, wallet-side `e(C, G2) == e(Y, K)`,
**mandatory point validation** on every received point, and **deterministic
Fiat-Shamir batch verification** (SHA-256 transcript + rejection-sampled weights
in `Fr*`). No DLEQ — NUT-12 scopes that to secp256k1. Backend: `blst` 0.3.16,
vendored + patched, portable C on RV32IMC, with the Montgomery multiply/square
offloaded to the chip's RSA/MPI peripheral.

A startup **spec-conformance gate** checks the implementation against the NUT-00
test vectors (`tests/00-tests.md`) byte-for-byte; every run below printed
`match=true` for `Y/K/B_/C_/C`, the batch `challenge`, and both rejection-sampled
weights, plus a bit-exact MPI-vs-software `mul_mont` diagnostic.

The `legacy/` crates are a *superseded* mock (additive blinding, pure-Rust
`bls12_381` backend) — see the appendix for the (still-interesting)
pure-Rust-vs-`blst` gap, and `legacy/crypto/src/lib.rs` for why they're no longer
the reference.

[pr]: https://github.com/cashubtc/nuts/pull/371

## What changed vs the pre-spec numbers

This revision tracks the *spec* (nuts#371) rather than an implementation draft,
and the timings rose accordingly — they now pay for work the spec mandates that
the earlier bench skipped:

- **Point validation (NUT-00 §Point Validation, flagged CRITICAL).** Every
  received `B_`/`C_`/`C` (G1) and `K` (G2) is decompressed from canonical bytes
  and checked for on-curve, non-identity, and prime-order-subgroup membership
  (`uncompress` + `in_g1`/`in_g2`). That adds one G1 validation (~12 ms MPI) to
  each per-proof op and to every batched proof, and one G2 validation (~21 ms
  MPI) per distinct keyset.
- **Fiat-Shamir batch weights.** Batch verify now derives its random-linear-
  combination weights from a SHA-256 transcript over the proofs with per-proof
  rejection sampling against `BLS_FR_ORDER` (≈ 2.2 hashes/proof), instead of
  using arbitrary scalars.

## TL;DR

- **blst portable C on the bare RV32:** `bdhke_full_round` 459 ms,
  `pairing_verification` 1.31 s, a typical 10-proof token ≈ 4.2 s.
  Interactive-ish but slow.
- **Routing blst's Montgomery mul/sqr through the C3's RSA/MPI peripheral**
  (a vendored `no_asm.h` patch — `mul_mont_n`, `mul_mont_nonred_n`,
  `sqr_mont_382x` all call the hardware): **~4.5× across the board.**
  `bdhke_full_round` **104 ms**, `pairing_verification` **304 ms**, a typical
  10-proof token (one keyset) **≈ 0.93 s**, a realistic 3–4-keyset mix
  **≈ 1.1-1.2 s** — at parity with today's secp256k1+DLEQ wallet (~1.5 s for
  10 proofs), on the same chip, no coprocessor.
- Spec-conformance gate green throughout (the NUT-00 test vectors round-trip
  byte-for-byte), and the MPI `mul_mont` is bit-exact vs blst's software.

## Setup

- **Board:** ESP32-C3 rev v0.4 @ 160 MHz, RISC-V RV32IMC, 400 KB SRAM, USB serial.
- **Crypto:** `blst` 0.3.16 (`esp32c3-bench-blst/vendor/blst/`, wired via
  `[patch.crates-io]`). On RV32 blst has no assembly path, so it builds the
  portable C (`__BLST_NO_ASM__`, 32-bit limbs). The patch redirects blst's
  internal `mul_mont_n` / `mul_mont_nonred_n` / `sqr_mont_382x` to
  `mpi_mul_mont_n` (`esp32c3-bench-blst/src/mpi.rs`), which drives the C3's
  RSA peripheral.
- **Profile:** release, `lto = "fat"`, `opt-level = 3`, `codegen-units = 1`,
  `-O3` for the C side. C cross-compiled with Apple Clang via the `cc` crate.
- Each line below: 3-32 timed reps after one warm-up; the tables show medians.

## ESP32-C3 — Cashu-on-BLS (v3) operations

**State 1** = portable-C blst (no MPI). **State 3** = MPI for the whole
Fp/Fp²/Fp⁶/Fp¹² tower (`mul_mont_n` + `mul_mont_nonred_n` + `sqr_mont_382x`).
"speedup" is State 1 / State 3. (The original write-up also profiled an
intermediate *State 2* — MPI for `mul_mont_n` only; this revision re-measures the
two endpoints against the spec-accurate code and omits it.)

| Operation | portable C | **MPI (all)** | speedup |
|---|---:|---:|---:|
| `step1_alice` (blind, `B_ = r·Y`) | 152 ms | **34.5 ms** | 4.4× |
| `step2_bob` (validate `B_` + sign `C_ = a·B_`) | 153 ms | **34.0 ms** | 4.5× |
| `step3_alice` (validate `C_` + unblind `C = r⁻¹·C_`) | 154 ms | **35.1 ms** | 4.4× |
| `keyed_verification` (validate `C`, check `C == a·Y`) | 214 ms | **47.4 ms** | 4.5× |
| `bdhke_full_round` (step1+step2+step3) | 459 ms | **104 ms** | 4.4× |
| `pairing_verification` (1 proof) | 1311 ms | **304 ms** | 4.3× |
| `batch_verify_same_key`  N=1 | 1503 ms | **347 ms** | 4.3× |
| ⋯ N=2 | 1806 ms | **412 ms** | 4.4× |
| ⋯ N=4 | 2411 ms | **542 ms** | 4.4× |
| ⋯ N=8 | 3621 ms | **802 ms** | 4.5× |
| ⋯ N=16 | 6041 ms | **1323 ms** | 4.6× |
| ⋯ N=32 | 10881 ms | **2365 ms** | 4.6× |
| `batch_verify_distinct`  N=1 | 1503 ms | **347 ms** | 4.3× |
| ⋯ N=2 | 2256 ms | **510 ms** | 4.4× |
| ⋯ N=4 | 3762 ms | **838 ms** | 4.5× |
| ⋯ N=8 | 6773 ms | **1494 ms** | 4.5× |
| ⋯ N=16 | 12795 ms | **2806 ms** | 4.6× |

`same_key` keeps all N proofs under one keyset (`K` validated once); `distinct`
gives each proof its own keyset, so the RHS gets one Miller loop + one G2
validation per key — the batch worst case. The MPI speedup is uniform (~4.3-4.6×)
because every operation bottoms out in the same Fp Montgomery kernel.

### Primitives (measured directly)

| Primitive | portable C blst | **MPI (all)** | pure-Rust `bls12_381` |
|---|---:|---:|---:|
| `hash_to_g1` — RFC 9380 SSWU, `expand_message_xmd<SHA-256>`, Cashu DST | 60.6 ms | **13.4 ms** | 884 ms |
| `g1_scalar_mul` — one mul of an arbitrary G1 point | 88.6 ms | **18.4 ms** | 3.81 s |
| `point_validate_g1` — `uncompress` + `in_g1` (per received G1: `B_`/`C_`/`C`) | 61.1 ms | **12.2 ms** | — |
| `point_validate_g2` — `uncompress` + `in_g2` (per keyset key `K`) | 87.8 ms | **21.0 ms** | — |

(`step1_alice` ≈ `hash_to_g1` + `g1_scalar_mul` + serialisation: 13.4 + 18.4 ≈
32 ms, matching the 34.5 ms measured. The pure-Rust column is the legacy
`bls12_381` mock — different DST, no validation — treat as order-of-magnitude.)

### F_p Montgomery multiply — the kernel

| | portable C blst | MPI peripheral |
|---|---:|---:|
| one `blst_fp_mul` (single call, incl. operand I/O) | 44 µs | 8 µs |
| `blst_fp_mul` ×100 chained (per-call, steady state) | 43.6 µs | 6.4 µs |

**≈ 6.9× per Montgomery multiplication.** Of the 6.4 µs MPI per-call cost,
roughly 1.5 µs is the actual peripheral multiply and ~5 µs is the operand RAM
I/O — which is why the integration caches the modulus / `n0` / zero exponent
resident in the peripheral and skips re-writing operand A on `t = t·x` chains.
(In State 3 the bench's own `blst_fp_mul` reads ~7 µs because it too routes
through the peripheral; the 44 µs above is the State-1 portable-C measurement.)

## Linear models & wallet-flow projections (State 3, MPI)

- same-keyset batch verify: **≈ 282 ms + 65 ms·N**
- distinct-keyset batch verify: **≈ 183 ms + 164 ms·N**
  (each extra unique keyset adds ≈ 99 ms — one RHS Miller loop + its `fp12_mul`
  + one G2 validation)

For a **10-proof token** (Cashu denominations are powers of two, so a token's
proof count = popcount of the amount):

| Scenario | portable C | MPI (all) |
|---|---:|---:|
| all proofs under one keyset (typical) | 4.23 s | **≈ 0.93 s** |
| realistic mix (3–4 unique keysets) | ~5.1-5.6 s | **≈ 1.1-1.2 s** |
| every proof a distinct keyset (worst case) | 8.28 s | **≈ 1.82 s** |

For comparison, today's secp256k1 wallet with NUT-12 DLEQ verification handles a
10-proof token in roughly 1.5 s on the same chip — so **MPI-accelerated
Cashu-on-BLS is at parity** for typical and realistic loads (~0.9-1.2 s), with
the all-distinct-keyset worst case (~1.8 s) modestly above, and no extra hardware.

## How the MPI integration works

blst's whole Fp/Fp²/Fp⁶/Fp¹² tower bottoms out in two static functions in
`no_asm.h`: `mul_mont_n` (Montgomery mul with final reduction) and
`mul_mont_nonred_n` (the lazy variant). The vendored patch:

1. `mul_mont_n` → `mpi_mul_mont_n` (the symbol our Rust crate exports).
2. `mul_mont_nonred_n` → `mpi_mul_mont_n` too. Its only remaining caller,
   `sqr_n_mul_mont_383` (Fp inversions, SSWU square roots), only ever feeds
   reduced operands, so the peripheral's `a·b < p·R` precondition holds.
3. `sqr_mont_382x` (Fp² squaring, the workhorse of `final_exp`'s cyclotomic
   squarings) rewritten to compute `(a0+a1)(a0−a1)` for the real part and
   `2·a0·a1` for the imaginary part, using `add_mod_384` / `sub_mod_384` to
   keep every MPI operand reduced into `[0, p)` — the original lazy form fed
   the peripheral a wrapped subtraction it can't safely take.

`mpi_mul_mont_n` drives the C3 RSA peripheral via the **modexp-early-exit
workaround** (set `Y = 0`, `CONSTANT_TIME = 0`, `SEARCH_ENABLE = 1`,
`SEARCH_POS = 0`; the peripheral does one Montgomery multiply `X·Z·R⁻¹ mod M`
and exits — recovering the ~50% the C3's standard "double mul" modmult wastes,
[per the ESP32 forum][forum]). For the rare 256-bit Fr `mul_mont` it falls back
to a portable Rust schoolbook Montgomery multiply.

A pre-existing bug in the bench's BDHKE was fixed earlier: scalars were handed to
`blst_p1_mult` / `blst_p2_mult` in *big-endian*, but those take *little-endian*,
so `step1` used a byte-reversed `r` and `step3` a byte-reversed `r⁻¹` —
`reverse(r⁻¹)·reverse(r) ≠ 1`, the blinding never cancelled, and verification
silently failed. Fixed (`scalar_to_le`), and the spec-conformance gate now makes
any such regression loud.

[forum]: https://www.esp32.com/viewtopic.php?t=23830

## Spec conformance

The startup gate reproduces the NUT-00 test vectors (`tests/00-tests.md`) on-chip:

- **Single-proof round-trip** (secret `"test_message"`, `r = 3`, `a = 2`):
  `Y = hash_to_curve_G1(secret)`, `K = a·G2`, `B_ = r·Y`, `C_ = a·B_`,
  `C = r⁻¹·C_` — all five compressed encodings match the vector byte-for-byte,
  and `e(C, G2) == e(Y, K)`.
- **Batch** (two proofs under `K = 2·G2`): the SHA-256 `challenge` and both
  rejection-sampled weights match the vector — `weight_1` is accepted at
  `ctr = 4`, `weight_2` at `ctr = 0`, exercising the reject-and-resample path —
  and the multi-pairing check returns `true`.

One subtlety the `weight_1` vector pins down: the weight derivation must compare
each candidate hash against `BLS_FR_ORDER` *directly*. `blst_scalar_from_be_bytes`
reduces an out-of-range input modulo the order (and reports success) rather than
rejecting it, so using its boolean as the `< order` test would silently accept a
reduced value at `ctr = 0` instead of resampling to `ctr = 4`.

## Caveats

- **Mint keys are validated once per keyset, not per proof.** A wallet loads a
  keyset's `K`, validates it once (`uncompress` + `in_g2`, ~21 ms MPI) and caches
  it; `batch_pairing_verification` mirrors this (each distinct `K` validated on
  first use). The per-proof received points (`B_`, `C_`, `C`) are validated
  inline every time, since they arrive fresh. (The standalone
  `pairing_verification` row validates its `K` on the call — a cold verify; a
  warm wallet with the keyset already cached saves that ~21 ms.)
- **The verification timings measure the crypto, not proof JSON/CBOR parsing.**
  The bench feeds already-deserialised secrets and the compressed point bytes; a
  real wallet also parses the surrounding token structure.
- `keyed_verification` compares `C` to `a·Y` by compressing both to 48 bytes; a
  mint using native point equality would shave a little off that mint-side op.
- Test secrets are short ASCII; real Cashu secrets are longer (a 64-char hex
  string is recommended) → at most one extra SHA-256 block in
  `expand_message_xmd` → negligible.
- `mul_mont_sparse_256` (256-bit `Fr`) is still software — rare in this workload
  (the `blst_fr` inversion in `step3` plus the batch-weight scalars), a few calls
  per round.
- Single-task on a quiet chip. With Wi-Fi + a UI competing, expect 1.5-2×
  degradation.
- `blst`'s portable C is constant-time but has not been side-channel-audited on
  RV32IMC, and the MPI peripheral path has not been audited at all.

## How to reproduce

```bash
cd esp32c3-bench-blst && cargo run --release
```

Flashes the C3 and streams the timings over UART. The run prints the F_p kernel
microbench, the spec-conformance gate, the MPI-vs-software bit-exact diagnostic,
and then the full Cashu-on-BLS operation sweep.

## Appendix — pure-Rust (`bls12_381`) vs `blst`, on RV32

From the *superseded* `legacy/crypto/` + `legacy/esp32c3-bench/` mock (additive
blinding, a placeholder DST — so **not** an op-for-op match with the table above;
treat as order-of-magnitude only). It's why this project uses `blst`:

| Operation | `bls12_381` 0.8 (pure Rust) | `blst` portable C | gap |
|---|---:|---:|---:|
| `hash_to_g1` | 884 ms | 60.7 ms | 14.6× |
| `g1_scalar_mul` | 3.81 s | 128 ms | 29.7× |
| `pairing` (single) | 6.78 s | 742 ms | 9.1× |
| BLS sig verify | 10.79 s | 1.18 s | 9.2× |
| BDHKE round | 12.33 s | 369 ms | 33.4× |

The win is algorithmic, not assembly — dedicated squaring, lazy reduction in
F_p¹², optimal addition chains, GLV decomposition, and Clang generating better
code from blst's carry-aware C than rustc does from trait-heavy Rust. On top of
that, the MPI-peripheral patch above adds another ~4.5× over portable-C blst.
