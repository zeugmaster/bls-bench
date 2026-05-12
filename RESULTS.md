# Results — Cashu-on-BLS on ESP32-C3, MPI-accelerated

All numbers below are from **`esp32c3-bench-blst/`** — the bench that ports
[cashubtc/nutshell PR #999][pr] faithfully: multiplicative blinding
(`B' = r·Y`, `C = r⁻¹·C' = a·Y`), mint pubkey `K2 = a·G2` on G2 only
(96-byte keyset keys), RFC 9380 SSWU hash-to-G1 with DST
`CASHU_BLS12_381_G1_XMD:SHA-256_SSWU_RO_`, wallet-side `e(C, G2) == e(Y, K2)`,
batch verify via random linear combinations grouped by unique keyset, DLEQ
removed. Backend: `blst` 0.3.16, vendored + patched, portable C on RV32IMC,
with the Montgomery multiply/square offloaded to the chip's RSA/MPI peripheral.

The `legacy/crypto/` + `legacy/esp32c3-bench/` + `legacy/host-bench/` crates are a *superseded*
mock that used additive blinding and the pure-Rust `bls12_381` backend — see
the bottom of this file for the (still-interesting) pure-Rust-vs-`blst` gap,
and `legacy/crypto/src/lib.rs` for why those are no longer the reference.

[pr]: https://github.com/cashubtc/nutshell/pull/999

## TL;DR

- **blst portable C on the bare RV32:** `bdhke_full_round` 421 ms,
  `pairing_verification` 1.21 s, batch-verifying a 10-proof token ≈ 3.7 s.
  Interactive-ish but slow.
- **Routing blst's Montgomery mul/sqr through the C3's RSA/MPI peripheral**
  (a vendored `no_asm.h` patch — `mul_mont_n`, `mul_mont_nonred_n`,
  `sqr_mont_382x` all call the hardware): **~4-5× across the board**.
  `bdhke_full_round` **71.5 ms**, `pairing_verification` **278 ms**, a
  10-proof token **≈ 0.8-1.1 s** — under today's secp256k1+DLEQ wallet
  (~1.5 s for 10 proofs), on the same chip, no coprocessor.
- Correctness gate green throughout (`keyed_verification` / `pairing_verification`
  round-trip the issued proof), and an in-bench diagnostic confirms the MPI
  `mul_mont` is bit-exact vs blst's software version.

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
- Each line below: 3-32 timed reps after one warm-up; min / median / max in µs.

## ESP32-C3 — Cashu-on-BLS operations, three states

State 1 = portable-C blst (no MPI). State 2 = MPI for `mul_mont_n` only.
State 3 = MPI for everything in the Fp/Fp²/Fp⁶/Fp¹² tower (`mul_mont_n` +
`mul_mont_nonred_n` + `sqr_mont_382x` rewritten to reduced-input form).
"speedup" is State 3 vs State 1.

| Operation | portable C | MPI (`mul_mont_n`) | **MPI (all)** | speedup |
|---|---:|---:|---:|---:|
| `step1_alice` (blind, `B' = r·Y`) | 195 ms | 47.8 ms | **32.8 ms** | 5.9× |
| `step2_bob` (mint sign, `C' = a·B'`) | 132 ms | 18.5 ms | **18.5 ms** | 7.1× |
| `step3_alice` (unblind, `C = r⁻¹·C'`) | 93 ms | 19.8 ms | **20.0 ms** | 4.6× |
| `keyed_verification` (`C == a·Y`) | 199 ms | 51.0 ms | **36.0 ms** | 5.5× |
| `bdhke_full_round` (step1+step2+step3) | 421 ms | 86.5 ms | **71.5 ms** | 5.9× |
| `pairing_verification` (1 proof) | 1205 ms | 292.6 ms | **278.7 ms** | 4.3× |
| `batch_verify_same_key`  N=1 | 1471 ms | 333 ms | **319 ms** | 4.6× |
| ⋯ N=2 | 1722 ms | 402 ms | **373 ms** | 4.6× |
| ⋯ N=4 | 2223 ms | 539 ms | **481 ms** | 4.6× |
| ⋯ N=8 | 3226 ms | 815 ms | **697 ms** | 4.6× |
| ⋯ N=16 | 5231 ms | 1367 ms | **1128 ms** | 4.6× |
| ⋯ N=32 | 9241 ms | 2470 ms | **1991 ms** | 4.6× |
| `batch_verify_distinct`  N=1 | 1471 ms | 333 ms | **319 ms** | 4.6× |
| ⋯ N=2 | 2096 ms | 482 ms | **453 ms** | 4.6× |
| ⋯ N=4 | 3348 ms | 779 ms | **721 ms** | 4.6× |
| ⋯ N=8 | 5851 ms | 1372 ms | **1257 ms** | 4.7× |
| ⋯ N=16 | 10858 ms | 2560 ms | **2328 ms** | 4.7× |

`step2_bob` and `step3_alice` don't move between State 2 and State 3 — they're
pure G1 scalar multiplications, already all `mul_mont_n`. The State-3 wins land
where `hash_to_g1` (Fp square roots via `sqr_n_mul_mont_383`) and `final_exp`
(Fp¹² cyclotomic squaring via `sqr_mont_382x`) are: `step1_alice` −31%,
`keyed_verification` −29%, and the batch per-proof slope dropped 69 → 54 ms.

### Primitives (measured directly)

| Primitive | portable C blst | **MPI (all)** | pure-Rust `bls12_381` |
|---|---:|---:|---:|
| `hash_to_g1` — RFC 9380 SSWU, `expand_message_xmd<SHA-256>`, Cashu DST | 60.7 ms | **13.4 ms** | 884 ms |
| `g1_scalar_mul` — one mul of an arbitrary G1 point | 128 ms | **18.5 ms** | 3.81 s |

(`hash_to_g1` does: `expand_message_xmd` → two Fp elements → SSWU map each →
add → clear cofactor. `step1_alice` ≈ `hash_to_g1` + one `g1_scalar_mul`:
13.4 + 18.5 ≈ 32 ms, matching the 32.8 ms measured. The pure-Rust column is the
legacy `bls12_381` mock — different DST, treat as order-of-magnitude.)

### F_p Montgomery multiply — the kernel

| | portable C blst | MPI peripheral |
|---|---:|---:|
| one `blst_fp_mul` (single call, incl. operand I/O) | 44 µs | 7-8 µs |
| `blst_fp_mul` ×100 chained (per-call, steady state) | 43.4 µs | 6.3 µs |

**≈ 6.9× per Montgomery multiplication.** Of the 6.3 µs MPI per-call cost,
roughly 1.5 µs is the actual peripheral multiply and ~5 µs is the operand RAM
I/O — which is why the integration caches the modulus / `n0` / zero exponent
resident in the peripheral and skips re-writing operand A on `t = t·x` chains.

## Linear models & wallet-flow projections (State 3)

- same-keyset batch verify: **≈ 265 ms + 54 ms·N**
- distinct-keyset batch verify: **≈ 185 ms + 134 ms·N**
  (the ~134 ms/proof ≈ 54 ms per-proof work + ~80 ms for the extra RHS Miller
  loop the new keyset introduces)

For a **10-proof token** (Cashu denominations are powers of two, so a token's
proof count = popcount of the amount):

| Scenario | portable C | MPI (all) |
|---|---:|---:|
| all proofs under one keyset (typical) | 3.72 s | **≈ 805 ms** |
| every proof a distinct keyset (worst case) | 7.15 s | **≈ 1.53 s** |
| realistic mix (3-4 unique keysets) | ~4 s | **≈ 1.0-1.1 s** |

For comparison, today's secp256k1 wallet with NUT-12 DLEQ verification handles a
10-proof token in roughly 1.5 s on the same chip — so **MPI-accelerated
Cashu-on-BLS is at parity or faster**, with no extra hardware.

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

A pre-existing bug in the bench's BDHKE was also fixed along the way: scalars
were handed to `blst_p1_mult` / `blst_p2_mult` in *big-endian*, but those take
*little-endian*, so `step1` used a byte-reversed `r` and `step3` a byte-reversed
`r⁻¹` — `reverse(r⁻¹)·reverse(r) ≠ 1`, the blinding never cancelled, and
verification silently failed. Fixed (`scalar_to_be` → `scalar_to_le`) and a
correctness gate added so it can't regress quietly again.

[forum]: https://www.esp32.com/viewtopic.php?t=23830

## Caveats

- **The verification timings measure the crypto functions, not the
  proof-deserialization around them.** PR #999's `pairing_verification` /
  `batch_pairing_verification` take already-parsed `PublicKey` objects, so the
  bench matches the functions exactly — but a wallet verifying a *received*
  token first `uncompress`es each proof's 48-byte G1 `C` (≈ 1 Fp square root,
  ~3 ms with MPI). For a 10-proof token that's ≈ +30 ms on the ~800 ms total
  → the bench under-counts the end-to-end cost by ~4%. (Keyset `K2`s are
  uncompressed once at keyset load and cached.)
- **PR #999 has no subgroup-membership checks** on received points
  (`BlsPublicKey(bytes.fromhex(...))` just `uncompress`es). A hardened version
  would add `blst_p1_in_g1(C)` / `blst_p2_in_g2(K2)` (≈ +1 endomorphism check
  per point) to defend against subgroup-confusion attacks on the pairing.
  Not modelled here either.
- `keyed_verification` compares points by compressing both to 48 bytes; the PR
  uses native point equality — a slight *over*-estimate of that mint-side op.
- Test secrets are short ASCII; real Cashu secrets are longer JSON-ish strings
  → at most one extra SHA-256 block in `expand_message_xmd` → negligible.
- `mul_mont_sparse_256` (256-bit Fr) is still software — rare in this workload
  (`blst_fr` conversions in `step3`'s inversion path), a few calls per round.
- Single-task on a quiet chip. With Wi-Fi + a UI competing, expect 1.5-2×
  degradation.
- `blst`'s portable C is constant-time but has not been side-channel-audited on
  RV32IMC, and the MPI peripheral path has not been audited at all.

## How to reproduce

```bash
cd esp32c3-bench-blst && cargo run --release
```

Flashes the C3 and streams the timings over UART. The run prints the F_p kernel
microbench, the correctness gate, the MPI-vs-software bit-exact diagnostic, and
then the full Cashu-on-BLS operation sweep.

## Appendix — pure-Rust (`bls12_381`) vs `blst`, on RV32

From the *superseded* `legacy/crypto/` + `legacy/esp32c3-bench/` mock (additive blinding, a
placeholder DST — so **not** an op-for-op match with the table above; treat as
order-of-magnitude only). It's why this project uses `blst`:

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
that, the MPI-peripheral patch above adds another ~4-5× over portable-C blst.
