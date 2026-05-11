# bls-bench

Benchmarks the BLS12-381 cryptography that Cashu would need if it migrates
BDHKE from secp256k1 to BLS12-381 — tracking [cashubtc/nutshell PR #999][pr]
(`feat(crypto): migrate BDHKE to BLS12-381 (v3 keysets)`) — running on an
**ESP32-C3**, including a path that offloads the field arithmetic to the chip's
RSA/MPI peripheral.

[pr]: https://github.com/cashubtc/nutshell/pull/999

## The bench that matters: `esp32c3-bench-blst/`

This is the one to look at. It ports PR #999's BLS scheme faithfully (see
`esp32c3-bench-blst/src/main.rs` and the comparison notes below):

- **Multiplicative blinding** — `B' = r·Y`, `C' = a·B'`, `C = r⁻¹·C' = a·Y`.
  No point additions in the BDHKE steps, no `− r·K` unblind.
- **Mint pubkey `K2 = a·G2` on G2 only** — 96-byte keyset keys; no G1 mint
  key. (Additive blinding would need the key on *both* G1 and G2 = 144 bytes —
  that's why the PR went multiplicative.)
- **Hash-to-G1 via RFC 9380 SSWU**, DST `CASHU_BLS12_381_G1_XMD:SHA-256_SSWU_RO_`.
- **Wallet verify** `e(C, G2) == e(Y, K2)`; **batch verify** collapses N proofs
  into `1 + U` Miller loops (U = unique keysets) via random linear combinations.
- **DLEQ removed** — pairings make it redundant.

**Backend:** `blst` 0.3.16, vendored + patched (`esp32c3-bench-blst/vendor/blst/`,
wired via `[patch.crates-io]`). On RV32IMC blst has no asm path, so it falls back
to portable C — and the patch routes blst's Montgomery multiply *and* squaring
(`mul_mont_n`, `mul_mont_nonred_n`, `sqr_mont_382x`) through the C3's RSA/MPI
peripheral via `mpi_mul_mont_n` in `esp32c3-bench-blst/src/mpi.rs`. The bench
prints a correctness gate (`keyed_verification` / `pairing_verification` must
round-trip) and a bit-exact MPI-vs-software `mul_mont` diagnostic.

**Headline numbers** (ESP32-C3 rev v0.4 @ 160 MHz; full table in
[`RESULTS.md`](RESULTS.md)): portable-C blst does `bdhke_full_round` in 421 ms
and `pairing_verification` in 1.21 s; with the MPI peripheral those drop to
**71.5 ms** and **278 ms** — ~4-5× across the board. A 10-proof token verifies
in **~0.8-1.1 s** on the bare chip — under today's secp256k1+DLEQ wallet
(~1.5 s), no coprocessor.

## `esp32-bench-mpi/`

Hardware-characterization microbench for the **original ESP32** (Xtensa LX6 @
240 MHz): times the RSA peripheral's native single-mul mode, for comparison
against the C3's double-mul quirk + the modexp-early-exit workaround. Not a
Cashu-scheme bench. Needs the Xtensa Rust toolchain (`espup install`); build
with `cargo +esp run --release` from that crate.

## ⚠️ Superseded: `legacy/`

The `legacy/crypto/`, `legacy/esp32c3-bench/`, `legacy/host-bench/` crates
predate PR #999 as a reference. They mock an **additive**-blinding BDHKE
(`B' = Y + r·G`, `C = C' − r·K`) — which is **not** what PR #999 does, and would
force the mint key onto both G1 (for the `− r·K` unblind) and G2 (for the
pairing check) = 144-byte keyset keys. They also still hash with a placeholder
DST and use the pure-Rust `bls12_381` (zkcrypto) backend rather than `blst`.

They live under [`legacy/`](legacy/) and are **kept only for the historical
pure-Rust-vs-`blst` per-primitive comparison** (the ~9-40×-per-op gap is
interesting; see `RESULTS.md`). Do not use them for protocol-accurate numbers —
use `esp32c3-bench-blst/` for anything that needs to match PR #999.

## Layout

```
bls-bench/
├── esp32c3-bench-blst/     ← the bench that matters: blst + MPI, matches PR #999
│   ├── src/mpi.rs            MPI peripheral driver + mpi_mul_mont_n
│   └── vendor/blst/          vendored+patched blst 0.3.16
├── esp32-bench-mpi/        ← original-ESP32 (Xtensa) MPI hardware microbench
└── legacy/                 ← ⚠️ SUPERSEDED — additive-blinding mock, not PR #999
    ├── crypto/               additive-blinding BDHKE mock (zkcrypto backend)
    ├── esp32c3-bench/        runs the mock on ESP32-C3
    └── host-bench/           criterion host baseline for the mock
```

## Hardware

ESP32-C3 rev v0.4 @ 160 MHz, RISC-V RV32IMC, 400 KB SRAM, connected over USB
serial. (`esp32-bench-mpi` targets the original ESP32, Xtensa LX6 @ 240 MHz.)

## Running

```bash
# The PR-#999-accurate bench (board connected, espflash installed)
cd esp32c3-bench-blst && cargo run --release

# Original-ESP32 MPI hardware microbench (also needs `espup install`)
cd esp32-bench-mpi && cargo +esp run --release

# Superseded — historical pure-Rust comparison only
cd legacy/esp32c3-bench && cargo run --release
cargo bench -p host-bench
```

## License

MIT — see [`LICENSE`](LICENSE).
