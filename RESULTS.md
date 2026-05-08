# Results & wallet impact

## TL;DR

Two backends benchmarked on ESP32-C3 @ 160 MHz:

- **`zkcrypto/bls12_381`** (pure-Rust, constant-time): pairing = 6.78 s, BLS sig verify = 10.79 s, BDHKE round = 12.33 s. Sluggish for wallet UX.
- **`blst` portable C** (Supranational, no platform asm): pairing = **742 ms**, BLS sig verify = **1.18 s**, BDHKE round = **369 ms**. Order-of-magnitude faster across the board. **Crosses the line into "interactive wallet UX" territory.**

| backend | bls_verify | bdhke_full_round | 10-token swap | receive 1 P2PK token |
|---|---:|---:|---:|---:|
| pure-Rust | 10.79 s | 12.33 s | ~2 min | ~11 s |
| blst (portable C) | 1.18 s | 0.37 s | ~4 s | ~1.2 s |

**Verdict:** Cashu-on-BLS is **viable on ESP32-C3** if the wallet uses `blst` rather than the pure-Rust crate. The 9-10× speedup on pairing-bound ops is the difference between "fail" and "pass" for receive-time P2PK verification. Without `blst`, pairing ops are too slow to be in a wallet hot path.

The win is mostly *algorithmic* (lazy reduction, optimal addition chains, dedicated squaring, GLV decomposition) — `blst`'s hand-tuned x86/aarch64 assembly is **not** in play here, since RV32IMC has no asm path in `blst` and falls back to portable C. A future hand-written RV32 asm port would likely add another 2-3× on top.

## Setup

- **Host:** Mac (Apple Silicon), `cargo bench` via criterion (kept for context only)
- **Board:** ESP32-C3 rev v0.4 @ 160 MHz, RISC-V RV32IMC, 400 KB SRAM
- **Backend A:** `bls12_381 = 0.8` (zkcrypto, pure-Rust, constant-time)
- **Backend B:** `blst = 0.3` (Supranational, C library) with `default-features = false, features = ["portable", "no-threads"]`. Built with Apple Clang via `cc` crate, target `--target=riscv32-unknown-none-elf -march=rv32imc -mabi=ilp32`. The build defines `__BLST_NO_ASM__` automatically (because target_arch ∉ {x86_64, aarch64}), so all field/group ops route through the portable C path with 32-bit limbs.
- **Profile:** release, `lto = "fat"`, `opt-level = 3`, `codegen-units = 1`, `-O3` for the C side.
- **Same DST, same iteration counts, same operations** in both binaries — only the crypto backend changes.

## Numbers — both backends, same hardware

| Operation | pure-Rust (`bls12_381` 0.8) | `blst` portable C | speedup |
|---|---:|---:|---:|
| `hash_to_g1` | 884 ms | **60.7 ms** | 14.6× |
| `g1_scalar_mul` | 3.81 s | **128 ms** | 29.7× |
| `g1_add` | 8.30 ms | **0.68 ms** | 12.2× |
| `g2_scalar_mul` | 3.17 s | **324 ms** | 9.8× |
| **`pairing_single`** | 6.78 s | **742 ms** | **9.1×** |
| `bdhke_blind` | 4.71 s | **151 ms** | 31.2× |
| `bdhke_sign` | 3.81 s | **128 ms** | 29.7× |
| `bdhke_unblind` | 3.82 s | **89.5 ms** | 42.7× |
| `bdhke_verify_mint` | 4.71 s | **190 ms** | 24.8× |
| `bdhke_full_round` | 12.33 s | **369 ms** | 33.4× |
| `bls_sign` | 4.70 s | **150 ms** | 31.4× |
| **`bls_verify`** | 10.79 s | **1.18 s** | **9.2×** |
| `dleq_verify_schnorr` | 17.47 s | **444 ms** | 39.4× |
| `dleq_verify_pairing` | 15.20 s | **1.49 s** | 10.2× |

### Why the speedup is so large

Going in I'd estimated the algorithmic win (no asm, just better C) at 2-3×. The actual measured win is 9-40× depending on the operation. Reasons:

- **Optimized squaring.** `bls12_381` (zkcrypto) uses `square = mul` for `Fp`/`Fp2`/`Fp6`/`Fp12`, which costs ~1.5× a multiplication. `blst` has dedicated squaring throughout the field tower, ~33% saving on every squaring (and squarings dominate exponentiation paths).
- **Lazy reduction in F_p^12.** `blst`'s Miller-loop line evaluation defers Montgomery reduction across several muls; pure-Rust reduces after every multiplication.
- **Optimal addition chains** for inversion (mod p) and final-exponentiation (in cyclotomic subgroup). Hand-derived shortest chains are typically 2× faster than naive square-and-multiply.
- **Less constant-time overhead.** zkcrypto routes everything through the `subtle` crate's `CtOption`/`Choice` machinery, which is defensible but generates extra arithmetic at every step. blst is also constant-time but uses lower-overhead C idioms.
- **GLV / GLS decomposition** for scalar multiplication. blst splits 256-bit scalars into two ~128-bit halves and uses the curve endomorphism — roughly halves the work. zkcrypto only does this for G2.
- **The compiler bias.** Clang generates better code from `blst`'s carry-aware C than rustc generates from the same algorithm written in trait-heavy Rust.

So the "blst-class asm" benefit on x86/aarch64 (≈ 50× over pure-Rust) is split: ~10× from the portable-C *algorithmic* layer, ~5× from the platform asm on top. On RV32 we get the first half for free; the second half would need a hand-written RV32 asm port that doesn't exist today.

### Memory and code size

| | pure-Rust | blst |
|---|---:|---:|
| binary (release, stripped) | 565 KB | 329 KB |
| peak heap during `bls_verify` | ~50 KB | ~1 KB (no Vec allocations on the FFI path) |

`blst` is also smaller and uses less heap because its API works on caller-owned stack buffers — no `Vec<G2Prepared>` like the zkcrypto path needs.

## Wallet impact, by flow — the picture changes

Same Cashu wallet flows as before, now with both backends side-by-side. Cashu uses powers-of-2 denominations; a typical wallet operation covers 5-15 tokens.

### Mint / swap / send (pairing-free path)

Per-token cost = `bdhke_full_round`:

| Tokens | pure-Rust BDHKE | blst BDHKE | + Schnorr DLEQ verify (blst) |
|---:|---:|---:|---:|
| 1 | 12.3 s | **0.37 s** | ~0.81 s |
| 4 | 49 s | **1.5 s** | ~3.3 s |
| 10 | 2 m 4 s | **3.7 s** | ~8.1 s |
| 25 | 5 m 9 s | **9.2 s** | ~20.3 s |

The blst column is genuinely interactive. A "send 100 sats" operation is ~1-3 s of wallet CPU even with DLEQ verification on every token.

### Receive a locked (P2PK) token — pairing-bound

| P2PK proofs | pure-Rust verify | blst verify |
|---:|---:|---:|
| 1 | ~10.8 s | **~1.2 s** |
| 4 | ~43 s | **~4.7 s** |
| 10 | ~1 m 48 s | **~11.8 s** |

A single P2PK proof goes from "fail" (10 s, past UX threshold) to "pass" (1.2 s, perceptible but acceptable). 10-of-N multisig batched-verify still ~1.2 s thanks to aggregate-verify's flat cost in N.

### Pairing-form DLEQ — viable now

Per-token DLEQ verification:

| | pure-Rust | blst |
|---|---:|---:|
| Schnorr-style (4 G1 muls + hash) | 17.5 s | **444 ms** |
| Pairing-style (2 pairings) | 15.2 s | **1.49 s** |

With pure-Rust, the "wisdom inversion" was real: pairing-form DLEQ was *faster* than Schnorr because G1 muls were so expensive. With blst, the conventional wisdom restores: Schnorr-style at 444 ms beats pairing-style at 1.49 s. **Recommendation: prefer Schnorr-style DLEQ** (it ports unchanged from the existing secp256k1 NUT-12 construction).

### "Send 100 sats" reference, end-to-end

100 sat split into ~4 binary-power tokens (e.g., 64 + 32 + 4):

| Sub-step | Pure-Rust | blst |
|---|---:|---:|
| Build outputs (hash + blind) × 4 | 19 s | 0.6 s |
| Unblind × 4 | 16 s | 0.4 s |
| Verify Schnorr-DLEQ × 4 | 70 s | 1.8 s |
| **Total wallet CPU (with DLEQ)** | **105 s** | **~2.8 s** |
| **Total wallet CPU (no DLEQ)** | **35 s** | **~1.0 s** |

For a "send 1000 sats" (~7 tokens): pure-Rust ~3 minutes total, blst ~5 seconds.

## Recommendations (updated)

1. **Use `blst`.** The pure-Rust `bls12_381` crate is too slow on this hardware for any pairing-bound operation. `blst`'s portable C path — no asm needed — is 9-40× faster everywhere and is buildable today with vanilla Apple Clang as the cross-compiler. No new ports needed.
2. **Prefer Schnorr-style DLEQ** when using `blst`. The earlier "pairing-DLEQ is faster on this MCU" finding only held for the pure-Rust crate. With blst, Schnorr-style at 444 ms beats pairing-style at 1.49 s.
3. **Wallet-side P2PK verification is fine** with `blst` (~1.2 s/proof). Mint-side is still preferable for batching, but it's no longer required to make the wallet usable.
4. **Memory / code size: not a constraint.** `blst` binary is 329 KB; we use ~96 KB heap with most of that idle (peak heap during `bls_verify` is ~1 KB since blst works on stack buffers).

## Verdict

Original question was *is any BLS operation too computationally intense for ESP32-C3?*

- **With `bls12_381` (pure-Rust):** yes, pairing-using ops (10-17 s) are past the interactive threshold.
- **With `blst` (portable C, no platform asm):** no, all operations land in the 60 ms - 1.5 s range. **Cashu-on-BLS is a perfectly viable embedded wallet protocol on ESP32-C3 if `blst` is the backend.**

Picking `blst` over `bls12_381` is a one-line `Cargo.toml` change and ~30 lines of cargo `[env]` config to point `cc` at clang. There is no engineering reason to ship pure-Rust BLS on this hardware.

## Caveats

- **`blst`'s portable C is still constant-time**, but it has not been audited specifically against side-channel attacks on RV32IMC microarchitectures. The zkcrypto crate is also constant-time but has been more directly scrutinized in the Rust ecosystem.
- **Cross-compiling C from Rust** brings a tooling dependency (clang or a riscv-gcc cross-compiler must be present). For projects that prefer pure-Rust supply chains, this is friction. The trade-off is 10× perf.
- **Concurrent workloads not measured.** Numbers are single-task on a quiet chip. With Wi-Fi, TLS, and a UI competing, expect 1.5-2× degradation.
- **No actual asm benefit measured.** This bench specifically isolates the algorithmic-wins layer of `blst` (the C path). A hand-written RV32 asm port of `blst`'s hot paths would likely cut another 2-3× off the timings — pairings to ~250 ms, BLS verify to ~400 ms — but no such port exists. If somebody wrote one (months of specialist work), pairing-bound Cashu ops would be in the same UX class as today's secp256k1 ops.

## How to reproduce

```bash
# pure-Rust bench
cd esp32c3-bench && cargo run --release

# blst bench (requires clang on PATH; the .cargo/config.toml points cc at it)
cd esp32c3-bench-blst && cargo run --release
```

Both stream the same operations and timings via `espflash flash --monitor`.
