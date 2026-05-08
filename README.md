# bls-bench

Feasibility benchmark for **Cashu-on-BLS** on an embedded RISC-V wallet.
Times the BLS12-381 primitives that a hypothetical BLS-paradigm port of the
Cashu ecash protocol (today: secp256k1 BDHKE + Schnorr) would need, and runs
them on an ESP32-C3 to see if any of them is too slow for an interactive
wallet UX.

The headline finding: **with `blst`'s portable C path it's viable** — pairing
verification 742 ms, full BDHKE round 369 ms on RV32IMC @ 160 MHz.
With the pure-Rust `bls12_381` crate it's not — same operations are 9-40×
slower. See [`RESULTS.md`](RESULTS.md) for the full numbers and wallet-flow
projections.

## Layout

```
bls-bench/
├── crypto/             no_std lib of mocked Cashu-on-BLS primitives over zkcrypto/bls12_381
├── host-bench/         criterion baseline for the host (Mac / Linux)
├── esp32c3-bench/      no_std firmware: zkcrypto pure-Rust backend on ESP32-C3
└── esp32c3-bench-blst/ no_std firmware: blst (portable C) backend on ESP32-C3,
                        shape-matched to the nutshell fork's Cashu-on-BLS scheme
                        (multiplicative blinding, G2 mint key, batch pairing verify)
```

`crypto/` is shared between `host-bench/` and `esp32c3-bench/`. The blst
firmware is standalone and uses `blst`'s FFI directly — when you swap in
hand-written RV32 asm, it goes inside `blst`'s C build, not in this Rust code.

## Two backends, same workload

| backend | crate | what it exercises |
|---|---|---|
| pure-Rust | `bls12_381 = 0.8` (zkcrypto, constant-time) | additive-blinding mock + Schnorr & pairing-form DLEQ |
| blst portable C | `blst = 0.3` with `features = ["portable", "no-threads"]` | nutshell-fork-shape: multiplicative blinding, `e(C, G2) == e(Y, K2)` verify, batched random-linear-combination pairing verify |

`blst` cross-compiles its C with Apple Clang via the `cc` crate; see
[`esp32c3-bench-blst/.cargo/config.toml`](esp32c3-bench-blst/.cargo/config.toml).
Because `target_arch ∉ {x86_64, aarch64}`, blst's build defines
`__BLST_NO_ASM__` and routes through portable C with 32-bit limbs — there is
no asm path on RV32 today.

## Running

```bash
# Host criterion baseline
cargo bench -p host-bench

# ESP32-C3, pure-Rust backend (board connected, espflash installed)
cd esp32c3-bench && cargo run --release

# ESP32-C3, blst backend (also needs clang on PATH)
cd esp32c3-bench-blst && cargo run --release
```

Both firmware crates set their cargo runner to `espflash flash --monitor`,
so timings stream back over UART after flashing.

## Hardware

- ESP32-C3 rev v0.4 @ 160 MHz, RISC-V RV32IMC, 400 KB SRAM, 4 MB flash
- Connected to the host over USB serial

## Caveats

- **No RV32 asm exists for blst yet.** All numbers are portable C, which is
  already the right choice over the pure-Rust crate. A hand-written
  `mul_mont_384` / `sqr_mont_384` for RV32IMC would likely add another
  2-3× across all pairing-bound ops.
- Single-task measurements on a quiet chip; with Wi-Fi and a UI competing,
  expect 1.5-2× degradation.
- This is a **benchmark of primitives**, not a Cashu implementation. The
  scheme shapes (BDHKE flavor, key placement, DLEQ) are mocked to match
  realistic protocol choices; see `crypto/src/lib.rs` and the doc comment
  at the top of `esp32c3-bench-blst/src/main.rs`.

## License

MIT — see [`LICENSE`](LICENSE).
