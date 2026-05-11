# legacy/ — superseded

These crates predate [cashubtc/nutshell PR #999][pr] as a reference. They mock
an **additive**-blinding BDHKE on BLS12-381:

```
wallet:  Y = H(x)
         B' = Y + r·G          ← additive
mint:    C' = a · B'
wallet:  C  = C' − r·K          ← needs the mint key K = a·G1 to unblind
mint:    verify a·Y == C
```

…plus a separate BLS-signature-style verify path with a G2 key (`pk = a·G2`).

That's **not** what PR #999 ended up doing. PR #999 uses **multiplicative**
blinding (`B' = r·Y`, `C = r⁻¹·C' = a·Y`, verify `e(C, G2) == e(Y, K2)` with
`K2 = a·G2` on G2 only — 96-byte keyset keys). The additive scheme here would
need the mint key published on **both** G1 (for the `− r·K` unblind) and G2
(for the pairing check) = **144-byte** keyset keys. It also hashes with a
placeholder DST and uses the pure-Rust `bls12_381` (zkcrypto) backend rather
than `blst`.

**Kept only for the historical pure-Rust-vs-`blst` per-primitive comparison**
(the ~9-40×-per-op gap; see the appendix in `../RESULTS.md`). For
protocol-accurate numbers use `../esp32c3-bench-blst/` — that's the bench that
ports PR #999 faithfully.

[pr]: https://github.com/cashubtc/nutshell/pull/999

- `crypto/` — the additive-blinding BDHKE mock (`no_std`, zkcrypto backend),
  shared by the two benches below.
- `esp32c3-bench/` — runs the mock on ESP32-C3 (`cargo run --release`).
- `host-bench/` — criterion host baseline for the mock (`cargo bench -p host-bench`).
