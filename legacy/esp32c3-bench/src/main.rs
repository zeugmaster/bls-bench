//! SUPERSEDED — runs the additive-blinding mock from the `crypto` crate, which
//! does NOT match the NUT-00 BLS12-381 (v3) spec (the spec uses multiplicative
//! blinding; see `crypto/src/lib.rs` for the full note). Kept only for the
//! historical pure-Rust-vs-`blst` comparison. The current, NUT-00-v3-accurate
//! bench is the `esp32c3-bench-blst` crate.
//!
//! BLS-on-Cashu primitive benchmark for ESP32-C3 (pure-Rust zkcrypto backend).
//!
//! Boots, sets the CPU to its max clock (160 MHz), allocates a heap (BLS
//! pairings need a few hundred bytes of `Vec` scratch), then runs each
//! primitive N times and prints median/min/max in microseconds.
//!
//! Output is over the default USB-Serial-JTAG UART; `cargo run --release`
//! will flash and stream it back via espflash's monitor.

#![no_std]
#![no_main]

extern crate alloc;

esp_bootloader_esp_idf::esp_app_desc!();

use bls12_381::{G1Projective, G2Projective, Scalar};
use bls_cashu_crypto::*;
use core::hint::black_box;
use esp_hal::clock::CpuClock;
use esp_hal::time::Instant;
use esp_println::println;

// ----------------------------------------------------------------------
// Heap setup. BLS12-381 pairings allocate a small amount of scratch space
// (G2Prepared owns a Vec; multi_miller_loop sometimes asks for zero-size
// vectors). 32 KiB is generous; peak use is under 8 KiB.
//
// We wrap `linked_list_allocator` directly because esp-alloc 0.8's global
// allocator panics on zero-size requests, which bls12_381 triggers.
//
// Heap sizing: each `G2Prepared` owns a Vec<(Fp2, Fp2, Fp2)> of 68
// entries × ~288 B = ~20 KB. `bls_verify` constructs two of these, so we
// need ≥ 48 KB live at peak. Pad generously to absorb fragmentation.
// ----------------------------------------------------------------------
const HEAP_SIZE: usize = 96 * 1024;

#[global_allocator]
static ALLOCATOR: ZeroTolerantAllocator = ZeroTolerantAllocator {
    inner: critical_section::Mutex::new(
        core::cell::RefCell::new(linked_list_allocator::Heap::empty()),
    ),
};

struct ZeroTolerantAllocator {
    inner: critical_section::Mutex<core::cell::RefCell<linked_list_allocator::Heap>>,
}

unsafe impl core::alloc::GlobalAlloc for ZeroTolerantAllocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        // Round up to at least 1 byte so we never hand out a "dangling"
        // pointer that callers might not handle. Slightly wasteful for
        // zero-sized requests, but those are rare and tiny.
        let real_layout = if layout.size() == 0 {
            core::alloc::Layout::from_size_align_unchecked(1, layout.align())
        } else {
            layout
        };
        critical_section::with(|cs| {
            self.inner
                .borrow_ref_mut(cs)
                .allocate_first_fit(real_layout)
                .ok()
                .map_or(core::ptr::null_mut(), |p| p.as_ptr())
        })
    }

    unsafe fn alloc_zeroed(&self, layout: core::alloc::Layout) -> *mut u8 {
        // Default impl falls through to alloc + memset, but make this
        // explicit so the trait doesn't optimize into a different path.
        let ptr = self.alloc(layout);
        if !ptr.is_null() && layout.size() > 0 {
            core::ptr::write_bytes(ptr, 0, layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        let real_layout = if layout.size() == 0 {
            core::alloc::Layout::from_size_align_unchecked(1, layout.align())
        } else {
            layout
        };
        critical_section::with(|cs| {
            if let Some(nn) = core::ptr::NonNull::new(ptr) {
                self.inner.borrow_ref_mut(cs).deallocate(nn, real_layout);
            }
        })
    }
}

fn init_heap() {
    use core::mem::MaybeUninit;
    static mut HEAP: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
    // Safety: called exactly once at boot.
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

// ----------------------------------------------------------------------
// Tiny timer helper. esp-hal's `Instant::now()` wraps the system timer,
// which on the C3 ticks at 16 MHz (62.5 ns / tick). That's plenty of
// resolution for ms-scale ops, fine for ~10us ops, marginal below.
// ----------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct TimingResult {
    iters: u32,
    min_us: u64,
    median_us: u64,
    max_us: u64,
    mean_us: u64,
}

fn time_it<F>(label: &str, iters: u32, mut f: F) -> TimingResult
where
    F: FnMut(),
{
    // Single warmup to populate any caches; running 3 was costing too much
    // for the slow ops (a single warmup is plenty for deterministic-time
    // BLS code).
    f();

    // Collect per-iteration timings into a fixed-size array. We cap at 32
    // because the larger pairing ops can take >1s each — we don't want a
    // single bench function to dominate the runtime.
    const CAP: usize = 32;
    let n = (iters as usize).min(CAP);
    let mut samples = [0u64; CAP];

    for i in 0..n {
        let t0 = Instant::now();
        f();
        let dt = Instant::now() - t0;
        samples[i] = dt.as_micros();
    }

    // Sort in place for median.
    samples[..n].sort_unstable();
    let min = samples[0];
    let max = samples[n - 1];
    let median = samples[n / 2];
    let sum: u64 = samples[..n].iter().sum();
    let mean = sum / n as u64;

    let res = TimingResult {
        iters: n as u32,
        min_us: min,
        median_us: median,
        max_us: max,
        mean_us: mean,
    };

    println!(
        "{:<32} n={:<3}  min={:>8} us  median={:>8} us  max={:>8} us",
        label, res.iters, res.min_us, res.median_us, res.max_us
    );
    res
}

fn det_scalar(seed: u64) -> Scalar {
    let mut wide = [0u8; 64];
    wide[..8].copy_from_slice(&seed.to_le_bytes());
    wide[63] = 0xab;
    Scalar::from_bytes_wide(&wide)
}

#[esp_hal::main]
fn main() -> ! {
    let _peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    init_heap();

    println!();
    println!("===============================================================");
    println!("bls-bench: Cashu-on-BLS12-381 primitives, ESP32-C3 @ 160 MHz");
    println!("===============================================================");

    // Pre-built inputs we can reuse across iterations. We print between
    // each step so a hang/panic during setup is locatable.
    println!("setup: scalars");
    let secret: &[u8] = b"00112233445566778899aabbccddeeff";
    let r = det_scalar(101);
    let k = det_scalar(202);

    println!("setup: K = k*G1");
    let mint_pk_g1 = G1Projective::generator() * k;

    println!("setup: blind/sign/unblind");
    let (b_blinded, _) = blind_message(secret, r);
    let c_blinded = sign_message(&k, &b_blinded);
    let unblinded = unblind_message(&c_blinded, &r, &mint_pk_g1);

    println!("setup: BLS sk/pk/sig");
    let sk = det_scalar(303);
    let pk_g2 = bls_pubkey(&sk);
    let msg: &[u8] = b"some signed message";
    let sig = bls_sign(&sk, msg);

    println!("setup: DLEQ inputs");
    let nonce = det_scalar(404);
    let a = G1Projective::generator() * k;
    let k_g2 = G2Projective::generator() * k;
    let (e_dleq, s_dleq) = dleq_prove_schnorr_style(&k, &nonce, &b_blinded, &c_blinded);

    println!("setup: done");

    println!();
    println!("--- low-level primitives ---");

    time_it("hash_to_g1", 5, || {
        let _ = black_box(hash_to_g1(black_box(secret)));
    });

    {
        let p = G1Projective::generator() * det_scalar(7);
        time_it("g1_scalar_mul", 5, || {
            let _ = black_box(black_box(&p) * black_box(&k));
        });
    }

    {
        let p = G1Projective::generator() * det_scalar(7);
        let q = G1Projective::generator() * det_scalar(9);
        time_it("g1_add", 16, || {
            let _ = black_box(black_box(&p) + black_box(&q));
        });
    }

    {
        let p = G2Projective::generator() * det_scalar(7);
        time_it("g2_scalar_mul", 3, || {
            let _ = black_box(black_box(&p) * black_box(&k));
        });
    }

    {
        let g1a = (G1Projective::generator() * det_scalar(11)).into();
        let g2a = (G2Projective::generator() * det_scalar(13)).into();
        time_it("pairing_single", 3, || {
            let _ = black_box(bls12_381::pairing(black_box(&g1a), black_box(&g2a)));
        });
    }

    println!();
    println!("--- BDHKE-on-BLS (mint flow): pairing-free ---");

    time_it("bdhke_blind", 5, || {
        let _ = black_box(blind_message(black_box(secret), black_box(r)));
    });

    time_it("bdhke_sign", 5, || {
        let _ = black_box(sign_message(black_box(&k), black_box(&b_blinded)));
    });

    time_it("bdhke_unblind", 5, || {
        let _ = black_box(unblind_message(
            black_box(&c_blinded),
            black_box(&r),
            black_box(&mint_pk_g1),
        ));
    });

    time_it("bdhke_verify_mint", 5, || {
        let _ = black_box(verify_message(
            black_box(&k),
            black_box(&unblinded),
            black_box(secret),
        ));
    });

    time_it("bdhke_full_round", 3, || {
        let (b_, r_) = blind_message(black_box(secret), black_box(r));
        let c_ = sign_message(black_box(&k), &b_);
        let _c = unblind_message(&c_, &r_, black_box(&mint_pk_g1));
    });

    println!();
    println!("--- BLS signatures: pairing-using ---");

    time_it("bls_sign", 5, || {
        let _ = black_box(bls_sign(black_box(&sk), black_box(msg)));
    });

    time_it("bls_verify", 3, || {
        let _ = black_box(bls_verify(black_box(&pk_g2), black_box(msg), black_box(&sig)));
    });

    println!();
    println!("--- DLEQ verify (NUT-12 analog), two shapes ---");

    time_it("dleq_verify_schnorr", 3, || {
        let _ = black_box(dleq_verify_schnorr_style(
            black_box(&a),
            black_box(&b_blinded),
            black_box(&c_blinded),
            black_box(&e_dleq),
            black_box(&s_dleq),
        ));
    });

    time_it("dleq_verify_pairing", 3, || {
        let _ = black_box(dleq_verify_pairing(
            black_box(&k_g2),
            black_box(&b_blinded),
            black_box(&c_blinded),
        ));
    });

    println!();
    println!("===============================================================");
    println!("done");
    println!("===============================================================");

    loop {
        // Park.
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

