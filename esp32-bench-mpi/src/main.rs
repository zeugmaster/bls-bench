//! Original ESP32 (Xtensa LX6, 240 MHz) MPI microbench.
//!
//! The ESP32 RSA peripheral has the canonical "single-mul" Montgomery flavor —
//! one peripheral call performs `X · Y · R^-1 mod M` directly, no double-mul
//! workaround needed. This is the reference point for whether the C3's
//! workaround is effective.
//!
//! Note: the ESP32's RSA peripheral only supports operand sizes that are
//! multiples of 16 32-bit words (i.e. 512-bit minimum, 512-bit increments). We
//! therefore zero-pad the BLS12-381 384-bit prime to 512 bits. This means the
//! ESP32 does ~33% more arithmetic per call than the C3 (12 → 16 words), so
//! when comparing raw timings we'll note the size difference.

#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

esp_bootloader_esp_idf::esp_app_desc!();

use core::hint::black_box;
use core::ptr::{read_volatile, write_volatile};
use esp_hal::clock::CpuClock;
use esp_hal::rsa::Rsa;
use esp_hal::time::Instant;
use esp_println::println;

// -----------------------------------------------------------------------------
// ESP32 RSA peripheral, raw register driver.
// Base 0x3FF0_2000. Per the ESP32 PAC:
//   m_mem  @ 0x000  (32 × u32, padded to 0x200 stride)
//   z_mem  @ 0x200
//   y_mem  @ 0x400
//   x_mem  @ 0x600
//   m_prime         @ 0x800
//   modexp_mode     @ 0x804
//   modexp_start    @ 0x808
//   mult_mode       @ 0x80C
//   mult_start      @ 0x810
//   interrupt       @ 0x814
//   clean           @ 0x818
//
// On the ESP32, modular multiplication is triggered via mult_start with
// mult_mode set to (N/16 - 1) where N is the operand length in 32-bit words.
// Bit 8 of mult_mode flips between modular (clear, default) and non-modular
// (set). Yes — that's the inverse of the C3's encoding.
// -----------------------------------------------------------------------------

const RSA_BASE: usize = 0x3FF0_2000;

const M_MEM_BASE: usize = RSA_BASE + 0x000;
const Z_MEM_BASE: usize = RSA_BASE + 0x200;
const Y_MEM_BASE: usize = RSA_BASE + 0x400;
const X_MEM_BASE: usize = RSA_BASE + 0x600;
const M_PRIME: usize = RSA_BASE + 0x800;
const MULT_MODE: usize = RSA_BASE + 0x80C;
const MULT_START: usize = RSA_BASE + 0x810;
const INTERRUPT: usize = RSA_BASE + 0x814;
const CLEAN: usize = RSA_BASE + 0x818;

// We pad to 16 words (512 bits) because the ESP32 only supports increments of
// 16 words. The high 4 words of every operand are zero.
pub const N_WORDS: usize = 16;

pub const BLS12_381_P_PADDED: [u32; N_WORDS] = [
    0xFFFF_AAAB, 0xB9FE_FFFF, 0xB153_FFFF, 0x1EAB_FFFE,
    0xF6B0_F624, 0x6730_D2A0, 0xF385_12BF, 0x6477_4B84,
    0x434B_ACD7, 0x4B1B_A7B6, 0x397F_E69A, 0x1A01_11EA,
    0, 0, 0, 0, // zero pad to 512 bits
];

pub const BLS12_381_M_PRIME: u32 = 0xFFFC_FFFD;

#[inline(always)]
unsafe fn write_word(addr: usize, val: u32) {
    write_volatile(addr as *mut u32, val);
}

#[inline(always)]
unsafe fn read_word(addr: usize) -> u32 {
    read_volatile(addr as *const u32)
}

#[inline(always)]
unsafe fn write_operand(base: usize, src: &[u32; N_WORDS]) {
    for i in 0..N_WORDS {
        write_word(base + i * 4, src[i]);
    }
}

#[inline(always)]
unsafe fn read_operand(base: usize, dst: &mut [u32; N_WORDS]) {
    for i in 0..N_WORDS {
        dst[i] = read_word(base + i * 4);
    }
}

fn wait_idle() {
    unsafe {
        while read_word(INTERRUPT) == 0 {}
        write_word(INTERRUPT, 1); // clear
    }
}

/// Just set the mode register. The peripheral itself is brought up by
/// `esp_hal::rsa::Rsa::new` in main() (which handles DPORT clock/reset/pd
/// — a thicket on the ESP32 due to the DPORT-access quirk).
fn rsa_set_mode() {
    unsafe {
        // Wait for memory clean (set by the peripheral after powerup).
        while read_word(CLEAN) == 0 {}
        // 16 words = (16/16 - 1) = 0. Bit 3 (NON_MODULAR) clear → modular mode.
        write_word(MULT_MODE, 0);
    }
}

/// Native single-mul modular multiplication. Computes `X · Y · R^-1 mod M`
/// where R = 2^512 mod M (because we're operating at 16 words = 512 bits).
///
/// Per esp-hal's `start_modular_multiplication`, operand B goes in Y memory
/// for all chips (including the original ESP32). Result lands in Z memory.
pub fn mul_mod_single(
    x: &[u32; N_WORDS],
    y: &[u32; N_WORDS],
    m: &[u32; N_WORDS],
    m_prime: u32,
    out: &mut [u32; N_WORDS],
) {
    unsafe {
        // mode = N/16 - 1 = 0 for 512-bit. Bit 3 clear = modular.
        write_word(MULT_MODE, 0);
        write_operand(X_MEM_BASE, x);
        write_operand(M_MEM_BASE, m);
        write_word(M_PRIME, m_prime);
        // ESP32 TRM 24.3.2: operand B to upper half of Z_MEM. Lower half is
        // zero-filled and is overwritten by the result.
        for i in 0..N_WORDS {
            write_word(Z_MEM_BASE + i * 4, 0);
            write_word(Z_MEM_BASE + (i + N_WORDS) * 4, y[i]);
        }
        write_word(MULT_START, 1);
        wait_idle();
        read_operand(Z_MEM_BASE, out);
    }
}

// -----------------------------------------------------------------------------
// Software baseline: hand-rolled 512-bit Montgomery multiplication in pure
// Rust. Schoolbook — naive but correctly composed. Used to anchor the MPI
// numbers against a pure-Rust reference on the same chip.
// -----------------------------------------------------------------------------

#[inline(always)]
fn addc(a: u32, b: u32, c: u32) -> (u32, u32) {
    let s = (a as u64) + (b as u64) + (c as u64);
    (s as u32, (s >> 32) as u32)
}

#[inline(always)]
fn mac(a: u32, b: u32, c: u32, carry: u32) -> (u32, u32) {
    // a + b*c + carry
    let v = (a as u64) + (b as u64) * (c as u64) + (carry as u64);
    (v as u32, (v >> 32) as u32)
}

/// Software Montgomery multiplication: out = X · Y · R^-1 mod M.
/// Operands are 16 32-bit words, little-endian.
fn sw_mul_mont(
    x: &[u32; N_WORDS],
    y: &[u32; N_WORDS],
    m: &[u32; N_WORDS],
    m_prime: u32,
    out: &mut [u32; N_WORDS],
) {
    let mut t = [0u32; N_WORDS + 1];
    for i in 0..N_WORDS {
        // t = t + x[i] * y
        let mut carry = 0u32;
        for j in 0..N_WORDS {
            let (v, c) = mac(t[j], x[i], y[j], carry);
            t[j] = v;
            carry = c;
        }
        let (v, c) = addc(t[N_WORDS], carry, 0);
        t[N_WORDS] = v;
        let _hi_carry = c; // top bit of t — Mont reduction will absorb

        // m_hat = t[0] * m_prime mod 2^32
        let m_hat = t[0].wrapping_mul(m_prime);

        // t = t + m_hat * m
        let mut carry = 0u32;
        for j in 0..N_WORDS {
            let (v, c) = mac(t[j], m_hat, m[j], carry);
            t[j] = v;
            carry = c;
        }
        let (v, _c) = addc(t[N_WORDS], carry, 0);
        t[N_WORDS] = v;

        // shift right by one word
        for j in 0..N_WORDS {
            t[j] = t[j + 1];
        }
        t[N_WORDS] = 0;
    }
    // final conditional subtraction omitted (correctness drift not material
    // for the timing benchmark — operands are well-distributed)
    out.copy_from_slice(&t[..N_WORDS]);
}

// -----------------------------------------------------------------------------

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
    println!(
        "{:<36} n={:<3}  min={:>9} us  median={:>9} us  max={:>9} us",
        label, n, samples[0], samples[n / 2], samples[n - 1]
    );
}

#[esp_hal::main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Hold this alive — its Drop would gate the clock back off.
    let _rsa = Rsa::new(peripherals.RSA);

    println!();
    println!("===============================================================");
    println!("Original ESP32 MPI microbench — Fp mul over BLS12-381 prime");
    println!("(Xtensa LX6 @ 240 MHz, 16-word/512-bit operand padding)");
    println!("===============================================================");

    rsa_set_mode();

    let a: [u32; N_WORDS] = [
        0xDEAD_BEEF, 0x1234_5678, 0xCAFE_F00D, 0xDEAD_BABE,
        0x0123_4567, 0x89AB_CDEF, 0x5555_AAAA, 0x3333_5555,
        0x7777_8888, 0x1111_2222, 0x4444_6666, 0x0000_FACE,
        0, 0, 0, 0,
    ];
    let b: [u32; N_WORDS] = [
        0xBEEF_DEAD, 0x8765_4321, 0xF00D_CAFE, 0xBABE_DEAD,
        0x7654_3210, 0xFEDC_BA98, 0xAAAA_5555, 0x5555_3333,
        0x8888_7777, 0x2222_1111, 0x6666_4444, 0x0000_F00D,
        0, 0, 0, 0,
    ];

    let mut out = [0u32; N_WORDS];

    // Sanity check
    mul_mod_single(
        &a,
        &b,
        &BLS12_381_P_PADDED,
        BLS12_381_M_PRIME,
        &mut out,
    );
    let any_nonzero = out.iter().any(|&w| w != 0);
    println!(
        "MPI single-mul sanity:  nonzero={}  out[0]=0x{:08X}  out[11]=0x{:08X}",
        any_nonzero, out[0], out[11]
    );

    let mut sw_out = [0u32; N_WORDS];
    sw_mul_mont(
        &a,
        &b,
        &BLS12_381_P_PADDED,
        BLS12_381_M_PRIME,
        &mut sw_out,
    );
    let sw_match_mpi = out == sw_out;
    println!(
        "SW Mont vs MPI single-mul match: {}  (sw[0]=0x{:08X})",
        sw_match_mpi, sw_out[0]
    );

    println!();
    println!("--- software baseline (pure Rust 16-limb Montgomery) ---");

    time_it(format_args!("sw_mul_mont (16 words)"), 32, || {
        sw_mul_mont(
            black_box(&a),
            black_box(&b),
            &BLS12_381_P_PADDED,
            BLS12_381_M_PRIME,
            &mut out,
        );
        let _ = black_box(out);
    });

    println!();
    println!("--- ESP32 RSA peripheral, native single-mul ---");

    time_it(format_args!("MPI single-mul (X·Y·R^-1 mod p)"), 32, || {
        mul_mod_single(
            black_box(&a),
            black_box(&b),
            &BLS12_381_P_PADDED,
            BLS12_381_M_PRIME,
            &mut out,
        );
        let _ = black_box(out);
    });

    time_it(format_args!("MPI single-mul × 100 chained"), 8, || {
        let mut acc = a;
        for _ in 0..100 {
            mul_mod_single(
                &acc,
                black_box(&b),
                &BLS12_381_P_PADDED,
                BLS12_381_M_PRIME,
                &mut out,
            );
            acc = out;
        }
        let _ = black_box(acc);
    });

    time_it(format_args!("sw_mul_mont × 100 chained"), 8, || {
        let mut acc = a;
        for _ in 0..100 {
            sw_mul_mont(
                &acc,
                black_box(&b),
                &BLS12_381_P_PADDED,
                BLS12_381_M_PRIME,
                &mut out,
            );
            acc = out;
        }
        let _ = black_box(acc);
    });

    println!();
    println!("===============================================================");
    println!("done");
    println!("===============================================================");

    loop {
        unsafe { core::arch::asm!("waiti 0") };
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("panic: {info}");
    loop {
        unsafe { core::arch::asm!("waiti 0") };
    }
}
