//! Randomness.
//!
//! - [`SeededRng`]: a deterministic ChaCha20 DRBG that bridges the crate's
//!   32-byte-seed key-generation API to the FIPS crates' `CryptoRngCore`.
//!   Same seed, same keys, on every backend. Seed hygiene is the caller's job.
//! - Fresh randomness (KEM encapsulation) comes from the caller as any
//!   [`CryptoRngCore`]: a hardware RNG on bare metal, or `OsRng` under `std`.
//!   Tests use a [`SeededRng`] for reproducibility; production code must not
//!   reuse a seed for encapsulation.

use rand_chacha::ChaCha20Rng;
pub use rand_core::CryptoRngCore;
use rand_core::{CryptoRng, Error, RngCore, SeedableRng};

/// The OS RNG, under `std`.
#[cfg(feature = "std")]
pub use rand_core::OsRng;

/// Deterministic generator: same seed, same output.
pub struct SeededRng(ChaCha20Rng);

impl SeededRng {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        SeededRng(ChaCha20Rng::from_seed(*seed))
    }
}

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.0.try_fill_bytes(dest)
    }
}

impl CryptoRng for SeededRng {}
