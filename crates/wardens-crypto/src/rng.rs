//! The OS CSPRNG used by the SDK, wardens and simulator. Tests and vector generation use
//! seeded RNGs instead (D4).
use rand::rngs::SysRng;
use rand_core::UnwrapErr;

/// OS CSPRNG as an infallible `CryptoRng` (panics only if the OS RNG fails).
pub fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}
