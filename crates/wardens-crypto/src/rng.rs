//! The OS CSPRNG used by the SDK, wardens and simulator. Tests and vector generation use
//! seeded RNGs instead (D4).
use rand::rngs::SysRng;
use rand_core::{Rng, UnwrapErr};

/// OS CSPRNG as an infallible `CryptoRng` (panics only if the OS RNG fails).
pub fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// `N` fresh bytes from the OS CSPRNG (panics only if the OS RNG fails).
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    os_rng().fill_bytes(&mut out);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn random_bytes_are_fresh() {
        let (a, b) = (super::random_bytes::<32>(), super::random_bytes::<32>());
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
