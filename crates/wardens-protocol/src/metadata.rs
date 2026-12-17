//! The parts of an election description (SPEC.md "Election metadata") that the hub and the SDK
//! share: its size cap, the nonce that binds it to the election id and the plain-text rule.
use wardens_crypto::{Digest, h};

use crate::tags::hash as ht;

/// Largest description document, in bytes.
pub const MAX_METADATA_BYTES: usize = 32 * 1024;
/// Longest election title, in Unicode scalar values; the hub's `title` uses the same cap.
pub const MAX_TITLE_CHARS: usize = 120;

/// `organizer_nonce = H("election-metadata", document bytes)`: the election id hashes the nonce,
/// so the id fixes the bytes.
pub fn metadata_nonce(doc: &[u8]) -> Digest {
    h(ht::ELECTION_METADATA, &[doc])
}

/// Length of `s` in Unicode scalar values, or `None` if it holds a C0 or C1 control (line feed
/// allowed with `allow_newline`) or a bidi embedding, override or isolate.
pub fn plain_text_len(s: &str, allow_newline: bool) -> Option<usize> {
    let mut n = 0usize;
    for c in s.chars() {
        let bidi = matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        if bidi || (c.is_control() && !(allow_newline && c == '\n')) {
            return None;
        }
        n += 1;
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_refuses_controls_and_bidi() {
        assert_eq!(plain_text_len("Año 2027", false), Some(8));
        assert_eq!(plain_text_len("a\nb", true), Some(3));
        for bad in [
            "a\nb",
            "a\tb",
            "a\u{0}",
            "a\u{7f}",
            "a\u{85}",
            "a\u{9f}",
            "\u{202E}x",
            "\u{2067}x",
        ] {
            assert_eq!(plain_text_len(bad, false), None, "{bad:?}");
        }
        assert_eq!(plain_text_len("a\rb", true), None);
        assert_eq!(plain_text_len("\u{202A}", true), None);
    }

    #[test]
    fn nonce_is_the_tagged_hash_of_the_bytes() {
        assert_eq!(metadata_nonce(b"{}"), h("election-metadata", &[b"{}"]));
        assert_ne!(metadata_nonce(b"{}"), metadata_nonce(b"{ }"));
    }
}
