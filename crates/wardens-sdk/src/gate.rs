//! The organizer's signed invitation request to a mail gate (SPEC.md "Gate"): `election_id ||
//! H("gate-invitations", u32(n) || for each, in request order: var(email) || seed)`, signed
//! under `gate/invitations` with the organizer key.
use rand_core::CryptoRng;
use wardens_crypto::{CryptoError, UserPublicKey, UserSigningKey, h};
use wardens_protocol::ElectionId;
use wardens_protocol::encoding::Writer;
use wardens_protocol::tags::{hash as ht, sig as st};

use crate::flow::Signing;

/// Most invitations in one request, and in one election.
pub const MAX_INVITATIONS: usize = 50;

/// One voter's invitation: the address and the voter key seed its link carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub email: String,
    pub seed: [u8; 32],
}

/// The address as signed: ASCII whitespace trimmed and ASCII lowercased. The gate checks the
/// address rules on the same form.
pub fn signed_email(email: &str) -> String {
    email.trim_ascii().to_ascii_lowercase()
}

/// The signed body of an invitation request, in request order.
pub fn invitations_body(election_id: &ElectionId, invitations: &[Invitation]) -> Vec<u8> {
    let mut w = Writer::with_capacity(4 + invitations.len() * 100);
    w.len_prefix(invitations.len());
    for inv in invitations {
        w.var_bytes(signed_email(&inv.email).as_bytes())
            .raw(&inv.seed);
    }
    let digest = h(ht::GATE_INVITATIONS, &[&w.finish()]);
    [election_id.as_slice(), &digest].concat()
}

pub fn invitations_signing(election_id: &ElectionId, invitations: &[Invitation]) -> Signing {
    Signing {
        tag: st::GATE_INVITATIONS,
        body: invitations_body(election_id, invitations),
    }
}

pub fn sign_invitations<R: CryptoRng + ?Sized>(
    sk: &UserSigningKey,
    election_id: &ElectionId,
    invitations: &[Invitation],
    rng: &mut R,
) -> Result<Vec<u8>, CryptoError> {
    invitations_signing(election_id, invitations).sign(sk, rng)
}

/// `sig` is `organizer_pk`'s signature over these invitations of `election_id`.
pub fn verify_invitations(
    organizer_pk: &[u8],
    election_id: &ElectionId,
    invitations: &[Invitation],
    sig: &[u8],
) -> Result<(), CryptoError> {
    let s = invitations_signing(election_id, invitations);
    UserPublicKey::from_bytes(organizer_pk)?.verify(s.tag, &s.body, sig)
}
