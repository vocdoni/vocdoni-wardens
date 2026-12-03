//! D9 session authentication (unit level of AC-E17).
mod common;
use common::*;
use wardens_protocol::session::*;

#[test]
fn session_accepts_registered_warden() {
    let mut r = rng(40);
    let reg = trusted_all();
    let (pk, sig) = answer_challenge(&[1; 32], &warden_sk(3), &mut r).unwrap();
    let id = verify_session(&[1; 32], &pk, &sig, &reg).unwrap();
    assert_eq!(
        id,
        wardens_protocol::params::warden_id(&warden_sk(3).public_key())
    );
}

#[test]
fn session_rejects_wrong_signature_unregistered_and_replay() {
    let mut r = rng(41);
    let reg = wardens_protocol::params::TrustedWardens::from_public_keys(
        (0..4).map(|i| warden_sk(i).public_key()),
    )
    .unwrap();
    let (pk, mut sig) = answer_challenge(&[1; 32], &warden_sk(0), &mut r).unwrap();
    assert_eq!(
        verify_session(&[2; 32], &pk, &sig, &reg),
        Err(SessionError::BadSignature),
        "replayed response"
    );
    sig[5] ^= 1;
    assert_eq!(
        verify_session(&[1; 32], &pk, &sig, &reg),
        Err(SessionError::BadSignature)
    );
    let (pk7, sig7) = answer_challenge(&[1; 32], &warden_sk(7), &mut r).unwrap();
    assert_eq!(
        verify_session(&[1; 32], &pk7, &sig7, &reg),
        Err(SessionError::Unregistered)
    );
    assert_eq!(
        verify_session(&[1; 32], &pk[..31], &sig7, &reg),
        Err(SessionError::BadKey)
    );
}
