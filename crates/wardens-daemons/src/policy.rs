//! `warden policy`: the report of the ballot policy a warden stored at the key ceremony (SPEC.md
//! "Ballot policy"). Its `ballot rules` line equals the one in the organizer-signed params.

use std::path::Path;

use anyhow::{Context, anyhow};
use wardens_ballot::params::StarkElectionParams;
use wardens_protocol::ElectionId;
use wardens_protocol::params::Eligibility;

/// What `policy` commits to, its ballot rules digest included.
pub fn describe_policy(p: &StarkElectionParams) -> String {
    let w = &p.wardens;
    let eligibility = match &w.eligibility {
        Eligibility::Census { .. } => "census".to_string(),
        Eligibility::Csp { csp_pk, .. } => {
            format!(
                "csp, key blake3 {}",
                blake3::hash(csp_pk.as_bytes()).to_hex()
            )
        }
    };
    format!(
        "election       {}\nballot rules   {}\npolicy digest  {}\norganizer key  blake3 {}\n\
         nu / theta / q {} / {} / {}\neligibility    {}\nvoter cap      {}\n\
         start / end    {} / {}\nlanes          {}\nmode           {:?}\nmax weight     {}\n",
        hex::encode(w.election_id),
        hex::encode(w.ballot_rules),
        hex::encode(p.digest()),
        blake3::hash(&w.organizer_pk).to_hex(),
        w.nu,
        w.theta,
        w.quorum_q,
        eligibility,
        w.voter_cap(),
        w.start,
        w.end,
        w.num_fields,
        p.mode,
        p.max_weight,
    )
}

/// The report of the policy stored in `data_dir` for `election`; an error if there is none.
pub fn describe_stored(data_dir: &Path, election: &ElectionId) -> anyhow::Result<String> {
    let bytes = wardens_node::stored_policy(data_dir, election)
        .with_context(|| format!("reading {}", data_dir.display()))?
        .ok_or_else(|| anyhow!("no policy stored for election {}", hex::encode(election)))?;
    let p = StarkElectionParams::decode(&bytes).map_err(|e| anyhow!("stored policy: {e}"))?;
    Ok(describe_policy(&p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::packing::wardens_shape;
    use wardens_ballot::params::{MAX_POLICY_LEN, ballot_rules};
    use wardens_ballot::testing::fixture;
    use wardens_ballot::validator::PolicyValidator;
    use wardens_circuit::validator::StarkValidator;
    use wardens_crypto::UserSigningKey;
    use wardens_protocol::credential::CspPublicKey;
    use wardens_protocol::validator::BallotValidator;

    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 2,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 6,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: false,
        }
    }

    /// A CSP-mode policy (SPEC.md "Census and CSP modes"): its packing follows `max_voters`, it
    /// fits the policy size cap, it registers, its validator bounds weights, and the operator's
    /// report names the mode, the cap and a hash of the CSP key.
    #[test]
    fn a_csp_policy_registers_and_describes_its_key() {
        let base = fixture(3, 2, mode(), 1, 2, 13).policy.clone();
        let csp_pk = CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[4; 32]).public_key());
        let mut w = base.wardens.clone();
        w.eligibility = Eligibility::Csp {
            csp_pk: csp_pk.clone(),
            max_voters: 1_000_000,
        };
        (w.num_fields, w.max_value) =
            wardens_shape(&base.mode, base.max_weight, 1_000_000).expect("shape");
        w.ballot_rules = ballot_rules(&base.mode, base.max_weight, 1_000_000).expect("rules");
        let p = StarkElectionParams::new(w, base.mode, base.max_weight).expect("policy");
        assert_ne!(p.packing(), base.packing());
        assert!(p.encode().len() <= MAX_POLICY_LEN, "{}", p.encode().len());
        let v = StarkValidator::new();
        PolicyValidator::register(&v, &p).expect("register");
        assert_eq!(v.max_weight(&p.wardens), Some(p.max_weight));
        assert_eq!(v.max_weight(&base.wardens), None);
        let report = describe_policy(&p);
        let key = blake3::hash(csp_pk.as_bytes()).to_hex();
        assert!(
            report.contains(&format!("eligibility    csp, key blake3 {key}")),
            "{report}"
        );
        assert!(report.contains("voter cap      1000000"), "{report}");
    }
}
