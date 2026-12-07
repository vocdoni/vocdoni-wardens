//! Deterministic offline fixtures: a complete finished election built in memory from protocol
//! objects (ceremony, two batches with certificates, reports, set, partials, result), plus a
//! minimal fake hub for the HTTP-facing tests.
#![allow(dead_code)]
use std::collections::BTreeSet;
use std::sync::OnceLock;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::{Fp, KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next, package_digests,
};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, WardenElectionKey};
use wardens_protocol::package::{
    BallotEnvelope, PackageLayout, build_package, open_share, parse_package, pkg_digest,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, PARAMS_VERSION, TrustedWardens, census_root, compute_election_id,
    voter_id, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, ElectionResult, ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage,
    PartialResult, accumulate, select_counted, tally_partials,
};
use wardens_protocol::wire::{ExclusionsResponse, ResultResponse};
use wardens_sdk::ElectionData;

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

pub const NU: u8 = 3;
pub const THETA: u8 = 2;
pub const NF: u8 = 2;
pub const MAX_VALUE: u64 = 10;

fn warden_key_bytes() -> &'static Vec<Vec<u8>> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut r = rng(0xFEED);
        (0..5)
            .map(|_| WardenSigningKey::generate(&mut r).to_bytes().to_vec())
            .collect()
    })
}

pub fn warden_sk(i: usize) -> WardenSigningKey {
    WardenSigningKey::from_bytes(&warden_key_bytes()[i]).unwrap()
}

/// Wardens 0..5 are trusted; the committee of the fixture is 0..NU.
pub fn trusted_all() -> TrustedWardens {
    TrustedWardens::from_public_keys((0..5).map(|i| warden_sk(i).public_key())).unwrap()
}

pub fn voter_sk(i: usize) -> UserSigningKey {
    UserSigningKey::from_seed(&[0x10 + i as u8; 32])
}

pub struct Election {
    pub organizer: UserSigningKey,
    pub voters: Vec<UserSigningKey>,
    pub wardens: Vec<WardenSigningKey>,
    pub seeds: Vec<KemSeed>,
    pub trusted: TrustedWardens,
    pub params: ElectionParams,
    pub key_set: ElectionKeySet,
    pub verified: VerifiedKeySet,
    /// Batch packages, one vec per batch.
    pub batch_packages: Vec<Vec<Vec<u8>>>,
    pub data: ElectionData,
    pub expected_tally: Vec<u64>,
}

static ELECTION: OnceLock<Election> = OnceLock::new();

/// Built once per test binary (SLH-DSA signing is slow); tests clone and tamper.
pub fn election() -> &'static Election {
    ELECTION.get_or_init(build_election)
}

fn flip_ct(params: &ElectionParams, package: &mut [u8], index: u8) {
    let range = PackageLayout::new(params).ct_range(index).unwrap();
    package[range.start] ^= 1;
}

fn build_election() -> Election {
    let mut r = rng(7);
    let organizer = UserSigningKey::generate(&mut r);
    let voters: Vec<UserSigningKey> = (0..4).map(voter_sk).collect();
    let mut census: Vec<CensusEntry> = voters
        .iter()
        .map(|v| CensusEntry::unit(voter_id(v.public_key().as_bytes())))
        .collect();
    census.sort_unstable();
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let nonce = [0x42u8; 32];
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &nonce),
        organizer_nonce: nonce,
        nu: NU,
        theta: THETA,
        quorum_q: 2,
        num_fields: NF,
        max_value: MAX_VALUE,
        start: 1_000,
        end: 2_000,
        flags: 0,
        organizer_pk,
        census_root: census_root(&census).unwrap(),
        census_size: census.len() as u32,
        ballot_rules: [0x52; 32],
        committee: (0..usize::from(NU))
            .map(|i| warden_id(&warden_sk(i).public_key()))
            .collect(),
    };
    let wardens: Vec<WardenSigningKey> = (0..usize::from(NU)).map(warden_sk).collect();
    let seeds: Vec<KemSeed> = (0..NU).map(|_| KemSeed::generate(&mut r)).collect();
    let keys = (0..NU)
        .map(|i| {
            WardenElectionKey::create(
                &params,
                i + 1,
                &seeds[usize::from(i)],
                &wardens[usize::from(i)],
                &mut r,
            )
            .unwrap()
        })
        .collect();
    let key_set = ElectionKeySet {
        params: params.clone(),
        keys,
    };
    let trusted = trusted_all();
    let verified = key_set.verify(&trusted, None).unwrap();

    // Batch 0: voters 0, 1, 2 (voter 2's ct toward warden 3 is corrupted -> excluded).
    // Batch 1: voter 1 re-votes (its final package), voter 3 votes.
    let votes: [[u64; 2]; 5] = [[1, 2], [3, 4], [5, 6], [7, 8], [9, 10]];
    let plan: [Vec<(usize, usize, bool)>; 2] = [
        vec![(0, 0, false), (1, 1, false), (2, 2, true)],
        vec![(1, 3, false), (3, 4, false)],
    ];
    let mut batch_packages = Vec::new();
    for batch in &plan {
        let mut pkgs = Vec::new();
        for &(v, vote, corrupt) in batch {
            let vid = voter_id(voters[v].public_key().as_bytes());
            let mut p = build_package(&verified, &vid, &votes[vote], &mut r).unwrap();
            if corrupt {
                flip_ct(&params, &mut p, 3);
            }
            pkgs.push(p);
        }
        batch_packages.push(pkgs);
    }
    let mut log = Vec::new();
    let mut head = verified.genesis;
    for (n, pkgs) in batch_packages.iter().enumerate() {
        let n = n as u32;
        let d_b = batch_digest(&params.election_id, &package_digests(pkgs));
        let k = pkgs.len() as u32;
        // Acks from wardens 1 and 2 (q = 2) in batch 0, from all three in batch 1.
        let signers: Vec<u8> = if n == 0 { vec![1, 2] } else { vec![1, 2, 3] };
        let acks = signers
            .iter()
            .map(|&i| {
                CustodyAck::create(
                    params.election_id,
                    n,
                    head,
                    d_b,
                    k,
                    i,
                    &wardens[usize::from(i) - 1],
                    &mut r,
                )
                .unwrap()
            })
            .collect();
        let log_head = log_head_next(&head, n, &d_b);
        log.push(LogEntryInfo {
            batch_no: n,
            prev_head: head,
            d_b,
            k,
            cert: CustodyCertificate {
                election_id: params.election_id,
                batch_no: n,
                prev_head: head,
                d_b,
                k,
                acks,
            },
            log_head,
        });
        head = log_head;
    }
    let manifest = FinalManifest {
        election_id: params.election_id,
        batch_count: log.len() as u32,
        manifest_head: head,
    };

    // Wardens open every package; warden 3 reports the corrupted one.
    let dks: Vec<KemDecapsKey> = seeds.iter().map(KemDecapsKey::from_seed).collect();
    let mut reports = Vec::new();
    for i in 1..=NU {
        let mut bad = Vec::new();
        for pkgs in &batch_packages {
            for p in pkgs {
                let pkg = parse_package(&params, p).unwrap();
                if open_share(&params, i, &dks[usize::from(i) - 1], &pkg).is_err() {
                    bad.push(pkg_digest(p));
                }
            }
        }
        reports.push(
            ExclusionReport::create(
                params.election_id,
                i,
                head,
                bad,
                &wardens[usize::from(i) - 1],
                &mut r,
            )
            .unwrap(),
        );
    }
    let set = ExclusionSet::from_reports(params.election_id, head, &reports);
    assert_eq!(set.excluded.len(), 1);

    let mut logged = Vec::new();
    for (b, pkgs) in batch_packages.iter().enumerate() {
        for (pos, p) in pkgs.iter().enumerate() {
            let pkg = parse_package(&params, p).unwrap();
            logged.push(LoggedPackage {
                batch_no: b as u32,
                position: pos as u32,
                voter_id: pkg.voter_id,
                digest: pkg_digest(p),
            });
        }
    }
    let counted = select_counted(&logged, &set.as_set());
    // Final packages: voter0 [1,2], voter1 [7,8]... see plan: voter1 re-votes votes[3] = [7,8];
    // voter 2 excluded; voter 3 [9,10].
    let expected_tally = vec![1 + 7 + 9, 2 + 8 + 10];
    let mut partials = Vec::new();
    for i in 1..=NU {
        let mut sums = vec![Fp::ZERO; usize::from(NF)];
        for lp in &counted {
            let bytes = batch_packages[lp.batch_no as usize][lp.position as usize].clone();
            let pkg = parse_package(&params, &bytes).unwrap();
            let shares = open_share(&params, i, &dks[usize::from(i) - 1], &pkg).unwrap();
            accumulate(&mut sums, &shares);
        }
        partials.push(
            PartialResult::create(
                params.election_id,
                i,
                head,
                set.exclusion_digest,
                &sums,
                &wardens[usize::from(i) - 1],
                &mut r,
            )
            .unwrap(),
        );
    }
    let outcome = tally_partials(&params, &partials).unwrap();
    assert_eq!(outcome.tally, expected_tally);
    let result = ResultResponse {
        state: ElectionState::Finished,
        result: Some(ElectionResult {
            election_id: params.election_id,
            tally: outcome.tally,
            consistency: outcome.consistency,
        }),
        partials,
        abstains: Vec::<Abstain>::new(),
    };
    let mut sr = rng(99);
    let batches = batch_packages
        .iter()
        .map(|pkgs| {
            pkgs.iter()
                .map(|p| signed_by_its_voter(&voters, p, &mut sr))
                .collect()
        })
        .collect();
    let data = ElectionData {
        key_set: key_set.clone(),
        census,
        log,
        batches,
        manifest,
        exclusions: ExclusionsResponse {
            frozen_reports: reports,
            late_reports: Vec::new(),
            set: Some(set),
        },
        result,
    };
    Election {
        organizer,
        voters,
        wardens,
        seeds,
        trusted,
        params,
        key_set,
        verified,
        batch_packages,
        data,
        expected_tally,
    }
}

pub fn envelopes(e: &Election, batch: usize) -> Vec<BallotEnvelope> {
    e.data.batches[batch].clone()
}

/// `package` signed by the voter its header names.
fn signed_by_its_voter(
    voters: &[UserSigningKey],
    package: &[u8],
    r: &mut rand::rngs::ChaCha20Rng,
) -> BallotEnvelope {
    let v = voters
        .iter()
        .find(|v| voter_id(v.public_key().as_bytes()).as_slice() == &package[33..65])
        .expect("a census voter");
    BallotEnvelope::sign(package.to_vec(), v, r).unwrap()
}

pub fn distinct(xs: &[[u8; 32]]) -> bool {
    xs.iter().collect::<BTreeSet<_>>().len() == xs.len()
}

// ------------------------------------------------------------------ fake hub

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// `(method, path) -> (status, body)`; handler may use shared state through closures.
pub type Handler = Arc<dyn Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + Sync>;

/// Minimal HTTP/1.1 server (one request per connection). Returns its base URL.
pub async fn serve(handler: Handler) -> String {
    serve_with(handler, None).await
}

/// `serve`, adding `Retry-After: <secs>` to every 503 when `retry_after` is set.
pub async fn serve_with(handler: Handler, retry_after: Option<u64>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let (head_end, content_len) = loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (pos + 4, cl);
                    }
                };
                while buf.len() < head_end + content_len {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut it = head.split_whitespace();
                let method = it.next().unwrap_or("").to_string();
                let path = it.next().unwrap_or("").to_string();
                let (status, body) = h(&method, &path, &buf[head_end..head_end + content_len]);
                let extra = match retry_after {
                    Some(secs) if status == 503 => format!("retry-after: {secs}\r\n"),
                    _ => String::new(),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

/// Static routes: `"GET /path" -> (status, body)`; unknown routes answer 404 with a plain body.
pub fn static_routes(routes: HashMap<String, (u16, Vec<u8>)>) -> Handler {
    let routes = Arc::new(Mutex::new(routes));
    Arc::new(move |m, p, _| {
        routes
            .lock()
            .unwrap()
            .get(&format!("{m} {p}"))
            .cloned()
            .unwrap_or((404, b"not found".to_vec()))
    })
}
