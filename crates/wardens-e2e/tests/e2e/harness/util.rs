//! Polling, ballot building, expected tallies, file byte search and raw HTTP helpers.
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use wardens_ballot::testing::{fake_ballot, fake_ballot_corrupt_ct, fake_ballot_off_polynomial};
use wardens_crypto::lattice::Matrix;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;

use super::keys::voter_sk;

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs()
}

/// Polls `f` every 50 ms until it yields `Some`; panics with `what` after `timeout`.
pub async fn wait_until<T, F, Fut>(what: &str, timeout: Duration, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// One ballot to build: voter number and vote vector.
pub type Vote = (u32, Vec<u64>);

/// Builds and signs the ballots with the fake proof (OS CSPRNG), in parallel on the blocking
/// pool, preserving order; every voter weighs 1.
pub async fn build_ballots(keys: &VerifiedKeySet, votes: &[Vote]) -> Vec<BallotEnvelope> {
    build_weighted_ballots(keys, votes, &[]).await
}

/// [`build_ballots`] whose packages bind each voter's census weight from `weights` (1 for a
/// voter not listed).
pub async fn build_weighted_ballots(
    keys: &VerifiedKeySet,
    votes: &[Vote],
    weights: &[(u32, u64)],
) -> Vec<BallotEnvelope> {
    const CHUNK: usize = 25;
    // One cast time for the whole call: ties go to log order (SPEC.md "Ballot order"), so a
    // revote listed after its voter's first ballot counts however the parallel builds finish.
    let at = now_s().clamp(keys.params.start, keys.params.end);
    let weights: std::collections::HashMap<u32, u64> = weights.iter().copied().collect();
    let matrix = Arc::new(matrix_of(keys));
    let mut tasks = Vec::new();
    for chunk in votes.chunks(CHUNK) {
        let (keys, matrix) = (keys.clone(), matrix.clone());
        let chunk: Vec<_> = chunk
            .iter()
            .map(|(n, v)| (*n, v.clone(), weights.get(n).copied().unwrap_or(1)))
            .collect();
        tasks.push(tokio::task::spawn_blocking(move || {
            let mut rng = wardens_crypto::os_rng();
            chunk
                .iter()
                .map(|(n, v, w)| {
                    fake_ballot(&keys, &matrix, &voter_sk(*n), v, *w, at, &mut rng)
                        .expect("build ballot")
                })
                .collect::<Vec<_>>()
        }));
    }
    let mut out = Vec::with_capacity(votes.len());
    for t in tasks {
        out.extend(t.await.expect("ballot task"));
    }
    out
}

fn matrix_of(keys: &VerifiedKeySet) -> Matrix {
    Matrix::for_election(&keys.params.election_id).expect("matrix")
}

/// Voter `voter`'s ballot of weight 1 cast at `at`, built on this thread (an SDK build callback).
pub fn ballot_at(keys: &VerifiedKeySet, voter: u32, votes: &[u64], at: u64) -> BallotEnvelope {
    let mut rng = wardens_crypto::os_rng();
    fake_ballot(
        keys,
        &matrix_of(keys),
        &voter_sk(voter),
        votes,
        1,
        at,
        &mut rng,
    )
    .expect("build ballot")
}

/// Builds one ballot of weight 1 whose package carries `cast_at` instead of the voter's clock:
/// a ballot signed earlier and held back, or one dated outside the window.
pub async fn build_ballot_cast_at(
    keys: &VerifiedKeySet,
    voter: u32,
    votes: Vec<u64>,
    cast_at: u64,
) -> BallotEnvelope {
    let keys = keys.clone();
    tokio::task::spawn_blocking(move || {
        let mut rng = wardens_crypto::os_rng();
        fake_ballot(
            &keys,
            &matrix_of(&keys),
            &voter_sk(voter),
            &votes,
            1,
            cast_at,
            &mut rng,
        )
        .expect("build ballot")
    })
    .await
    .expect("ballot task")
}

/// Builds one ballot whose ciphertext is corrupted toward every committee index in `indices`.
pub async fn build_corrupt_ballot(
    keys: &VerifiedKeySet,
    voter: u32,
    votes: Vec<u64>,
    indices: Vec<u8>,
) -> BallotEnvelope {
    let keys = keys.clone();
    tokio::task::spawn_blocking(move || {
        let at = now_s().clamp(keys.params.start, keys.params.end);
        let mut rng = wardens_crypto::os_rng();
        fake_ballot_corrupt_ct(
            &keys,
            &matrix_of(&keys),
            &voter_sk(voter),
            &votes,
            &indices,
            at,
            &mut rng,
        )
        .expect("build corrupt ballot")
    })
    .await
    .expect("ballot task")
}

/// Builds one ballot whose shares of every warden in `indices` are shifted by one, so they lie
/// on no single polynomial while every commitment still opens; its fake proof stands for an
/// unsound one.
pub async fn build_ballot_off_polynomial(
    keys: &VerifiedKeySet,
    voter: u32,
    votes: Vec<u64>,
    indices: Vec<u8>,
) -> BallotEnvelope {
    let keys = keys.clone();
    tokio::task::spawn_blocking(move || {
        let at = now_s().clamp(keys.params.start, keys.params.end);
        let mut rng = wardens_crypto::os_rng();
        fake_ballot_off_polynomial(
            &keys,
            &matrix_of(&keys),
            &voter_sk(voter),
            &votes,
            &indices,
            at,
            &mut rng,
        )
        .expect("build off-polynomial ballot")
    })
    .await
    .expect("ballot task")
}

/// Sum per field of each voter's last vote (log order), skipping voters in `skip`.
pub fn expected_tally(nf: usize, votes: &[Vote], skip: &[u32]) -> Vec<u64> {
    let mut last = std::collections::BTreeMap::new();
    for (n, v) in votes {
        last.insert(*n, v.clone());
    }
    let mut sum = vec![0u64; nf];
    for (n, v) in last {
        if skip.contains(&n) {
            continue;
        }
        for (s, x) in sum.iter_mut().zip(v) {
            *s += x;
        }
    }
    sum
}

/// Every file under `dir` (recursively) whose bytes contain `needle`.
pub fn files_containing(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = std::fs::read(&p)
                && bytes.windows(needle.len()).any(|w| w == needle)
            {
                hits.push(p);
            }
        }
    }
    hits
}

/// Every file under `dir` (recursively), for reporting what a byte search covered.
pub fn list_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// POSTs `len` body bytes (starting with `first`, then zeros) over a raw socket, with a declared
/// `Content-Length` or chunked framing. Returns `(status, body)`. The server may answer before the
/// whole body is sent; write errors are ignored for that reason.
pub async fn raw_post(
    addr: SocketAddr,
    path: &str,
    first: &[u8],
    len: usize,
    chunked: bool,
) -> (u16, Vec<u8>) {
    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (mut rd, mut wr) = stream.into_split();
    let framing = if chunked {
        "Transfer-Encoding: chunked".to_string()
    } else {
        format!("Content-Length: {len}")
    };
    let (h, v) = (
        wardens_protocol::wire::PROTOCOL_HEADER,
        wardens_protocol::wire::PROTOCOL_VERSION,
    );
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/octet-stream\r\n{h}: {v}\r\n{framing}\r\nConnection: close\r\n\r\n"
    );
    let mut first_chunk = vec![0u8; 1 << 20];
    first_chunk[..first.len()].copy_from_slice(first);
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await?;
        let zeros = vec![0u8; 1 << 20];
        let mut left = len;
        let mut chunk = &first_chunk;
        while left > 0 {
            let n = left.min(chunk.len());
            if chunked {
                wr.write_all(format!("{n:x}\r\n").as_bytes()).await?;
            }
            wr.write_all(&chunk[..n]).await?;
            if chunked {
                wr.write_all(b"\r\n").await?;
            }
            left -= n;
            chunk = &zeros;
        }
        if chunked {
            wr.write_all(b"0\r\n\r\n").await?;
        }
        Ok::<_, std::io::Error>(())
    });
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(60), rd.read_to_end(&mut resp)).await;
    writer.abort();
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("no HTTP response received")
        + 4;
    let head = String::from_utf8_lossy(&resp[..split]).to_ascii_lowercase();
    let status: u16 = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status line");
    let mut body = resp[split..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        body = dechunk(&body);
    }
    (status, body)
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = b.windows(2).position(|w| w == b"\r\n") else {
            return out;
        };
        let n = usize::from_str_radix(String::from_utf8_lossy(&b[..eol]).trim(), 16).unwrap_or(0);
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&b[eol + 2..eol + 2 + n]);
        b = &b[eol + 4 + n..];
    }
}

/// A minimal HTTP server that answers every request with `200` and `body` (postcard). Used to
/// hand the SDK a key set tampered client-side (AC-E18). Returns the base URL.
pub async fn serve_fixed(body: Vec<u8>) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), task)
}

/// How much slower than the machine these timing tests were tuned on this one is (at least 1):
/// four SLH-DSA signatures at once, as one custody round signs, against their 2.85 s there.
/// Debug builds on a small runner sign far slower; every test timing scales with this.
pub fn slowdown() -> f64 {
    static F: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    *F.get_or_init(|| {
        let t = std::time::Instant::now();
        std::thread::scope(|s| {
            for i in 0..4 {
                s.spawn(move || {
                    wardens_protocol::batch::CustodyAck::create(
                        [0; 32],
                        0,
                        [0; 32],
                        [0; 32],
                        1,
                        1,
                        super::keys::warden_sk(i + 1),
                        &mut wardens_crypto::os_rng(),
                    )
                    .unwrap();
                });
            }
        });
        let raw = t.elapsed().as_secs_f64();
        let f = (raw / 2.85).max(1.0);
        eprintln!("timing slowdown: {f:.2} (four signatures in {raw:.2} s)");
        f
    })
}

/// `d` scaled by [`slowdown`].
pub fn sc(d: Duration) -> Duration {
    d.mul_f64(slowdown())
}
