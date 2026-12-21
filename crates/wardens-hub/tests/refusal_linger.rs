//! A body refused before it is read still reaches the client as the refusal, not a reset (a
//! reverse proxy reports a reset as 502).
mod common;

use std::time::Duration;

use common::*;
use wardens_protocol::wire::{
    ApiError, ErrorCode, MAX_BODY_BYTES, PROTOCOL_VERSION, decode, routes,
};

/// POSTs `len` bytes of body, declared by `Content-Length`, and only then reads the response,
/// as a proxy that forwards the whole body does: the status and body, or the transport error a
/// reset gives.
async fn upload(
    addr: std::net::SocketAddr,
    path: &str,
    len: usize,
) -> Result<(u16, Vec<u8>), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = stream.into_split();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nwardens-protocol: {PROTOCOL_VERSION}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    );
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await?;
        let chunk = vec![0u8; 64 * 1024];
        let mut left = len;
        while left > 0 {
            let n = left.min(chunk.len());
            wr.write_all(&chunk[..n]).await?;
            left -= n;
        }
        Ok::<_, std::io::Error>(wr)
    });
    // A write refused by a reset is the failure itself.
    let sent = tokio::time::timeout(Duration::from_secs(30), writer).await;
    match sent {
        Ok(Ok(Ok(_wr))) => {}
        Ok(Ok(Err(e))) => return Err(format!("write: {e}")),
        _ => return Err("upload did not finish".into()),
    }
    let mut resp = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(30), rd.read_to_end(&mut resp)).await;
    match read {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(format!("read: {e}")),
        Err(_) => return Err("timed out".into()),
    }
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no HTTP response")?
        + 4;
    let head = String::from_utf8_lossy(&resp[..split]).to_ascii_lowercase();
    let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    let mut body = resp[split..].to_vec();
    if let Some(cl) = head.lines().find_map(|l| l.strip_prefix("content-length:")) {
        body.truncate(cl.trim().parse().unwrap());
    }
    Ok((status, body))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_8_mb_body_refused_unread_still_gets_the_refusal() {
    let c = Cluster::start("linger_refusal", 3, |_| {}).await;
    let mut org = Org::new(41, &ElectionSpec::new(3, 2, 2, 1, 3));
    c.ready(&mut org).await;
    let _: wardens_protocol::wire::CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let cases = [
        (org.eid(), 409, ErrorCode::NotOpen),
        ([0x5Au8; 32], 404, ErrorCode::NotFound),
    ];
    for round in 0..20 {
        for (eid, status, code) in &cases {
            let r = upload(c.addr(), &routes::batches(eid), 8 << 20).await;
            let (s, b) = r.unwrap_or_else(|e| panic!("round {round}: {e}"));
            assert_eq!(
                (s, decode::<ApiError>(&b).unwrap().code),
                (*status, *code),
                "round {round}"
            );
        }
    }
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declared_length_over_the_limit_is_413_at_once() {
    let c = Cluster::start("linger_413", 3, |_| {}).await;
    let mut org = Org::new(42, &ElectionSpec::new(3, 2, 2, 1, 3));
    c.ready(&mut org).await;
    // Only the head is sent: the refusal comes without the body, which is not drained.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(c.addr()).await.unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: x\r\nwardens-protocol: {PROTOCOL_VERSION}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        routes::batches(&org.eid()),
        MAX_BODY_BYTES + 1
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut buf = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf))
        .await
        .expect("413 before any body")
        .unwrap();
    assert_eq!(&buf[9..12], b"413");
    c.kill().await;
}
