//! The daemons' command lines: offline schema commands and flags kept for compatibility.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use wardens_crypto::WardenSigningKey;

fn workdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("work dir");
    d
}

fn run(bin: &str, args: &[&str], data_dir: &std::path::Path) -> Output {
    Command::new(bin)
        .args(args)
        .arg("--data-dir")
        .arg(data_dir)
        .env("NO_COLOR", "1")
        .output()
        .expect("run")
}

/// AC5: schema 22 (hub) and 17 (warden) do not go back (a schema 18 warden file goes back to
/// 17 only); the file is left as it was.
#[test]
fn both_downgrade_commands_refuse_the_verified_only_schemas() {
    let dir = workdir("downgrade-refused");
    let hub_db = dir.join("hub.db");
    drop(wardens_hub::store::open(&hub_db).expect("hub db"));
    let before = std::fs::read(&hub_db).expect("read");
    let out = run(
        env!("CARGO_BIN_EXE_wardens-hub"),
        &["--downgrade-schema", "21"],
        &dir,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("schema 22 does not go back"), "{err}");
    assert_eq!(std::fs::read(&hub_db).expect("read"), before);

    let w = dir.join("w");
    std::fs::create_dir_all(&w).expect("warden dir");
    let w_db = w.join(wardens_node::DB_FILE);
    drop(wardens_node::store::open(&w_db).expect("warden db"));
    let before = std::fs::read(&w_db).expect("read");
    let out = run(
        env!("CARGO_BIN_EXE_warden"),
        &["downgrade-schema", "16"],
        &w,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("schema 17 does not go back"), "{err}");
    assert_eq!(std::fs::read(&w_db).expect("read"), before);
}

/// `warden policy` names an election without a stored policy and fails.
#[test]
fn warden_policy_fails_without_a_stored_policy() {
    let w = workdir("policy-none");
    drop(wardens_node::store::open(&w.join(wardens_node::DB_FILE)).expect("warden db"));
    let eid = hex::encode([7u8; 32]);
    let out = run(
        env!("CARGO_BIN_EXE_warden"),
        &["policy", "--election", &eid],
        &w,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains(&format!("no policy stored for election {eid}")),
        "{err}"
    );
}

/// `warden run --body-mirror` is repeatable and reaches the warden config in order; a plain
/// `http` mirror off loopback is refused.
#[test]
fn body_mirrors_reach_the_warden_config() {
    use clap::Parser;
    use wardens_daemons::warden::{Cli, Cmd, warden_config};
    let dir = workdir("body-mirror");
    let trusted = dir.join("trusted.txt");
    let pk = WardenSigningKey::from_bytes(&[1; 64]).unwrap().public_key();
    std::fs::write(
        &trusted,
        format!("{} warden-1\n", hex::encode(pk.as_bytes())),
    )
    .unwrap();
    let args = |mirrors: &[&str]| {
        let mut argv = vec!["warden", "run", "--data-dir", "d", "--trusted"];
        argv.push(trusted.to_str().unwrap());
        for m in mirrors {
            argv.extend(["--body-mirror", m]);
        }
        match Cli::try_parse_from(argv).expect("parse").cmd {
            Cmd::Run(a) => a,
            _ => unreachable!(),
        }
    };
    let validator = std::sync::Arc::new(wardens_circuit::validator::StarkValidator::new());
    let a = args(&["https://m1.example/", "http://127.0.0.1:8800/"]);
    let cfg = warden_config(&a, validator.clone()).expect("config");
    let got: Vec<String> = cfg.body_mirrors.iter().map(|u| u.to_string()).collect();
    assert_eq!(got, ["https://m1.example/", "http://127.0.0.1:8800/"]);
    assert!(
        warden_config(&args(&[]), validator.clone())
            .unwrap()
            .body_mirrors
            .is_empty()
    );
    assert!(warden_config(&args(&["http://m1.example/"]), validator).is_err());
}

/// AC18: the replaced queue flags still start the hub, with one warning each.
#[tokio::test]
async fn the_replaced_queue_flags_start_the_hub_with_a_warning_each() {
    let dir = workdir("ingest_flags");
    let registry = dir.join("registry.txt");
    let pk = WardenSigningKey::from_bytes(&[1; 64]).unwrap().public_key();
    std::fs::write(
        &registry,
        format!("{} warden-1\n", hex::encode(pk.as_bytes())),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_wardens-hub"))
        .args(["--listen", "127.0.0.1:0", "--allow-any-organizer"])
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--registry")
        .arg(&registry)
        .args([
            "--max-queued-batches",
            "4",
            "--batch-queue-wait-ms",
            "10",
            "--max-batch-waiters",
            "2",
        ])
        .env("RUST_LOG", "warn,wardens_hub=info,wardens_daemons=info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let lines = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for line in BufReader::new(out).lines() {
            let line = line.unwrap();
            let up = line.contains("wardens-hub running");
            seen.push(line);
            if up {
                break;
            }
        }
        seen
    });
    let seen = tokio::task::spawn_blocking(move || lines.join().unwrap())
        .await
        .unwrap();
    child.kill().unwrap();
    let _ = child.wait();
    assert!(
        seen.iter().any(|l| l.contains("wardens-hub running")),
        "{seen:?}"
    );
    for flag in [
        "--max-queued-batches",
        "--batch-queue-wait-ms",
        "--max-batch-waiters",
    ] {
        let n = seen
            .iter()
            .filter(|l| l.contains(flag) && l.contains("ignored"))
            .count();
        assert_eq!(n, 1, "{flag}: {seen:?}");
    }
}
