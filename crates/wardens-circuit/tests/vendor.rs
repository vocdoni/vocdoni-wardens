//! The vendored p3-goldilocks and p3-batch-stark equal upstream 0.8.0 except for their recorded
//! diffs (`scripts/check-vendor.sh`).

#[test]
fn vendored_crates_match_upstream() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/check-vendor.sh");
    let out = std::process::Command::new("bash")
        .arg(script)
        .output()
        .expect("run check-vendor.sh");
    assert!(
        out.status.success(),
        "check-vendor.sh failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
