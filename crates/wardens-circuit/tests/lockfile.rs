//! Owner rule: no Poseidon anywhere in the dependency graph, the STARK's own hashing included.

#[test]
fn no_poseidon_in_lockfile() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    let lock = std::fs::read_to_string(path).expect("read Cargo.lock");
    let names: Vec<&str> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .map(|n| n.trim_end_matches('"'))
        .collect();
    assert!(names.len() > 10, "Cargo.lock has no packages");
    let hits: Vec<&&str> = names
        .iter()
        .filter(|n| n.to_ascii_lowercase().contains("poseidon"))
        .collect();
    assert!(hits.is_empty(), "Poseidon crates in Cargo.lock: {hits:?}");
}
