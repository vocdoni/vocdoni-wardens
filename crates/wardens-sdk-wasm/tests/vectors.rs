//! The conformance vectors regenerate identically and equal the committed files (SDK spec §11).
//! `UPDATE_VECTORS=1` rewrites them.
#[path = "../examples/vectors/generate.rs"]
mod generate;

use std::path::PathBuf;

fn committed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/wardens-sdk-js/test/fixtures/vectors")
}

#[test]
fn vectors_regenerate_identically_and_match_the_committed_files() {
    let first = generate::generate().unwrap();
    assert_eq!(
        first,
        generate::generate().unwrap(),
        "two regenerations differ"
    );
    let dir = committed();
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in &first {
            std::fs::write(dir.join(name), text).unwrap();
        }
    }
    for (name, text) in &first {
        let on_disk = std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        assert!(
            on_disk == *text,
            "{name} is stale: run with UPDATE_VECTORS=1"
        );
    }
    let files = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(files, first.len(), "unexpected files in {}", dir.display());
}
