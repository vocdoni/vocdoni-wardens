//! Writes the conformance vectors. Usage: `cargo run --release -p wardens-sdk-wasm --example
//! vectors [out-dir]` (default `packages/wardens-sdk-js/test/fixtures/vectors`).
mod generate;

use std::path::PathBuf;

fn main() -> Result<(), String> {
    let out = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../packages/wardens-sdk-js/test/fixtures/vectors")
        });
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    for (name, text) in generate::generate()? {
        std::fs::write(out.join(&name), text).map_err(|e| e.to_string())?;
        println!("{}", out.join(name).display());
    }
    Ok(())
}
