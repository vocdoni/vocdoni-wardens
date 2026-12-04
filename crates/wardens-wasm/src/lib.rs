//! wasm-bindgen entry points of the browser prover. Build with `scripts/wasm-bench.sh`.

use circuit::bench::{BenchShape, run};

/// Proves and verifies a batch of the given shape (`target` or `key=value` pairs, see
/// `BenchShape::parse`) and returns the timings as JSON.
pub fn benchmark_json(shape: &str, now: &dyn Fn() -> f64) -> Result<String, String> {
    let shape = BenchShape::parse(shape)?;
    let r = run(&shape, now).map_err(|e| e.to_string())?;
    let tables: Vec<String> = r.tables.iter().map(|(w, h)| format!("[{w},{h}]")).collect();
    Ok(format!(
        "{{\"cells\":{},\"tables\":[{}],\"trace_ms\":{:.1},\"setup_ms\":{:.1},\"prove_ms\":{:.1},\
         \"verify_ms\":{:.1},\"proof_bytes\":{}}}",
        r.cells,
        tables.join(","),
        r.trace_ms,
        r.setup_ms,
        r.prove_ms,
        r.verify_ms,
        r.proof_bytes
    ))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn prove_benchmark(shape: &str) -> Result<String, wasm_bindgen::JsError> {
    benchmark_json(shape, &js_sys::Date::now).map_err(|e| wasm_bindgen::JsError::new(&e))
}
