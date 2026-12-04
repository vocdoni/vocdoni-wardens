//! Native single-thread timing of a batch: `bench [shape] [runs]` (see `BenchShape::parse`).

use std::time::Instant;

use circuit::bench::{BenchShape, run};

fn main() {
    let mut args = std::env::args().skip(1);
    let shape = args.next().unwrap_or_else(|| "target".into());
    let runs: usize = args.next().map_or(3, |r| r.parse().expect("runs"));
    let shape = BenchShape::parse(&shape).expect("shape");
    let start = Instant::now();
    let now = || start.elapsed().as_secs_f64() * 1e3;
    for _ in 0..runs {
        println!("native {}", run(&shape, &now).expect("bench"));
    }
}
