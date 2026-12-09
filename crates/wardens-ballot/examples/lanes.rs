//! Prints the radix packing `B/k/L` that `Packing::derive` gives per field count, census, largest
//! value and weight bound: `cargo run -p wardens-ballot --example lanes`.

use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::Packing;
use wardens_protocol::params::MAX_CENSUS_WEIGHT;

fn main() {
    let weights: [(&str, bool, u64); 3] = [
        ("unweighted", false, 1),
        ("w ≤ 2^10", true, 1 << 10),
        ("w ≤ 2^32−1", true, MAX_CENSUS_WEIGHT),
    ];
    println!("| weight | census | max | n=8 B/k/L | n=16 B/k/L | n=24 B/k/L |");
    println!("|---|---|---|---|---|---|");
    for (label, weighted, max_weight) in weights {
        for census in [1_000u32, 100_000, 1_000_000] {
            for max_value in [1u64, 15, 255] {
                let cells: Vec<String> = [8u8, 16, 24]
                    .iter()
                    .map(|&n| {
                        let mode = BallotMode {
                            num_fields: n,
                            min_value: 0,
                            max_value,
                            unique_values: false,
                            cost_exponent: 1,
                            max_value_sum: max_value * u64::from(n),
                            min_value_sum: 0,
                            cost_from_weight: false,
                            weighted,
                        };
                        match Packing::derive(&mode, max_weight, census) {
                            Ok(p) => format!("{}/{}/**{}**", p.bits, p.slots, p.lanes),
                            Err(e) => format!("refused ({e})"),
                        }
                    })
                    .collect();
                println!(
                    "| {label} | {census} | {max_value} | {} |",
                    cells.join(" | ")
                );
            }
        }
    }
}
