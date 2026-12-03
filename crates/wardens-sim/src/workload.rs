//! Deterministic workload: voter identities, the ordered ballot plan and the expected tally.
use rand::rngs::ChaCha20Rng;
use rand::{Rng, RngExt, SeedableRng};

/// One ballot to cast: the voter's index, the votes, and whether it replaces an earlier ballot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedBallot {
    pub voter: usize,
    pub votes: Vec<u64>,
    pub revote: bool,
}

/// Voter ML-DSA seeds plus the ballots in submission order (first pass, then the revotes).
#[derive(Clone, Debug)]
pub struct Plan {
    pub nf: usize,
    pub voter_seeds: Vec<[u8; 32]>,
    pub ballots: Vec<PlannedBallot>,
}

impl Plan {
    /// Every voter votes once; then `round(voters * revote)` distinct voters vote again.
    /// Votes are uniform in `[0, max_value]`. The seed fixes identities and votes only; the
    /// ballot randomness (nonces, KEM encapsulation) always comes from the OS CSPRNG.
    pub fn generate(seed: u64, voters: usize, nf: usize, max_value: u64, revote: f64) -> Plan {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut voter_seeds = vec![[0u8; 32]; voters];
        for s in &mut voter_seeds {
            rng.fill_bytes(s);
        }
        let draw = |rng: &mut ChaCha20Rng| -> Vec<u64> {
            (0..nf).map(|_| rng.random_range(0..=max_value)).collect()
        };
        let mut ballots: Vec<PlannedBallot> = (0..voters)
            .map(|voter| PlannedBallot {
                voter,
                votes: draw(&mut rng),
                revote: false,
            })
            .collect();
        let k = ((voters as f64) * revote.clamp(0.0, 1.0)).round() as usize;
        let mut order: Vec<usize> = (0..voters).collect();
        for i in 0..k.min(voters) {
            let j = rng.random_range(i..voters);
            order.swap(i, j);
        }
        for &voter in order.iter().take(k) {
            ballots.push(PlannedBallot {
                voter,
                votes: draw(&mut rng),
                revote: true,
            });
        }
        Plan {
            nf,
            voter_seeds,
            ballots,
        }
    }

    /// Per-field sum of each voter's last ballot.
    pub fn expected_tally(&self) -> Vec<u64> {
        let mut last: Vec<Option<&[u64]>> = vec![None; self.voter_seeds.len()];
        for b in &self.ballots {
            if let Some(slot) = last.get_mut(b.voter) {
                *slot = Some(&b.votes);
            }
        }
        let mut tally = vec![0u64; self.nf];
        for votes in last.into_iter().flatten() {
            for (t, v) in tally.iter_mut().zip(votes) {
                *t += v;
            }
        }
        tally
    }

    pub fn revotes(&self) -> usize {
        self.ballots.iter().filter(|b| b.revote).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_expected_tally_counts_last_votes() {
        let plan = Plan {
            nf: 2,
            voter_seeds: vec![[0; 32]; 3],
            ballots: vec![
                PlannedBallot {
                    voter: 0,
                    votes: vec![1, 2],
                    revote: false,
                },
                PlannedBallot {
                    voter: 1,
                    votes: vec![3, 4],
                    revote: false,
                },
                PlannedBallot {
                    voter: 0,
                    votes: vec![5, 6],
                    revote: true,
                },
            ],
        };
        // voter 0 counts 5,6 (not 1,2); voter 1 counts 3,4; voter 2 never voted.
        assert_eq!(plan.expected_tally(), vec![8, 10]);

        let g = Plan::generate(7, 200, 4, 10, 0.10);
        assert_eq!(g.ballots.len(), 220);
        assert_eq!(g.revotes(), 20);
        assert!(g.ballots.iter().all(|b| b.votes.iter().all(|&v| v <= 10)));
        let mut last: Vec<Vec<u64>> = vec![vec![]; 200];
        for b in &g.ballots {
            last[b.voter] = b.votes.clone();
        }
        let mut want = vec![0u64; 4];
        for v in &last {
            for (w, x) in want.iter_mut().zip(v) {
                *w += x;
            }
        }
        assert_eq!(g.expected_tally(), want);
        // The same seed gives the same plan.
        assert_eq!(Plan::generate(7, 200, 4, 10, 0.10).ballots, g.ballots);
    }
}
