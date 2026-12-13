# Post-quantum voting protocols compared with vocdoni-wardens

December 2026. This document compares vocdoni-wardens with the post-quantum (PQ) voting
protocols we found in the literature. It covers 21 published protocols plus our own.

## How this comparison was made

- **Search.** Two independent literature searches ran on IACR ePrint, arXiv, DBLP, the main
  venues (CCS, EuroS&P, PoPETs, PKC, CSF, ESORICS, FC, E-Vote-ID) and citation graphs
  (Semantic Scholar, OpenAlex).
- **What was kept.** Complete voting protocols, and building blocks only when the paper builds a
  voting system on them.
- **What was dropped.** Surveys, blockchain systems with no proofs, and protocols that need
  quantum channels.
- **Reading.** Four analysts, each a specialist in one family, read the papers and filled the
  same schema for each one.
- **Verification.** A fifth model checked every entry against the paper texts. It found
  material errors in 9 of the 21 entries and smaller corrections in the rest, and this document
  uses the corrected versions. Our own row was written from SPEC.md and BENCHMARK.md, and the
  comparisons were checked against it.
- **Scoring.** Two experts on different model families weighted 30 properties and scored 12
  protocols until they agreed on every weight and every cell (see Scorecard).

Numbers come from the papers and from BENCHMARK.md, on different machines, so ratios between
rows are indicative only. Where a number is our estimate rather than a measurement, it says so.

Three caveats apply to every row:

- **Classical proofs only.** No PQ voting paper we found, ours included, has a proof against
  quantum adversaries for the whole system (QROM). "PQ" below means the system uses only
  post-quantum primitives.
- **Nothing is deployed.** We found no PQ voting system in use. Switzerland and Estonia have
  only migration studies.
- **No complete coercion resistance.** No PQ protocol we found offers complete, proven
  coercion resistance.

## Summary table

"Privacy holds if" names the parties that must stay honest. "Size" is the bytes one ballot
adds to the public record or the upload, as stated. "Verify" is the cost to check one ballot
proof. Voter times cover proving and leave out different things in each paper (encryption,
signing, network).

### The homomorphic family (our family)

The vote is split into shares, each share is committed, and the tally adds the commitments.
No individual ballot is ever decrypted.

| Protocol | Privacy holds if | Validity proof | Size per ballot | Voter time | Verify | Tally extra per ballot | Proof model | Built |
|---|---|---|---|---|---|---|---|---|
| **vocdoni-wardens** | fewer than θ of ν wardens collude (2 of 5, 8 of 16) | exact (STARK) | ≈658 KB (8 fields), ≈645 KB (yes/no) at 5 wardens; ≈808 KB at 16 | 155 ms native, 281 ms WASM (5 wardens); 505 ms native at 16 | 2.3 ms (2.8 ms at 16) | none; one ≈26 KB opening per warden per election | classical, ≈100-bit per proof; no system theorem | full prototype, unaudited; 20,000 verified voters, 10⁶ unverified |
| **T-EVOLVE** (ePrint 2026/2500) | fewer than t of n authorities | relaxed (lattice Σ) | ≈187–205 KB at 10⁶ capacity (our estimate with its ciphertexts) | 24–47 ms (10⁴ capacity) | 7.7–10.8 ms | ≈28–34 KiB published per ballot per authority (10⁴ to 10⁶ capacity) | classical ROM, not tight | ballot and aggregation in C; no encryption, signatures or complaints |
| **PQKryvos** (PoPETs 2026) | one honest tallier (all talliers for hidden tally) | exact (Ligero) | up to ≈1 MB (652 KiB measured by others) | 1.5 s yes/no, 35 s IRV-7 | up to 30 s across circuits; no yes/no figure given | none | QROM claimed for Ligero | proof circuits only |
| **Epoque** (EuroS&P 2021) | one honest trustee, honest devices | relaxed (from EVOLVE) | not measured | not measured | not measured | as EVOLVE | protocol theorems, honest board | IBE only; **inherits EVOLVE's broken parameters** |
| **EVOLVE** (CCS 2017) | one honest authority | relaxed | 78 KB (original parameters, later shown invalid) | 8.5 ms | 2.9 ms (T-EVOLVE remeasure) | 18 KB and 0.15–0.22 s per voter per authority | classical ROM | C prototype, 11,000 voters; **binding broken at published parameters** |
| **Haechi-PQ** (ePrint 2026/613) | the booth device (sees every vote) | relaxed | 98–584 KiB (10–100 options, computed) | not measured | not measured | device proof tree | QROM conjectural | sizes only |
| **KMSS26 polling** (ePrint 2026/813) | at most t servers (honest majority for liveness) | exact, but discrete log | 74.8 KB at 16 servers | 109 ms at 128 servers | 0.45 ms (partial check) | none | classical ROM | Rust + Move contract |

### Mixnets

Ballots are encrypted, shuffled by several servers, and each one is decrypted at the end.
Most rows below can carry any ballot format, IRV and short write-ins included. Costa et al.
specify single-choice ballots only, and FPSW25's homomorphic mode is cumulative voting.

| Protocol | Privacy holds if | Size per ballot | Voter time | Work per mixer | Verify all | Proof model | Status |
|---|---|---|---|---|---|---|---|
| **Karuta** (ePrint 2026/3154) | one honest mixer and at most 1 of 4 trustees corrupt | 40.7 KB upload; 152.6 KB record (181.5 KB with ballot proof) | 148 ms | 132 ms | ≈293 ms + decryption proofs | ROM, for mixing and decryption | built end to end; full elections of 1,000 and 16,384 ballots; shuffle not affected by the flaw |
| **BLM25** (PKC 2025) | one honest mix server | 467 KB (789 KB with user proof) | not measured | not measured | not measured | interactive proofs only | fixes the shuffle flaw; sizes only |
| **ABGS23** (CCS 2023) | one honest mixer and one honest decryptor (n-of-n) | ≈2,188 KB + unmeasured ballot proof | 0.74 ms (encrypt only) | 260 ms | ≈192 ms | ROM | **shuffle broken (BLM25)** |
| **HSS-NTRU** (CiC 2025) | as ABGS23, plus a trusted dealer | ≈875 KB + unmeasured ballot proof | 0.20 ms (encrypt only) | 62 ms | ≈50 ms | ROM | **shuffle broken**, fix not applied |
| **ABGST21** (CT-RSA 2021) + Helios port | one shuffle server that sees every vote | 120 KB (240 KB with return codes) | 209 ms (about double with return codes) | 27–33 ms (one server) | not reported | ROM | **shuffle broken** |
| **FPSW25** (J. Cryptology 2025) | key holders who reassemble the key | ≈1,120 KiB per voter in total (homomorphic); ≈3.5 MiB per voter in total (mixnet) | 166 ms (homomorphic ballot; table value we could not re-check) | 1.5 s (FWK22 mixer) | 105 ms (homomorphic ballot; not re-checked) | classical ROM | component prototypes |
| **BHM20** (ESORICS 2020) | one honest mixer and one honest auditor | ≈2.3 KB per onion layer | ≈0.2 ms (encryption) | 0.13 ms per ciphertext, trip wires included | trip-wire audit; needs an honest auditor | standard model, no ZK | mixnet built |
| **HMM-LPN25** (CSF 2025) | the single trustee | 35 KB voter proof | 28 ms | ≈59 ms (17 msgs/s) | under 28 ms (voter proof only) | classical (EasyCrypt) | estimates; shuffle soundness 2⁻¹⁶ claimed, possibly ≈2⁻⁷ (see below) |
| **Costa et al.** (FC 2019, PhD 2021) | the single key holder | not given | not given | not given | not given | classical | design only |

### Other approaches

| Protocol | What it offers | Why it is not a full PQ alternative |
|---|---|---|
| **Bonte–Nicolas–Smart** (ePrint 2025/1482) | IRV tallied under threshold FHE (tfhe-rs, up to 10,000 voters; 375,000 simulated); 19 KB ballots; 24–34 ms to verify | Ballot proofs are pairing-based, so integrity is not PQ; decryption is not publicly verifiable |
| **Goldhahn–Gjøsteen** (ePrint 2024/1513) | IRV and sorting circuits under BGV | Estimates only; all key holders needed; trusted setup |
| **Chillotti et al.** (PQCrypto 2016) | Early Helios-style scheme from LWE; ballot validity enforced homomorphically, with no voter proof | No implementation; all trustees needed |
| **Kaim et al.** (FC 2021) | Anonymous ballots via lattice blind signatures | Needs a perfectly anonymous channel; unforgeability only conjectured; no implementation |
| **FHE-JCJ, Rønne et al.** (FC 2019) | Route to coercion resistance with fake credentials | Outline with no proofs or numbers |
| **de Perthuis–Peters** (ePrint 2024/2087) | Receipt-freeness | Pairing-based proofs (only privacy is PQ); ≈107 MB per rerandomized ballot |

## The differences, in plain words

### Our closest relatives: T-EVOLVE and PQKryvos

**T-EVOLVE is almost our protocol.** It has the same design: Shamir
shares, a lattice commitment per share, a seed encrypted to each authority, public complaints,
and a tally by interpolating column sums. The difference is the ballot proof:

- **Their proof is smaller and cheaper for the voter.** It is a lattice Σ-proof. A yes/no ballot
  is about 3.2 to 3.5 times smaller than our reference ballot (our estimate at a million-voter
  capacity), and the voter proves it in 24 to 47 ms against our 155 ms. Their times are for
  the 10,000-voter parameters.
- **The price is a looser proof.** It establishes only a relaxed version of each opening. So at
  tally time every authority must publish about 28 to 34 KiB per ballot of extra proof material,
  and the aggregation can fail and be retried.
- **Our tally carries no per-ballot material.** Our STARK proves the exact opening. Each warden
  publishes one 26 KB opening for the whole election, whether it has 1,000 voters or a million.
- **Ballot formats.** T-EVOLVE handles yes/no and 1-of-L. We handle ranges, weights, quadratic
  costs and unique values.
- **Where T-EVOLVE is stronger:** it has a security theorem for the protocol, and we do not. The
  theorem is classical and not tight, and the authors say it gives no concrete guarantee at
  their parameters. Still, it is a theorem.
- **Where we are stronger:** we run the whole system, and they have not built encryption,
  signatures or complaints. Their paper also says no efficient proof is known that a ciphertext
  fails to decrypt. Our malformed-claim complaint is such a proof: about 0.9 s and 2.44 MB for
  ML-KEM-768.

**PQKryvos made the same key choice we did:** lattice commitments over Goldilocks plus an exact
hash-based proof. So it needs no per-ballot tally proofs either.

- **Where it beats us:**
  - It supports IRV, Condorcet and Borda.
  - It can keep the tally hidden and publish only the winner.
  - Its proof system has a claimed quantum-oracle (QROM) proof.
- **Where it loses:**
  - Every tallier must take part, so one absent tallier stops the election.
  - Proving takes 1.5 s for a yes/no ballot and up to 35 s for IRV. We take 155 ms.
  - Verifying can take up to 30 s across its circuits. The paper gives no figure for a yes/no
    ballot, so there is no direct comparison with our 2.3 ms.
  - Only the proof circuits are built.

**EVOLVE and Epoque are the ancestors.**

- EVOLVE (2017) started this line of work. It needs every authority, is measured for yes/no
  only. T-EVOLVE showed its published parameters are broken: one commitment can be opened to
  two different messages. A larger modulus repairs this, and Epoque reuses the broken parameters.
- Epoque fixed EVOLVE's worst problem: an authority could quietly reject an honest ballot.
  Epoque made complaints provable and added return codes, so voters can check that their device
  encrypted the right choice.
- Epoque proves end-to-end verifiability and accountability. Those proofs assume an honest
  bulletin board. Our hub is not trusted for the tally, but it can censor or delay ballots,
  and we have no comparable proof. Only Epoque's identity-based encryption is implemented.

**Two that share our data flow but not our goals.**

- **Haechi** is for polling stations. The booth device sees every vote, so the comparison with
  us is about record size only.
- **KMSS26** looks like us, with Shamir shares to servers. Its commitments are Pedersen
  commitments on an elliptic curve, though, so a quantum computer could forge the tally. Only
  its privacy is post-quantum.

### The mixnets: a different trade

A mixnet decrypts every ballot after shuffling them, so it can count anything: IRV, write-ins,
any rule applied to the full list. Our additive tally cannot do IRV. Two elections can have
the same per-candidate sums and different IRV winners. The cost is that every individual
ballot is revealed, and unusual ballots can identify the voter. Most mixnets here publish the
decrypted ballots; in ABGST21 only the shuffle server and the auditors see them.

**Karuta is the best mixnet, and on several points the best paper in this comparison.**

- **It is built.** It runs end to end, and its shuffle avoids the flaw described below.
- **Its records are small.** A ballot adds about 153 KB to the record, 182 KB with the voter's
  proof, against our 658 KB.
- **Voters are cheaper.** A voter spends 148 ms on a slower machine, encryption included.
- **Its trust is milder than ours in one way:** one honest mixer is enough for the shuffle.
  Trustees must still include no more than one corrupt party in four.
- **Its authorities pay for it.** Each mixer spends 132 ms per ballot. A full public audit costs
  about 293 ms per ballot plus the decryption proofs, against about 2.3 ms to check our ballot
  proof (our full audit with every ballot proof has not been timed end to end). Its largest
  full election is 16,384 ballots, and one mix server was run on a million. Our largest
  verified election is 20,000 voters.
- **Its proofs cover mixing and decryption.** Like us, it has no theorem for the whole voting
  protocol. It has no check for the voter, and it does not say how eligibility works.

**A flaw runs through the earlier lattice mixnets.** In 2025, Bootle, Lyubashevsky and
Merino-Gallardo showed that the shuffle proof first published in ABGST21 is unsound.

- **Why it fails.** The rings these schemes use split into several pieces, and a cheating mix
  server can shuffle each piece differently while the proof still passes.
- **What it allows.** A malicious mixer can turn chosen ballots into garbage or random votes
  without being caught. The attack is demonstrated against ABGS23's code; nobody has shown it
  can pick the replacement vote.
- **Who is affected.** ABGST21, its Helios port, ABGS23 and HSS-NTRU. Their performance numbers
  describe broken constructions. The papers we read report no timings for repaired versions.
- **Who is not.** BLM25 introduces the fix and Karuta builds on it. The fix needs care: it works
  only in rings where the chosen index values have invertible differences, which is not true of
  every lattice ring.

**The rest of the mixnet family has narrower uses:**

- **FPSW25** is a toolbox from the Estonian group. It is useful for its numbers:
  - A homomorphic tally costs about 1.1 MiB per voter.
  - A mixnet pipeline costs about 3.5 MiB per voter.
  - Its decryption key is shared among key holders who reassemble it in a ceremony. There is
    no distributed decryption.
- **BHM20** avoids zero-knowledge proofs entirely and is very fast, at 0.13 ms per ciphertext per
  mixer. Catching a cheating mixer depends on an honest auditor who planted trip wires.
- **HMM-LPN25** is the only scheme here based on error-correcting codes instead of lattices,
  and its proofs are machine-checked, for classical adversaries.
  - It has a single trustee who sees every vote.
  - The paper targets 2⁻¹⁶ soundness. Our verifier found a strategy that seems to lower the
    shuffle's soundness to about 2⁻⁷ at the paper's repetition count. This needs confirming
    by the authors.
- **Costa et al.'s thesis** is a design for single-choice ballots with a single key holder.

### FHE, anonymity and coercion: things we do not do

- **IRV without a mixnet.** Bonte–Nicolas–Smart and Goldhahn–Gjøsteen count IRV on encrypted
  data, so no ballot is ever decrypted.
  - Bonte–Nicolas–Smart is implemented and measured, with 19 KB ballots.
  - Its ballot proofs use pairings, which a quantum computer breaks, and its decryption cannot
    be checked publicly.
  - If we ever need IRV, this line is worth watching, alongside a mixnet mode.
- **Anonymous ballots.** Kaim et al. use lattice blind signatures, so the authority cannot link
  a ballot to a voter. It needs a perfectly anonymous network, which is hard to provide in
  practice, and the paper reports no implementation. Our issue #3 takes a different route:
  proving an ML-DSA credential inside the STARK.
- **Coercion resistance.** The only PQ attempt in this list is the FHE-JCJ outline, with no
  proofs.
  - The receipt-freeness scheme in this list (de Perthuis–Peters) is a hybrid: its ballots are
    about 107 MB and its soundness uses pairings.
  - Our revoting is publicly visible, so it is an override, not protection against coercion.
    None of the papers here solves this for PQ voting.

### Where we stand, honestly

**What we do better than anyone in this list:**

- **The largest verified run reported here.** Ours ran ballot proofs, eligibility, custody,
  complaints, freeze, tally and audit together with 20,000 verified voters. The million-voter
  run is unverified mode only. Karuta is the other system built end to end, up to 16,384
  ballots. Ours is still an unaudited prototype with no browser client.
- **No per-ballot tally material.** Checking a ballot proof takes 2.3 ms, and checking each
  warden's single opening takes 131 µs. A full audit that includes every ballot proof has not
  been timed end to end.
- **Liveness.** Of the homomorphic designs here with no classical component, only we and
  T-EVOLVE work with some authorities absent. Note that our freeze step needs 4 of 5 or 13 of
  16 wardens, more than the tally threshold, that setup needs every warden's key, and that
  the hub can stall an election.
- **Expressive ballots.** Ranges, weights, costs and unique values are all proven before
  counting.
- **A complaint proof for ML-KEM.** None of the other papers has implemented one.

**Where we are behind:**

- **Formal security.** T-EVOLVE, PQKryvos and Epoque have protocol theorems, and Karuta has
  theorems for its mixing and decryption. We have per-proof bounds and stated assumptions.
  This is our biggest gap.
- **Ballot size.**
  - Ours is 3 to 5 times larger than T-EVOLVE or Karuta, almost all of it STARK proof.
  - At a million voters, that is about 600 GB of proofs.
- **Ballot formats.** We have no IRV and no write-ins.
- **Checks for the voter.**
  - There is no cast-as-intended check, which Epoque and ABGST21 have with return codes
    (issue #4).
  - There is no tally hiding, which PQKryvos has.
- **Long-term privacy.** None, which is true of every PQ protocol here. Issues #1 and #2 would
  make us the first in this list to offer it toward the public.

## Scorecard

We scored the 12 complete protocols that have enough detail to score on 30 properties, and
weighted them into one number from 0 to 100.

### How the score was built

- **Properties.** An e-voting expert drew the list from the standard references: the Council of
  Europe e-voting recommendation CM/Rec(2017)5, the Swiss e-voting ordinance (VEleS), the
  verifiability and ballot-privacy SoKs (S&P 2016, S&P 2015), the accountability, coercion and
  receipt-freeness definitions (Küsters et al., Juels et al., Benaloh–Tuinstra) and the
  everlasting-privacy SoK (PoPETs 2023). Each property has three levels, High, Medium and Low
  (plus None), defined so that a paper decides the level.
- **Weights.** Two experts on different model families, Fable 5.2 and GPT Astra, proposed
  weights independently, then challenged each other for two rounds until both agreed. One fixed
  rule came from us: post-quantum coverage gets the highest weight, because quantum computing is
  advancing fast. Security properties carry 88 points and practicality 12.
- **Scores.** The same two experts scored every cell independently from the papers and the
  verified entries above, with a citation for each. They disagreed on 90 of 360 cells at first.
  Two challenge rounds and a coordinator proposal, which both then accepted cell by cell, closed
  every one.
- **Formula.** High = 3, Medium = 2, Low = 1, None = 0. The score is the weighted sum divided by
  the maximum (300). A property the paper does not state ("?") scores 0, except on the trust rows
  P1, V3, V4, T1, T2 and T4, where it counts as Low: an unstated trust assumption is a trusted
  party.
- **Breaks.** A published, unrepaired attack lowers the property it defeats and marks the
  protocol "broken". A broken protocol is shown but not ranked. Two such breaks apply:
  - the BLM25 shuffle flaw (ABGST21, ABGS23, HSS-NTRU);
  - T-EVOLVE's demonstration that EVOLVE's published parameters let one commitment open to two
    different messages (EVOLVE, and Epoque, which reuses those parameters). T-EVOLVE notes that
    a larger modulus repairs it.

**The scale has a floor.** A protocol at Low everywhere would still score about 30, so read the
numbers as a ranking, not a percentage of perfection.

**We scored our own protocol.** Both experts were told to be strict with it, and one of them
lowered two of our cells in its first pass before the evidence moved them back. Read our row
with that in mind.

### Properties and weights

| Id | Property | Weight | High means |
|---|---|---|---|
| P1 | Ballot privacy | 7 | votes stay secret unless a threshold of independent authorities collude, even with a malicious ballot box |
| P2 | Ballot-identity unlinkability | 3 | no one, the credential issuer included, can link a ballot to the voter |
| P3 | Participation privacy | 1 | who voted, and when, stays hidden |
| P4 | Everlasting privacy | 4 | secrecy survives a future break of every computational assumption |
| P5 | Fairness | 2 | no partial results before an authorised close |
| P6 | Ballot independence | 2 | a voter cannot copy, replay or maul another voter's ballot |
| P7 | Result disclosure | 2 | only the declared result is published (tally-hiding) |
| V1 | Cast-as-intended | 6 | the voter can check the ballot encodes the intended choice, even against a malicious device |
| V2 | Recorded-as-cast | 5 | the voter can check the ballot is in the tallied set, with binding evidence |
| V3 | Universal verifiability | 7 | anyone can check the count from public data, even if every authority is corrupt |
| V4 | Eligibility verifiability | 5 | anyone can check every counted ballot comes from an eligible voter, one per voter, against a census fixed before voting |
| V5 | Accountability | 2 | public evidence names the party at fault and settles disputes |
| Q1 | PQ coverage | 9 | every cryptographic component is post-quantum |
| Q2 | Quantum proof model | 4 | security arguments hold against quantum adversaries (QROM or standard model) |
| Q3 | Security analysis | 5 | protocol-level privacy and verifiability theorems, not only component bounds |
| Q4 | Parameters | 4 | a full parameter set at 128 bits or more with standard assumptions |
| C1 | Receipt-freeness | 3 | a willing voter cannot prove how they voted |
| C2 | Coercion resistance | 4 | a coerced voter can still vote freely (JCJ-level) |
| T1 | Setup | 2 | no dealer and no toxic waste: independent keys or a verifiable dealerless DKG |
| T2 | Single points of trust | 0 | no single party can break privacy, the tally or eligibility (diagnostic, weight 0) |
| T3 | Decentralization | 1 | every role is run by independent operators with a threshold |
| T4 | Bulletin board | 3 | the board is realised by the protocol, not assumed |
| A1 | Robustness | 4 | the result is produced despite faulty or malicious authorities and bad ballots |
| A2 | Censorship resistance | 3 | no single entry point can drop a ballot, or censorship is provable |
| F1 | Election types | 3 | any ballot and counting rule, IRV and write-ins included |
| F2 | Voter cost | 2 | at most 100 KB and 1 s on one commodity thread |
| F3 | Scalability | 2 | a measured end-to-end election with all proofs at 10^6 ballots |
| F4 | Infrastructure cost | 1 | at most 10 ms and 100 KB per ballot per authority |
| F5 | Maturity | 3 | used in a real election, or an audited end-to-end implementation |
| F6 | Openness | 1 | full specification and source under an OSI licence |

### The matrix

H = High, M = Medium, L = Low, – = None (absent by design), ? = not stated. Columns are in score
order. Wardens is scored in verified mode with 5 wardens, threshold 3, census eligibility. In CSP
mode V4 drops to Medium, and in unverified mode V3 drops to Low.

| Id | W | wardens | T-EVOLVE | KMSS26 | ABGST21 | Karuta | PQKryvos | BNS25 | EVOLVE | BHM20 | Epoque | ABGS23 | HSS-NTRU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| P1 | 7 | H | M | M | L | M | M | M | M | M | L | M | M |
| P2 | 3 | L | L | L | L | ? | L | L | L | ? | L | L | ? |
| P3 | 1 | L | L | L | M | ? | L | L | L | ? | L | L | ? |
| P4 | 4 | L | L | L | L | L | L | L | L | L | L | L | L |
| P5 | 2 | H | H | H | M | H | H | H | H | H | H | M | M |
| P6 | 2 | H | H | H | H | M | H | M | L | H | H | H | M |
| P7 | 2 | M | M | M | M | L | H | M | M | L | M | L | L |
| V1 | 6 | – | – | – | M | – | – | – | – | – | M | – | – |
| V2 | 5 | M | M | M | M | L | L | M | M | L | M | M | L |
| V3 | 7 | H | H | H | L | H | M | M | L | M | L | L | L |
| V4 | 5 | H | M | L | M | ? | L | M | M | L | L | ? | ? |
| V5 | 2 | M | M | M | M | M | M | L | M | M | M | M | L |
| Q1 | 9 | H | H | M | H | M | M | M | M | M | M | M | M |
| Q2 | 4 | M | M | M | M | M | H | M | M | M | M | M | M |
| Q3 | 5 | M | H | M | M | M | H | M | H | M | H | M | M |
| Q4 | 4 | M | M | M | L | M | M | ? | L | L | L | L | L |
| C1 | 3 | – | – | – | – | – | – | – | – | – | – | – | – |
| C2 | 4 | L | – | – | M | – | – | – | – | – | – | L | – |
| T1 | 2 | H | H | M | L | M | M | ? | M | M | M | L | L |
| T2 | 0 | H | L | L | L | ? | L | L | L | L | L | L | L |
| T3 | 1 | M | M | H | L | M | M | M | M | M | M | M | M |
| T4 | 3 | M | L | M | M | L | L | L | L | L | L | ? | ? |
| A1 | 4 | M | M | M | L | M | L | M | L | L | L | L | L |
| A2 | 3 | L | L | H | M | L | L | L | L | L | L | M | L |
| F1 | 3 | M | M | L | H | H | H | M | M | H | L | H | H |
| F2 | 2 | M | ? | H | M | H | ? | M | ? | H | ? | ? | ? |
| F3 | 2 | M | L | L | L | M | L | L | L | L | L | L | L |
| F4 | 1 | M | M | M | M | M | ? | L | M | H | ? | L | M |
| F5 | 3 | M | L | M | L | M | L | L | L | L | L | L | L |
| F6 | 1 | M | H | M | M | M | H | L | L | L | L | H | H |
| **Score** | | **67.0** | **59.7** | **57.7** | **57.0** | **52.7** | **51.3** | **47.7** | **46.7** | **46.7** | **46.3** | **46.3** | **40.0** |

### Scores by category

Each category score is out of 100. The last column counts the cells the paper leaves unstated.

| Protocol | Score | Privacy | Verifiability | PQ security | Coercion | Trust | Availability | Practicality | n/s |
|---|---|---|---|---|---|---|---|---|---|
| wardens | 67.0 | 71 | 67 | 80 | 19 | 78 | 52 | 67 | 0 |
| T-EVOLVE | 59.7 | 60 | 60 | 88 | 0 | 61 | 52 | 44 | 1 |
| KMSS26 | 57.7 | 60 | 53 | 67 | 0 | 72 | 81 | 58 | 0 |
| ABGST21 | 57.0 | 48 | 57 | 74 | 38 | 50 | 48 | 61 | 0 |
| Karuta | 52.7 | 48 | 47 | 67 | 0 | 50 | 52 | 81 | 4 |
| PQKryvos | 51.3 | 63 | 37 | 80 | 0 | 50 | 33 | 47 | 2 |
| BNS25 | 47.7 | 57 | 48 | 55 | 0 | 39 | 52 | 47 | 2 |
| EVOLVE | 46.7 | 54 | 41 | 68 | 0 | 50 | 33 | 39 | 1 |
| BHM20 | 46.7 | 51 | 37 | 61 | 0 | 50 | 33 | 67 | 2 |
| Epoque | 46.3 | 49 | 51 | 68 | 0 | 50 | 33 | 25 | 2 |
| ABGS23 | 46.3 | 54 | 35 | 61 | 19 | 39 | 48 | 50 | 3 |
| HSS-NTRU | 40.0 | 44 | 25 | 61 | 0 | 39 | 33 | 53 | 5 |


## Verdict: ranking

**Ranked** (post-quantum throughout and no published break):

1. **vocdoni-wardens: 67.0.** The best privacy, trust and verifiability scores among the
   eligible protocols, an exact STARK, independent warden keys with no dealer, and the largest
   verified run.
   - It loses points on coercion (19): revoting is public and the voter can open its own
     commitments.
   - It loses points on availability (52): a single hub, and a freeze that needs 4 of 5
     wardens.
   - It has no cast-as-intended check and no everlasting privacy.
2. **T-EVOLVE: 59.7.** The best post-quantum score (88), thanks to protocol theorems and a
   transparent setup.
   - It loses points on practicality (44): encryption, signatures and complaints are not built,
     and there is no measured complete ballot.
   - Its census is not fixed before voting, and its board is assumed honest.
3. **Karuta: 52.7.** The best practicality score (81): small uploads, any ballot format, and
   built end to end.
   - It loses points because the paper does not specify voter authentication or an individual
     check. That leaves 4 cells unstated, and post-quantum coverage is unspecified.
   - It also publishes every ballot and assumes the board.
4. **PQKryvos: 51.3.** Tally-hiding and the strongest proof model.
   - It needs every tallier.
   - Ballot validity is checked only by the assumed-honest board, which brings verifiability
     down to 37.
5. **BHM20: 46.7.** Cheap and simple.
   - Its verifiability rests on an honest auditor, and its trip-wire integrity bound is far
     below 100 bits.

**Not post-quantum throughout** (scores for information):

- **KMSS26 polling, 57.7.** Its public chain gives it the best availability and censorship
  scores, but its commitments and proofs are classical, and it has no census.
- **Bonte–Nicolas–Smart, 47.7.** The only built IRV count on encrypted ballots, but its ballot
  proofs use pairings.

**Broken** (scores for information):

- ABGST21 57.0, EVOLVE 46.7, Epoque 46.3, ABGS23 46.3, HSS-NTRU 40.0.

**Not scored:**

- **Building blocks:** BLM25 (the shuffle fix, sizes only), FPSW25 and FWK22 (components).
- **Designs without parameters or proofs:** Costa et al., Kaim et al., FHE-JCJ, Chillotti et
  al., Goldhahn–Gjøsteen.
- **Integrity not PQ:** de Perthuis–Peters.
- **Polling station only:** Haechi.
- **Single trustee and an unsettled soundness level:** HMM-LPN25.

### What the number hides

**The weights decide the order.** Under these weights, security outweighs practicality and PQ
coverage weighs most. With them, a complete PQ design with strong trust properties beats a lean
mixnet. A reader who cares most about ballot size, any-format ballots or published theorems
would put Karuta or T-EVOLVE first. The category scores show the trade-off.

**No protocol does well on coercion or long-term privacy.** Every one scores Low or None on
everlasting privacy, receipt-freeness and coercion resistance. The best coercion score is
ABGST21's hidden revoting, at 38, and ABGST21 is broken.

**What would raise our score** (points at these weights):

- **Cast-as-intended (#4).** A Benaloh audit that holds against a malicious device moves V1 from
  None to High: +6.0.
- **Long-term privacy (#1 and #2).** Taking ciphertexts off the public log and making the
  commitments statistically hiding moves P4 from Low to Medium or High: +1.3 to +2.7.
- **Unlinkable credentials (#3).** Moves P2 from Low to High: +2.0.
- **A protocol-level proof (#5 and beyond).** Moves Q3 from Medium to High: +1.7.
- **Hidden or deniable revoting.** Moves C2 from Low to Medium: +1.3.

Together these could take us from 67 to about 80.

## References

- Alizadeh, Imamverdiyev, Huseynli. *Threshold Post-Quantum E-Voting from Lattice Commitments*
  (T-EVOLVE). ePrint 2026/2500.
- Huber, Reisert, Küsters. *PQKryvos: Post-Quantum Secure E-Voting with Flexible Ballot Formats
  and Public Tally-Hiding*. PoPETs 2026, ePrint 2026/1004.
- del Pino, Lyubashevsky, Neven, Seiler. *Practical Quantum-Safe Voting from Lattices*
  (EVOLVE). CCS 2017, ePrint 2017/1235.
- Boyen, Haines, Müller. *Epoque: Practical End-to-End Verifiable Post-Quantum-Secure
  E-Voting*. EuroS&P 2021, ePrint 2021/304.
- Kim, Naehrig, Namboothiry, Pereira, Benaloh. *Haechi: Simple Commitment-based Keyless
  In-person Verifiable Elections*. ePrint 2026/613.
- Kate, Mukherjee, Saleem, Sarkar, Sinha. *Practical Post-Quantum Secure PVSS and
  Applications*. ePrint 2026/813.
- Kimura, Aranha, Acharya. *Karuta*. ePrint 2026/3154.
- Bootle, Lyubashevsky, Merino-Gallardo. *Efficient Verifiable Mixnets from Lattices,
  Revisited*. PKC 2025, ePrint 2025/658.
- Aranha, Baum, Gjøsteen, Silde. *Verifiable Mix-Nets and Distributed Decryption for Voting
  from Lattice-Based Assumptions*. CCS 2023, ePrint 2022/422.
- Hough, Sandsbråten, Silde. *More Efficient Lattice-Based Electronic Voting from NTRU*. IACR
  CiC 2025, ePrint 2023/933.
- Aranha, Baum, Gjøsteen, Silde, Tunge. *Lattice-Based Proof of Shuffle and Applications to
  Electronic Voting*. CT-RSA 2021, ePrint 2021/338.
- Barbosa, Zambonin, Idalino, Custódio. *Enhancing Helios with quantum-safe cryptography*. ACNS
  2025 workshops.
- Farzaliyev, Pärn, Saarse, Willemson. *Lattice-Based Zero-Knowledge Proofs in Action:
  Applications to Electronic Voting*. J. Cryptology 38(1), 2025,
  doi:10.1007/s00145-024-09530-5.
- Farzaliyev, Willemson, Kaasik. *Improved lattice-based mix-nets for electronic voting*. IET
  Inf. Sec. 2023, ePrint 2021/1499.
- Boyen, Haines, Müller. *A Verifiable and Practical Lattice-Based Decryption Mix Net with
  External Auditing*. ESORICS 2020, ePrint 2020/115.
- Haines, Mosaheb, Müller, Reetika. *Zero-knowledge proofs from LPN* (code-based voting). CSF
  2025, hal-04856221.
- Costa, Martínez, Morillo. *Lattice-based proof of a shuffle*. FC 2019 Voting workshop, ePrint
  2019/357; Costa Miranda, *Long-term privacy in electronic voting systems*, PhD, UPC 2021.
- Bonte, Nicolas, Smart. *Complex Elections via Threshold FHE*. ePrint 2025/1482.
- Goldhahn, Gjøsteen. *Depth Optimized Circuits for Lattice Based Voting*. ePrint 2024/1513.
- Chillotti, Gama, Georgieva, Izabachène. *A Homomorphic LWE Based E-voting Scheme*. PQCrypto
  2016.
- Kaim, Canard, Roux-Langlois, Traoré. *Post-quantum Online Voting Scheme*. FC 2021 workshops,
  hal-03355875.
- Rønne, Atashpendar, Gjøsteen, Ryan. *Coercion-Resistant Voting in Linear Time via Fully
  Homomorphic Encryption*. FC 2019 workshops, arXiv 1901.02560.
- de Perthuis, Peters. *Post-Quantum Privacy for Traceable Receipt-Free Encryption*. ePrint
  2024/2087.
- Haines, Mosaheb, Müller, Pryvalov. *SoK: Secure E-Voting with Everlasting Privacy*. PoPETs
  2023.
