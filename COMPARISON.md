# Post-quantum voting protocols compared with vocdoni-wardens

December 2026. This document compares vocdoni-wardens with the post-quantum (PQ) voting
protocols found in the literature. It covers 21 published protocols, vocdoni-wardens itself,
and DAVINCI v3-PQ, the draft post-quantum version of Vocdoni's on-chain voting protocol.
vocdoni-wardens and DAVINCI v3-PQ are both Vocdoni designs, and this comparison was prepared by
the vocdoni-wardens authors.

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
  uses the corrected versions. The vocdoni-wardens row was written from SPEC.md and
  BENCHMARK.md, and the comparisons were checked against it.
- **Scoring.** Two experts on different model families weighted 30 properties and scored 12
  protocols until they agreed on every weight and every cell (see Scorecard).

Numbers come from the papers and from BENCHMARK.md, on different machines, so ratios between
rows are indicative only. Where a number is an estimate made for this comparison rather than a
measurement, it says so.

Three caveats apply to every row:

- **Classical proofs only.** Neither vocdoni-wardens nor any PQ voting paper found has a proof
  against quantum adversaries for the whole system (QROM). "PQ" below means the system uses only
  post-quantum primitives.
- **Nothing is deployed.** No PQ voting system in use was found. Switzerland and Estonia have
  only migration studies.
- **No complete coercion resistance.** No PQ protocol found offers complete, proven
  coercion resistance.

## Summary table

"Privacy holds if" names the parties that must stay honest. "Size" is the bytes one ballot
adds to the public record or the upload, as stated. "Verify" is the cost to check one ballot
proof. Voter times cover proving and leave out different things in each paper (encryption,
signing, network).

### The homomorphic family

The vote is split into shares, each share is committed, and the tally adds the commitments.
No individual ballot is ever decrypted. vocdoni-wardens belongs to this family.

| Protocol | Privacy holds if | Validity proof | Size per ballot | Voter time | Verify | Tally extra per ballot | Proof model | Built |
|---|---|---|---|---|---|---|---|---|
| **vocdoni-wardens** | fewer than θ of ν wardens collude (2 of 5, 8 of 16) | exact (STARK) | ≈658 KB (8 fields), ≈645 KB (yes/no) at 5 wardens; ≈808 KB at 16 | 155 ms native, 281 ms WASM (5 wardens); 505 ms native at 16 | 2.3 ms (2.8 ms at 16) | none; one ≈26 KB opening per warden per election | classical, ≈100-bit per proof; no system theorem | full prototype, unaudited; 20,000 verified voters, 10⁶ unverified |
| **T-EVOLVE** (ePrint 2026/2500) | fewer than t of n authorities | relaxed (lattice Σ) | ≈187–205 KB at 10⁶ capacity (estimate for this comparison, with its ciphertexts) | 24–47 ms (10⁴ capacity) | 7.7–10.8 ms | ≈28–34 KiB published per ballot per authority (10⁴ to 10⁶ capacity) | classical ROM, not tight | ballot and aggregation in C; no encryption, signatures or complaints |
| **PQKryvos** (PoPETs 2026) | one honest tallier (all talliers for hidden tally) | exact (Ligero) | up to ≈1 MB (652 KiB measured by others) | 1.5 s yes/no, 35 s IRV-7 | up to 30 s across circuits; no yes/no figure given | none | QROM claimed for Ligero | proof circuits only |
| **Epoque** (EuroS&P 2021) | one honest trustee, honest devices | relaxed (from EVOLVE) | not measured | not measured | not measured | as EVOLVE | protocol theorems, honest board | IBE only; **inherits EVOLVE's broken parameters** |
| **EVOLVE** (CCS 2017) | one honest authority | relaxed | 78 KB (original parameters, later shown invalid) | 8.5 ms | 2.9 ms (T-EVOLVE remeasure) | 18 KB and 0.15–0.22 s per voter per authority | classical ROM | C prototype, 11,000 voters; **binding broken at published parameters** |
| **Haechi-PQ** (ePrint 2026/613) | the booth device (sees every vote) | relaxed | 98–584 KiB (10–100 options, computed) | not measured | not measured | device proof tree | QROM conjectural | sizes only |
| **DAVINCI v3-PQ** (draft spec v1.6, 2026) | fewer than θ of ν wardens (ν ≤ 8), over the keys' whole lifetime | exact STARK (private; checked inside a ZisK batch proof) | 6.3 KB public per ballot (5 wardens, 16 fields); ≈202 KB upload to the sequencer | 1.71 s native, 4.5 s WASM (prototype circuit; final circuit not built) | 0.33 s of GPU per ballot in the batch proof | none per ballot; each warden proves its sum in ZisK on a 32 GB GPU | no proofs (≈106 conjectured bits); integrity through a classical BN254 wrapper and KZG | spec with 8 component PoCs |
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
| **FPSW25** (J. Cryptology 2025) | key holders who reassemble the key | ≈1,120 KiB per voter in total (homomorphic); ≈3.5 MiB per voter in total (mixnet) | 166 ms (homomorphic ballot; table value not re-checked here) | 1.5 s (FWK22 mixer) | 105 ms (homomorphic ballot; not re-checked) | classical ROM | component prototypes |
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

### T-EVOLVE and PQKryvos

**T-EVOLVE has almost the same design as vocdoni-wardens:** Shamir shares, a lattice commitment
per share, a seed encrypted to each authority, public complaints, and a tally by interpolating
column sums. The difference is the ballot proof:

- **Proof size and voter time.** T-EVOLVE uses a lattice Σ-proof. A T-EVOLVE yes/no ballot is
  about 3.2 to 3.5 times smaller than the vocdoni-wardens reference ballot (an estimate for this
  comparison at a million-voter capacity). A T-EVOLVE voter proves it in 24 to 47 ms; a
  vocdoni-wardens voter takes 155 ms. The T-EVOLVE times are for the 10,000-voter parameters.
- **Relaxed openings.** In exchange, the T-EVOLVE proof establishes only a relaxed version of
  each opening. So at tally time every authority must publish about 28 to 34 KiB per ballot of
  extra proof material, and the aggregation can fail and be retried.
- **No per-ballot tally material in vocdoni-wardens.** Its STARK proves the exact opening. Each
  warden publishes one 26 KB opening for the whole election, whether it has 1,000 voters or a
  million.
- **Ballot formats.** T-EVOLVE handles yes/no and 1-of-L. vocdoni-wardens handles ranges,
  weights, quadratic costs and unique values.
- **Security theorem.** T-EVOLVE has a security theorem for the protocol, and vocdoni-wardens
  does not. The theorem is classical and not tight, and the authors say it gives no concrete
  guarantee at their parameters. It is still a protocol-level theorem.
- **Implementation.** vocdoni-wardens runs the whole system. T-EVOLVE has not built encryption,
  signatures or complaints. The T-EVOLVE paper also says no efficient proof is known that a
  ciphertext fails to decrypt. The vocdoni-wardens malformed-claim complaint is such a proof:
  about 0.9 s and 2.44 MB for ML-KEM-768.

**PQKryvos makes the same key choice as vocdoni-wardens:** lattice commitments over Goldilocks
plus an exact hash-based proof. So neither needs per-ballot tally proofs.

- **Features that vocdoni-wardens lacks:**
  - It supports IRV, Condorcet and Borda.
  - It can keep the tally hidden and publish only the winner.
  - Its proof system has a claimed quantum-oracle (QROM) proof.
- **Limitations:**
  - Every tallier must take part, so one absent tallier stops the election.
  - Proving takes 1.5 s for a yes/no ballot and up to 35 s for IRV. vocdoni-wardens takes
    155 ms.
  - Verifying can take up to 30 s across its circuits. The paper gives no figure for a yes/no
    ballot, so there is no direct comparison with the 2.3 ms of vocdoni-wardens.
  - Only the proof circuits are built.

**EVOLVE and Epoque are the earlier designs in this line.**

- EVOLVE (2017) started this line of work. It needs every authority, is measured for yes/no
  only. T-EVOLVE showed its published parameters are broken: one commitment can be opened to
  two different messages. A larger modulus repairs this, and Epoque reuses the broken parameters.
- Epoque fixed this EVOLVE problem: an authority could quietly reject an honest ballot.
  Epoque made complaints provable and added return codes, so voters can check that their device
  encrypted the right choice.
- Epoque proves end-to-end verifiability and accountability. Those proofs assume an honest
  bulletin board. The vocdoni-wardens hub is not trusted for the tally, but it can censor or
  delay ballots, and vocdoni-wardens has no comparable proof. Only Epoque's identity-based
  encryption is implemented.

**Two that share the vocdoni-wardens data flow but not its goals.**

- **Haechi** is for polling stations. The booth device sees every vote, so its comparison with
  vocdoni-wardens is about record size only.
- **KMSS26** resembles vocdoni-wardens, with Shamir shares to servers. Its commitments are
  Pedersen commitments on an elliptic curve, though, so a quantum computer could forge the
  tally. Only its privacy is post-quantum.

### The mixnets

A mixnet decrypts every ballot after shuffling them, so it can count anything: IRV, write-ins,
any rule applied to the full list. The additive tally of vocdoni-wardens cannot do IRV. Two
elections can have the same per-candidate sums and different IRV winners. The cost is that every
individual ballot is revealed, and unusual ballots can identify the voter. Most mixnets here
publish the decrypted ballots; in ABGST21 only the shuffle server and the auditors see them.

**Karuta has the highest score of the unbroken mixnets, 52.7, and the highest practicality
score in this comparison, 81.**

- **It is built.** It runs end to end, and its shuffle avoids the flaw described below.
- **Record size.** A ballot adds about 153 KB to the record, 182 KB with the voter's proof. A
  vocdoni-wardens ballot adds 658 KB.
- **Voter cost.** A voter spends 148 ms, encryption included, on a slower machine than the
  one used for the vocdoni-wardens figure of 155 ms.
- **Trust.** One honest mixer is enough for the shuffle, a milder assumption than the
  vocdoni-wardens one in this respect. Trustees must still include no more than one corrupt
  party in four.
- **Authority and audit cost.** Each mixer spends 132 ms per ballot. A full public audit costs
  about 293 ms per ballot plus the decryption proofs. Checking a vocdoni-wardens ballot proof
  takes about 2.3 ms (a vocdoni-wardens full audit with every ballot proof has not been timed
  end to end). Karuta's largest full election is 16,384 ballots, and one mix server was run on a
  million. The largest verified vocdoni-wardens election is 20,000 voters.
- **Its proofs cover mixing and decryption.** Like vocdoni-wardens, it has no theorem for the
  whole voting protocol. It has no check for the voter, and it does not say how eligibility works.

**A flaw runs through the earlier lattice mixnets.** In 2025, Bootle, Lyubashevsky and
Merino-Gallardo showed that the shuffle proof first published in ABGST21 is unsound.

- **Why it fails.** The rings these schemes use split into several pieces, and a cheating mix
  server can shuffle each piece differently while the proof still passes.
- **What it allows.** A malicious mixer can turn chosen ballots into garbage or random votes
  without being caught. The attack is demonstrated against ABGS23's code; nobody has shown it
  can pick the replacement vote.
- **Who is affected.** ABGST21, its Helios port, ABGS23 and HSS-NTRU. Their performance numbers
  describe broken constructions. The papers reviewed report no timings for repaired versions.
- **Who is not.** BLM25 introduces the fix and Karuta builds on it. The fix has a condition: it
  works only in rings where the chosen index values have invertible differences, which is not
  true of every lattice ring.

**The rest of the mixnet family has narrower uses:**

- **FPSW25** is a toolbox from the Estonian group. It is useful for its numbers:
  - A homomorphic tally costs about 1.1 MiB per voter.
  - A mixnet pipeline costs about 3.5 MiB per voter.
  - Its decryption key is shared among key holders who reassemble it in a ceremony. There is
    no distributed decryption.
- **BHM20** avoids zero-knowledge proofs entirely and has the lowest work per mixer in the
  mixnet table, 0.13 ms per ciphertext. Catching a cheating mixer depends on an honest auditor
  who planted trip wires.
- **HMM-LPN25** is the only scheme here based on error-correcting codes instead of lattices,
  and its proofs are machine-checked, for classical adversaries.
  - It has a single trustee who sees every vote.
  - The paper targets 2⁻¹⁶ soundness. The verifying model of this comparison found a strategy
    that seems to lower the shuffle's soundness to about 2⁻⁷ at the paper's repetition count.
    This needs confirming by the authors.
- **Costa et al.'s thesis** is a design for single-choice ballots with a single key holder.

### DAVINCI v3-PQ

**The design.** DAVINCI v3-PQ is Vocdoni's draft post-quantum version of its deployed on-chain
protocol, DAVINCI v2. It shares the core idea of vocdoni-wardens:
- the voter splits the vote into Shamir shares over Goldilocks;
- the shares travel to the wardens under ML-KEM-768;
- a Plonky3 STARK proves the ballot valid;
- the wardens' sums are interpolated at the end.

**How it differs.** It commits each share with a 32-byte hash instead of a lattice commitment,
so nobody can check the tally against a sum of commitments. Instead:
- a sequencer verifies ballot proofs inside a ZisK zkVM batch proof;
- each warden proves its own sum in ZisK on a 32 GB-class GPU;
- an Ethereum contract verifies those proofs and interpolates the result.

**Record, sequencers, audit and revoting:**
- **Public record.** DAVINCI v3-PQ publishes about 6.3 KB per ballot; vocdoni-wardens publishes
  ≈658 KB. Its 196 KB ballot proof is never published.
- **Permissionless sequencers.** Several sequencers can accept ballots, so a voter can route
  around a censoring one. vocdoni-wardens has a single hub.
- **A normative Benaloh cast-as-intended audit.**
- **Hidden-write revoting.** A revote publishes nothing about which slot it overwrote.

**Integrity, maturity, voter time and analysis:**
- **Its integrity path is classical.** Every proof the contract checks goes through a BN254
  PLONK wrapper, blobs use KZG commitments, and ECDSA authorises voter key registration. The
  spec says so itself: only ballot secrecy is post-quantum today.
- **It is a draft.** The final ballot circuit, the contracts and an end-to-end run do not exist
  yet, and Annex A reports component proofs of concept only.
- **Voter prover time.** 1.71 s native on a prototype circuit; vocdoni-wardens takes 155 ms.
- **No security analysis yet.** It has none, and the spec states that no human cryptographer
  has reviewed it.

**How it scores.** 65.7 under the scorecard, flagged non-PQ.

### FHE, anonymity and coercion

vocdoni-wardens does none of the following.

- **IRV without a mixnet.** Bonte–Nicolas–Smart and Goldhahn–Gjøsteen count IRV on encrypted
  data, so no ballot is ever decrypted.
  - Bonte–Nicolas–Smart is implemented and measured, with 19 KB ballots.
  - Its ballot proofs use pairings, which a quantum computer breaks, and its decryption cannot
    be checked publicly.
  - If vocdoni-wardens ever needs IRV, this line is a candidate, alongside a mixnet mode.
- **Anonymous ballots.** Kaim et al. use lattice blind signatures, so the authority cannot link
  a ballot to a voter. It needs a perfectly anonymous network, which is hard to provide in
  practice, and the paper reports no implementation. vocdoni-wardens issue #3 takes a different
  route: proving an ML-DSA credential inside the STARK.
- **Coercion resistance.** The only PQ attempt in this list is the FHE-JCJ outline, with no
  proofs.
  - The receipt-freeness scheme in this list (de Perthuis–Peters) is a hybrid: its ballots are
    about 107 MB and its soundness uses pairings.
  - vocdoni-wardens revoting is publicly visible, so it is an override, not protection against
    coercion. None of the papers here solves this for PQ voting.

### vocdoni-wardens: strengths and gaps

**Strengths:**

- **The largest verified run reported here.** The vocdoni-wardens run covered ballot proofs,
  eligibility, custody, complaints, freeze, tally and audit together with 20,000 verified
  voters. The million-voter run is unverified mode only. Karuta is the other system built end to
  end, up to 16,384 ballots. vocdoni-wardens is still an unaudited prototype with no browser
  client.
- **No per-ballot tally material.** Checking a ballot proof takes 2.3 ms, and checking each
  warden's single opening takes 131 µs. A full audit that includes every ballot proof has not
  been timed end to end.
- **Liveness.** Of the homomorphic designs here with no classical component, only
  vocdoni-wardens and T-EVOLVE work with some authorities absent. The vocdoni-wardens freeze
  step needs 4 of 5 or 13 of 16 wardens, more than the tally threshold. Setup needs every
  warden's key, and the hub can stall an election.
- **Expressive ballots.** Ranges, weights, costs and unique values are all proven before
  counting.
- **A complaint proof for ML-KEM.** None of the other papers has implemented one.

**Gaps:**

- **Formal security.** T-EVOLVE, PQKryvos and Epoque have protocol theorems, and Karuta has
  theorems for its mixing and decryption. vocdoni-wardens has per-proof bounds and stated
  assumptions. Its authors count this as its largest gap.
- **Ballot size.**
  - A vocdoni-wardens ballot is 3 to 5 times larger than a T-EVOLVE or Karuta ballot, almost all
    of it STARK proof.
  - At a million voters, that is about 600 GB of proofs.
- **Ballot formats.** vocdoni-wardens has no IRV and no write-ins.
- **Checks for the voter.**
  - There is no cast-as-intended check, which Epoque and ABGST21 have with return codes
    (issue #4).
  - There is no tally hiding, which PQKryvos has.
- **Long-term privacy.** None, which is true of every PQ protocol here. Issues #1 and #2 would
  make vocdoni-wardens the first in this list to offer it toward the public.

## Scorecard

The 12 complete protocols that have enough detail to score, plus DAVINCI v3-PQ, were scored on
30 properties, and the scores were weighted into one number from 0 to 100. DAVINCI v3-PQ was
added later with the same rubric, weights and rules, and the same two experts.

### How the score was built

The score answers one question: which published PQ voting protocol is the best basis for real,
remote elections, given what each paper specifies and supports? It was built in six steps, and
each step was fixed before the next one started.

1. **A fixed list of properties.** An e-voting expert drew 30 properties in 7 categories from
   the standard references rather than inventing them. The sources were:
   - the Council of Europe e-voting standards (CM/Rec(2017)5);
   - the Swiss e-voting ordinance (VEleS), binding e-voting regulation in force;
   - the SoKs on verifiability (S&P 2016), ballot privacy (S&P 2015) and everlasting privacy
     (PoPETs 2023);
   - the definitions of accountability (Küsters et al.), coercion resistance (Juels et al.) and
     receipt-freeness (Benaloh–Tuinstra).

   The 11 properties requested by the owner of the comparison are all in. The expert added
   cast-as-intended, recorded-as-cast, universal and eligibility verifiability, and ten more the
   standards require. Candidates that a paper cannot decide, such as usability, accessibility
   and legal compliance, were dropped with a reason.
2. **A rubric a paper can decide.** Each property has three levels, High, Medium and Low (plus
   None where it is absent by design). Each level is stated in terms a paper either meets or
   does not: who must collude, which check exists, which measurement is reported. Appendix A has
   the full rubric.
3. **Weights agreed between two independent experts.** Fable 5.2 and GPT Astra are models from
   different families. Each proposed weights alone, with a reason for every weight, then
   challenged the other's proposal. After two rounds they agreed on 26 of 30 weights. The last
   four had each been proposed or accepted by both at some point, so the coordinator picked one
   value for each, and both signed off on the final vector.
   - The owner of the comparison fixed one rule: post-quantum coverage gets the highest weight,
     because quantum computing is advancing fast.
   - Appendix C shows how the weights moved round by round.
4. **Cells scored twice, independently, with evidence.** The same two experts scored all 360
   cells (12 protocols × 30 properties) without seeing each other's work.
   - They used the paper texts and the verified entries above, with a citation (file and line or
     section) for every cell that was not obvious.
   - They were told to be strict with vocdoni-wardens.
5. **Disagreements resolved by evidence, not by averaging.** Each expert received the other's
   scores and notes, and for every disputed cell had to accept, hold with a citation, or propose
   a level.
   - Recurring disputes were settled as explicit rules (listed below) and applied to every
     protocol alike.
   - The last 52 cells went to a coordinator proposal that both experts reviewed cell by cell.
     Astra's six objections were checked against the sources and accepted, and Fable confirmed
     them.
   - Every cell ended with both experts' agreement.
6. **One formula, plus gates.** The total is a weighted sum: High = 3, Medium = 2, Low = 1,
   None = 0, divided by the maximum of 300. Two properties are not averaged away: a published,
   unrepaired break, and a classical component in the integrity path. They act as gates, so
   such protocols are shown with their score but not ranked.

### Why this method

**It is the standard way to compare options against many criteria.** A weighted sum over
explicit criteria (multi-attribute scoring) is what procurement, certification and technology
assessments use when no option wins on every axis. Its advantages over the alternatives:

- **It is transparent and decomposable.** Every point of a total traces to one cell, one rubric
  level and one citation, and anyone can change a weight and recompute.
- **It keeps trade-offs visible.** The category scores sit next to the total, so a reader who
  cares about practicality more than privacy can see which protocol wins for them.
- **It does not let strengths hide disqualifiers.** Security breaks and classical components are
  gates outside the sum, so a fast but broken mixnet cannot outscore a sound one.

**Alternatives considered and rejected:**

| Alternative | Why it was not used |
|---|---|
| Holistic expert ranking | The first draft of this comparison ranked Karuta first, judging by feel. Its weighting of implementation and ballot size was implicit and could not be checked. Making the criteria explicit is what exposed that. |
| Unweighted count of properties | Treats "who can read the votes" like "which licence". It is kept below as a sensitivity check, and gives the same order. |
| AHP pairwise comparison | 30 criteria need 435 pairwise judgments, and pairwise answers are often inconsistent. It is no less subjective than direct weights and much harder to audit. |
| No aggregation (Pareto front only) | Needs no weights, but no protocol dominates, so it gives no answer. The category table serves readers who want this view. |
| Lexicographic (one criterion first) | One property would decide everything. Gates handle the true disqualifiers instead. |

**Its weak points are the subjective weights and self-scoring.** Both are addressed with
measurements rather than assertions: the agreement statistics below, and a sensitivity test
showing whether the ranking depends on the weights.

### How far the two experts agreed

Before any discussion, the two independent scorings matched on 270 of 360 cells (75%). That
gives Cohen's κ = 0.66, "substantial" agreement on the usual Landis–Koch scale. 331 cells (92%)
were within one level.

Most of the 90 differences came from a handful of reading questions, not from different
readings of the papers. The main ones were:
- how to score something a paper leaves unstated;
- whether a 2⁻⁸⁰ statistical term counts against the 100-bit floor;
- whether a known attack lowers only the parameters row.

Settling those as rules resolved most cells at once.

Both experts' first, independent scorings already put vocdoni-wardens first among the eligible
protocols: 64.0 for vocdoni-wardens and 63.0 for T-EVOLVE from Fable, and 66.3 and 59.0 from
Astra.

For DAVINCI v3-PQ the two independent scorings matched on 24 of 30 cells (69.7 from Fable,
67.3 from Astra). The six differences were settled by the precedents already set for the
other protocols, and both experts agreed to every cell.

### Decisions taken during scoring

Each was argued by both experts and applied to every protocol:

- **Unstated properties.** A property the paper does not state scores 0 and is printed as "?".
  On the trust rows (P1, V3, V4, T1, T2, T4) it counts as Low, because an unstated trust
  assumption means a trusted party.
- **Published breaks.** An applicable, unrepaired attack lowers the property it defeats, sets a
  "broken" flag, and removes the protocol from the ranking. It must apply to the version
  scored, and a repaired successor would be scored separately. Two breaks apply:
  - the BLM25 shuffle flaw, affecting ABGST21, ABGS23 and HSS-NTRU;
  - T-EVOLVE's executed construction of two valid openings of one commitment to different
    messages at EVOLVE's published parameters. This breaks EVOLVE, and Epoque, which reuses
    those parameters. T-EVOLVE notes that a larger modulus repairs it.
- **Proof strength is scored once.** Whether something is proven counts only in Q2 and Q3. P6,
  C1 and C2 score the mechanism and the attacker it covers. An informal claim with no named
  definition gets at most Medium on C1 and C2.
- **Post-quantum coverage left unspecified.** A protocol whose core is post-quantum but whose
  voter authentication is left abstract gets Medium on Q1, flagged "PQ-unspecified". Medium is
  exactly the case "an integrity or authentication component may be classical". A 0 would rank
  it below protocols whose integrity is known to be classical.
- **Statistical error terms.** Terms of 2⁻⁶⁴ or less per election that run online and cannot be
  ground offline do not lower Q4. This is standard practice for statistical security in MPC.
  The 100- and 128-bit bands apply to computational and grindable terms.
- **Phases and closes.** An authenticated phase transition by the paper's board or scheduler
  counts as the "close" for fairness (P5). Whether the board itself is realised is charged once,
  in T4.
- **Missing checks.** A missing individual check is the rubric's Low ("or no check"), not "?".
  Public code that could not be found counts as "not published" (F6 Low).
- **One mode per protocol.** Each protocol is scored in one mode across all rows: the paper's
  main presentation (ABGS23 with its trusted setup), and vocdoni-wardens in its verified mode
  with census eligibility.
- **T2 has weight 0.** It summarises P1, V3 and V4, so it is shown as a diagnostic only.

### Does the ranking depend on the weights?

The ranking of the eligible protocols was recomputed under eight alternative weight sets:

| Weight set | 1st | 2nd | 3rd | 4th | 5th |
|---|---|---|---|---|---|
| Agreed weights | wardens 67.0 | T-EVOLVE 59.7 | Karuta 52.7 | PQKryvos 51.3 | BHM20 46.7 |
| All weights equal | wardens 65.6 | T-EVOLVE 56.7 | Karuta 52.2 | PQKryvos 51.1 | BHM20 47.8 |
| All weights equal, T2 at 0 | wardens 64.4 | T-EVOLVE 57.5 | Karuta 52.9 | PQKryvos 51.7 | BHM20 48.3 |
| Fable's first proposal | wardens 68.3 | T-EVOLVE 60.3 | Karuta 54.0 | PQKryvos 52.3 | BHM20 47.7 |
| Astra's first proposal | wardens 64.0 | T-EVOLVE 55.7 | Karuta 51.3 | PQKryvos 47.3 | BHM20 45.0 |
| Without the owner's PQ rule (Q1 = 5) | wardens 66.3 | T-EVOLVE 58.7 | Karuta 53.0 | PQKryvos 51.3 | BHM20 46.3 |
| Unstated scored as Low everywhere | wardens 67.0 | T-EVOLVE 60.3 | Karuta 54.0 | PQKryvos 52.3 | BHM20 48.0 |
| Practicality weights ×3 | wardens 66.9 | Karuta 58.1 | T-EVOLVE 56.7 | PQKryvos 50.5 | BHM20 50.5 |
| Proof weights (Q2, Q3) ×3 | wardens 66.9 | T-EVOLVE 63.6 | PQKryvos 58.8 | Karuta 54.8 | BHM20 49.7 |

**First place does not depend on the weights.** Removing any single property does not change
it either. To pass vocdoni-wardens:
- T-EVOLVE would need the "security analysis" weight raised from 5 to 28;
- Karuta would need the ballot-flexibility or voter-cost weight raised by 44.

**The order of the other places does depend on what the reader values.** Weighting
practicality puts Karuta second, and weighting proofs moves PQKryvos up. The owner's PQ rule
changes no position.

### Limits of the score

- **It rates what each paper specifies and supports, not audited deployments.** A protocol whose
  paper leaves a part unstated loses points for that part, even if a later implementation fills
  it in. Karuta has 4 such cells and HSS-NTRU has 5.
- **The vocdoni-wardens authors scored their own protocol, and DAVINCI v3-PQ is also a Vocdoni
  design.**
  - Mitigations: both experts were told to be strict, the vocdoni-wardens worked example was
    re-checked rather than copied, and a second model family scored independently.
  - Evidence: the vocdoni-wardens cells were argued with citations to SPEC.md, and the
    sensitivity test shows its place does not hinge on any one weight.
  - An external human review would still be the stronger check.
- **The experts are AI models.** They are from different families and had to cite sources, but
  their judgement is not a substitute for peer review by cryptographers.
- **The scale has a floor.** A protocol at Low everywhere scores about 30, so the numbers rank
  protocols. They do not measure distance from perfection.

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

| Id | W | wardens | DAVINCI-PQ | T-EVOLVE | KMSS26 | ABGST21 | Karuta | PQKryvos | BNS25 | EVOLVE | BHM20 | Epoque | ABGS23 | HSS-NTRU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| P1 | 7 | H | H | M | M | L | M | M | M | M | M | L | M | M |
| P2 | 3 | L | L | L | L | L | ? | L | L | L | ? | L | L | ? |
| P3 | 1 | L | L | L | L | M | ? | L | L | L | ? | L | L | ? |
| P4 | 4 | L | L | L | L | L | L | L | L | L | L | L | L | L |
| P5 | 2 | H | H | H | H | M | H | H | H | H | H | H | M | M |
| P6 | 2 | H | H | H | H | H | M | H | M | L | H | H | H | M |
| P7 | 2 | M | M | M | M | M | L | H | M | M | L | M | L | L |
| V1 | 6 | – | M | – | – | M | – | – | – | – | – | M | – | – |
| V2 | 5 | M | M | M | M | M | L | L | M | M | L | M | M | L |
| V3 | 7 | H | H | H | H | L | H | M | M | L | M | L | L | L |
| V4 | 5 | H | H | M | L | M | ? | L | M | M | L | L | ? | ? |
| V5 | 2 | M | M | M | M | M | M | M | L | M | M | M | M | L |
| Q1 | 9 | H | M | H | M | H | M | M | M | M | M | M | M | M |
| Q2 | 4 | M | L | M | M | M | M | H | M | M | M | M | M | M |
| Q3 | 5 | M | M | H | M | M | M | H | M | H | M | H | M | M |
| Q4 | 4 | M | M | M | M | L | M | M | ? | L | L | L | L | L |
| C1 | 3 | – | – | – | – | – | – | – | – | – | – | – | – | – |
| C2 | 4 | L | M | – | – | M | – | – | – | – | – | – | L | – |
| T1 | 2 | H | L | H | M | L | M | M | ? | M | M | M | L | L |
| T2 | 0 | H | H | L | L | L | ? | L | L | L | L | L | L | L |
| T3 | 1 | M | H | M | H | L | M | M | M | M | M | M | M | M |
| T4 | 3 | M | M | L | M | M | L | L | L | L | L | L | ? | ? |
| A1 | 4 | M | M | M | M | L | M | L | M | L | L | L | L | L |
| A2 | 3 | L | H | L | H | M | L | L | L | L | L | L | M | L |
| F1 | 3 | M | M | M | L | H | H | H | M | M | H | L | H | H |
| F2 | 2 | M | ? | ? | H | M | H | ? | M | ? | H | ? | ? | ? |
| F3 | 2 | M | L | L | L | L | M | L | L | L | L | L | L | L |
| F4 | 1 | M | L | M | M | M | M | ? | L | M | H | ? | L | M |
| F5 | 3 | M | L | L | M | L | M | L | L | L | L | L | L | L |
| F6 | 1 | M | M | H | M | M | M | H | L | L | L | L | H | H |
| **Score** | | **67.0** | **65.7** | **59.7** | **57.7** | **57.0** | **52.7** | **51.3** | **47.7** | **46.7** | **46.7** | **46.3** | **46.3** | **40.0** |

### Scores by category

Each category score is out of 100. The last column counts the cells the paper leaves unstated.

| Protocol | Score | Privacy | Verifiability | PQ security | Coercion | Trust | Availability | Practicality | n/s |
|---|---|---|---|---|---|---|---|---|---|
| wardens | 67.0 | 71 | 67 | 80 | 19 | 78 | 52 | 67 | 0 |
| DAVINCI-PQ | 65.7 | 71 | 83 | 61 | 38 | 61 | 81 | 39 | 1 |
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


### Charts

The charts below draw the tables above; the tables remain the reference. In the labels, * marks a
protocol whose integrity is not post-quantum and † marks a broken one.

**Total score.** All 13 scored protocols. The scale has a floor of about 30.

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta horizontal
    title "Total score, 0 to 100 (* integrity not PQ, † broken)"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "ABGST21 †", "Karuta", "PQKryvos", "BNS25 *", "EVOLVE †", "BHM20", "Epoque †", "ABGS23 †", "HSS-NTRU †"]
    y-axis "Score" 0 --> 100
    bar [67.0, 65.7, 59.7, 57.7, 57.0, 52.7, 51.3, 47.7, 46.7, 46.7, 46.3, 46.3, 40.0]
```

**Category scores.** The five ranked protocols plus DAVINCI v3-PQ and KMSS26, on the
same 0 to 100 scale. Each chart is one category, so a protocol's profile reads across the
seven charts.

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta
    title "Privacy, category score 0 to 100"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "Karuta", "PQKryvos", "BHM20"]
    y-axis "Score" 0 --> 100
    bar [71, 71, 60, 60, 48, 63, 51]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta
    title "Verifiability, category score 0 to 100"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "Karuta", "PQKryvos", "BHM20"]
    y-axis "Score" 0 --> 100
    bar [67, 83, 60, 53, 47, 37, 37]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta
    title "PQ security and analysis, category score 0 to 100"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "Karuta", "PQKryvos", "BHM20"]
    y-axis "Score" 0 --> 100
    bar [80, 61, 88, 67, 67, 80, 61]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta
    title "Coercion, category score 0 to 100"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "Karuta", "PQKryvos", "BHM20"]
    y-axis "Score" 0 --> 100
    bar [19, 38, 0, 0, 0, 0, 0]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta
    title "Trust and decentralization, category score 0 to 100"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "Karuta", "PQKryvos", "BHM20"]
    y-axis "Score" 0 --> 100
    bar [78, 61, 61, 72, 50, 50, 50]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta
    title "Availability and censorship, category score 0 to 100"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "Karuta", "PQKryvos", "BHM20"]
    y-axis "Score" 0 --> 100
    bar [52, 81, 52, 81, 52, 33, 33]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta
    title "Practicality, category score 0 to 100"
    x-axis ["wardens", "DAVINCI-PQ *", "T-EVOLVE", "KMSS26 *", "Karuta", "PQKryvos", "BHM20"]
    y-axis "Score" 0 --> 100
    bar [67, 39, 44, 58, 81, 47, 67]
```


**Costs, as reported.** These come from the summary tables, measured by each paper on its own
hardware, so the bars show orders of magnitude, not exact ratios.
- **Record size:**
  - DAVINCI v3-PQ counts its 6.3 KB public package; the voter also uploads a 196 KB proof
    that is never published.
  - T-EVOLVE is an estimate for this comparison (187 to 205 KB).
  - wardens counts the full envelope with its STARK.
  - PQKryvos is left out because its total ballot size is not reported.
- **Voter time:**
  - T-EVOLVE is the upper end of its 24 to 47 ms range.
  - KMSS26 is measured at 128 servers.
  - DAVINCI v3-PQ is measured on a prototype circuit, not its final one.

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta horizontal
    title "Bytes one ballot adds to the record, KB"
    x-axis ["DAVINCI-PQ *", "BNS25 *", "KMSS26 *", "Karuta", "T-EVOLVE", "wardens"]
    y-axis "KB per ballot" 0 --> 700
    bar [6.3, 19.3, 74.8, 181.5, 196, 658]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2b6cb0"}}}}%%
xychart-beta horizontal
    title "Voter time to build a ballot, ms (as reported, different machines)"
    x-axis ["T-EVOLVE", "KMSS26 *", "Karuta", "wardens", "BNS25 *", "PQKryvos", "DAVINCI-PQ *"]
    y-axis "Milliseconds" 0 --> 1800
    bar [47, 109, 148, 155, 1075, 1500, 1710]
```

## Verdict: ranking

**Ranked** (post-quantum throughout and no published break):

1. **vocdoni-wardens: 67.0.** The highest privacy (71), trust (78) and verifiability (67) scores
   among the eligible protocols, an exact STARK, independent warden keys with no dealer, and the
   largest verified run.
   - It loses points on coercion (19): revoting is public and the voter can open its own
     commitments.
   - It loses points on availability (52): a single hub, and a freeze that needs 4 of 5
     wardens.
   - It has no cast-as-intended check and no everlasting privacy.
2. **T-EVOLVE: 59.7.** The highest post-quantum score (88), thanks to protocol theorems and a
   transparent setup.
   - It loses points on practicality (44): encryption, signatures and complaints are not built,
     and there is no measured complete ballot.
   - Its census is not fixed before voting, and its board is assumed honest.
3. **Karuta: 52.7.** The highest practicality score (81): small uploads, any ballot format, and
   built end to end.
   - It loses points because the paper does not specify voter authentication or an individual
     check. That leaves 4 cells unstated, and post-quantum coverage is unspecified.
   - It also publishes every ballot and assumes the board.
4. **PQKryvos: 51.3.** Tally-hiding, and the only High on the quantum proof model (Q2).
   - It needs every tallier.
   - Ballot validity is checked only by the assumed-honest board, which brings verifiability
     down to 37.
5. **BHM20: 46.7.** High on voter cost and infrastructure cost, with no zero-knowledge proofs.
   - Its verifiability rests on an honest auditor, and its trip-wire integrity bound is far
     below 100 bits.

**Not post-quantum throughout** (scores for information):

- **DAVINCI v3-PQ, 65.7.** 1.3 points below vocdoni-wardens, with a different profile:
  - **Verifiability 83 and availability 81** (vocdoni-wardens: 67 and 52): a Benaloh audit and
    proof-checked exclusions; permissionless sequencers and a contract instead of a single hub.
  - **PQ security 61 and practicality 39** (vocdoni-wardens: 80 and 67): its integrity is
    classical, it has no security analysis, and it is a draft with no end-to-end run.
  - **If its integrity path became post-quantum** (Q1 High) it would score 68.7. It has a
    stated migration path to direct on-chain STARK verification.
- **KMSS26 polling, 57.7.** Its public chain gives it the highest availability (81) and
  censorship (High) scores, shared with DAVINCI v3-PQ, but its commitments and proofs are
  classical, and it has no census.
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
coverage weighs most. With them, a complete PQ design with high trust scores ranks above a
mixnet with small ballots. A reader who cares most about ballot size, any-format ballots or
published theorems would put Karuta or T-EVOLVE first. The category scores show the trade-off.

**No protocol does well on coercion or long-term privacy.**
- Every protocol scores Low on everlasting privacy and None on receipt-freeness.
- The highest coercion category score is 38, reached only through hidden revoting (Medium on C2):
  - ABGST21, which is broken;
  - DAVINCI v3-PQ, whose integrity is not post-quantum.

**Changes that would raise the vocdoni-wardens score** (points at these weights):

- **Cast-as-intended (#4).** A Benaloh audit that holds against a malicious device moves V1 from
  None to High: +6.0.
- **Long-term privacy (#1 and #2).** Taking ciphertexts off the public log and making the
  commitments statistically hiding moves P4 from Low to Medium or High: +1.3 to +2.7.
- **Unlinkable credentials (#3).** Moves P2 from Low to High: +2.0.
- **A protocol-level proof (#5 and beyond).** Moves Q3 from Medium to High: +1.7.
- **Hidden or deniable revoting.** Moves C2 from Low to Medium: +1.3.

Together these could take vocdoni-wardens from 67 to about 80.

## Appendix A: scoring rubric

Wording is condensed from the scorers' rubric, with the agreed amendments to P6, C1 and C2.
"Low / None" lists the Low level and, where the rubric has one, the None level.

| Id | Property | Definition | High | Medium | Low / None |
|---|---|---|---|---|---|
| P1 | Ballot privacy: who must collude | Nobody learns how a voter voted beyond what the result reveals, unless a stated set of parties collude. | Needs collusion of at least t ≥ 2 of n independent authorities, t stated; holds against a malicious ballot box / bulletin board and against malicious (not only honest-but-curious) authorities | Threshold or split trust, but only against passive authorities, or only with an honest bulletin board, or with a trusted dealer who once held the key | One party (a single tallier, server or mixer) can read votes linked to voters |
| P2 | Ballot-identity unlinkability toward authorities | Whether the stored or published ballot is tied to a voter identity, and who can make the link. | Ballot unlinkable to the voter for everyone, credential issuer included (anonymous credential, ZK census membership, blind signature over an anonymous channel the paper specifies) | Pseudonymous: one authority (registrar, CSP) can link pseudonym to person, or pseudonyms link across elections | Ballot stored or published next to a public voter identifier |
| P3 | Participation privacy | Whether it stays hidden who voted, how often and when. | Hidden from the public and from any single authority (dummy ballots, anonymous casting plus hidden membership) | Hidden from the public, known to one authority | Public |
| P4 | Everlasting privacy | Whether vote secrecy survives a future break of every computational assumption, and toward whom. | Information-theoretic toward the public **and** toward fewer than a threshold of authorities (what they store included) | Practical everlasting privacy: public data is perfectly hiding or carries no identity; authority-held data is only computational | No everlasting privacy; the public transcript is protected by post-quantum assumptions only. **None**: the transcript is protected by classical assumptions (harvest now, decrypt later applies) |
| P5 | Fairness: no premature partial results (new) | Nobody learns a running or partial tally before the close. | No partial result without the same collusion threshold as P1; no sum or decryption can be produced before a certified close | One specific party can compute partial results (single tallier, last mixer, the opener in a blind-signature scheme) | Running tally visible, or votes opened as they arrive |
| P6 | Ballot independence / non-malleability (new) | A voter cannot cast a ballot related to another voter's (copy, replay, re-randomise) and so learn or bias it. | Context and casting-authorisation binding (or equivalent non-malleability) plus explicit duplicate handling defeats copying, replay and related-ballot attacks by malicious voters, with no discretionary trusted filter | A concrete defence that needs an extra trusted filter or a weaker stated adversary model (a known attack in the claimed model is Low) | Ballots are malleable or copies are accepted |
| P7 | Result disclosure (tally-hiding) (new) | How much beyond the winner the tally procedure publishes. Separates mixnets, homomorphic sums and FHE designs. | Only the declared result function (winner, seats, top-k) | Aggregate counts per option or field, no individual ballot | Every individual plaintext ballot is published (mixnet output); complex ballots then allow signature ("Italian") attacks |
| V1 | Cast-as-intended | The voter can check that the ballot built by the device encodes the intended choice. | Sound against a fully malicious voting device without trusting any other single component (cast-or-audit challenge, or an independent second device with a sound protocol) | A mechanism exists but its soundness needs a trusted component (return codes with trusted print/setup, a verification app that sees the randomness) | **None**: the device is trusted; the client only self-checks |
| V2 | Recorded-as-cast | The voter can check that the exact ballot is in the set that gets tallied. | Voter checks inclusion from public data; the receipt is binding (omission is provable to third parties); the board's uniqueness does not rest on one party; clash attacks excluded | Voter can check inclusion in the tallied set, but only after the close, or the receipt is not binding, or uniqueness rests on a quorum of the tallying authorities themselves | Only a server acknowledgement, or no check |
| V3 | Universal verifiability (tallied-as-recorded) | Anyone can check that the result is the correct count of the recorded ballots. | From public data only, with no secret material; sound even if every authority is corrupt (cryptographic assumptions only) | Verifiable, but soundness needs at least one honest authority or auditor, or a designated verifier, or covers only part of the pipeline (ballot validity or mixing left to authorities) | The talliers are trusted for the count |
| V4 | Eligibility verifiability | Anyone can check that every counted ballot comes from an eligible voter, at most one per voter. | Publicly checkable against a census fixed before voting; no party can add a voter or a ballot afterwards without detection | Publicly checkable signatures or credentials, but one issuer can mint voters during the election, or stuffing needs two parties to collude (registrar and ballot box) | The ballot box or one authority can add ballots undetected |
| V5 | Accountability and dispute resolution (new) | When a check fails, public evidence names the party at fault, and voter-versus-authority disputes can be settled. | Every protocol failure is attributable with publicly verifiable evidence, voter-versus-authority disputes included (binding receipts, proven exclusions) | Authorities' messages are signed and wrong outputs are attributable, but some disputes stay open (a voter cannot prove a dropped ballot, or an accusation is not proven) | Failures are detected at best, not attributed |
| Q1 | Post-quantum coverage of primitives | Whether every cryptographic component is post-quantum. | Every component is PQ: encryption/commitments, proofs, signatures, voter authentication, setup | Privacy-relevant components are PQ, but an integrity or authentication component is classical (a quantum attacker active during the election can forge; no retroactive privacy loss) | A classical component protects vote secrecy |
| Q2 | Adversary model of the proofs | Whether the security arguments hold against a quantum adversary. | Security shown against quantum adversaries: QROM (Fiat-Shamir included) or standard model | Classical-ROM proofs or bounds on post-quantum assumptions; no QROM treatment | Heuristic arguments only, or the model is not stated |
| Q3 | Strength of the security analysis | What is proven: the protocol, or only its parts. | Protocol-level theorems for privacy and verifiability in a named model, with reductions (machine-checked is a bonus to note) | Per-component statements only (ZK soundness, commitment hiding/binding, estimator figures), composition argued informally or assumed | No security argument beyond a description |
| Q4 | Concrete parameters and primitive maturity (new) | Whether a concrete parameter set is given, its security level, and how standard the primitives are. | Full parameter set with reproducible estimates, every component at 128-bit classical or NIST level 1 or above, assumptions standard (MLWE, MSIS, hash) | Parameters given, but the weakest component is between 100 and 128 bits, or an assumption is less studied (hint-MLWE variants, NTRU with unusual parameters, LPN at aggressive rates) | Weakest component below 100 bits, asymptotic parameters only, or a later attack invalidates them |
| C1 | Receipt-freeness | The voter cannot produce evidence that convinces a third party how they voted, even if willing. | A specified PQ instantiation stops a willing voter from producing convincing evidence even after revealing all local state and randomness, with no extra trust, stated against a named definition | Needs an untappable channel, a trusted re-randomiser or hardware, or is only deniability through revoting | **None**: the voter's randomness or receipt opens the ballot |
| C2 | Coercion resistance | A coerced voter can still vote freely and the coercer cannot tell: covers forced vote, forced abstention, randomisation and credential surrender. | JCJ-level counter-strategy against forced voting, forced abstention, randomisation and credential surrender in an explicit model, with the tally cost, stated against a named definition | Partial: hidden or deniable revoting, or a key change that trusts a coordinator | Plain public revoting. **None**: no measure |
| T1 | Setup and key generation (new) | How election keys and public parameters come to exist, and who could have learned a secret. | No shared secret exists (independent per-authority keys) or a dealerless, verifiable, post-quantum DKG; public parameters derived transparently from a hash | DKG that is only passively secure or n-of-n, or public-coin parameters whose generation the paper does not specify | Trusted dealer, a single key holder, or a setup with toxic waste |
| T2 | Single points of trust ("trustless level") | Whether any one party, acting alone, can break privacy, change the result, or add voters without detection. | No single party can do any of the three (the census authority deciding who is eligible does not count) | Exactly one single party can break exactly one of them, detectably or within a stated cap (typically a credential issuer) | A single party can break privacy or tally integrity |
| T3 | Decentralization of roles | How many independent operators run collection, storage and tally, and whether a coordinator stands above them. | Every role is distributed across independent operators with a threshold; no single coordinator | The tally is distributed with a threshold, but one coordinator, ballot box or organizer server sits in the path | One operator runs everything |
| T4 | Bulletin board assumption (new) | What the protocol assumes about the board or ballot box: consistency, append-only, no equivocation. | The board is realised by the protocol: threshold or BFT replicas, or a public chain, with a stated fault bound | One board operator, but its history is pinned by signatures or certificates of other parties so equivocation is detectable or bounded | An ideal append-only board is assumed and left unspecified |
| A1 | Robustness / guaranteed output (new) | The election still produces a correct result when some authorities fail or misbehave, or when voters send bad ballots. | Tolerates up to n − t faulty authorities, malicious ones included, in every phase; bad ballots and bad authority contributions are excluded with public proofs; no single party can force an abort | Tolerates crashes of a minority; a malicious authority, a flood of bad ballots or one coordinator can delay or abort (with identification), or one phase needs everyone | n-of-n: any single authority blocks the result, or a single bad ballot spoils the tally |
| A2 | Censorship resistance | No party can keep an eligible voter's ballot out of the count, or at least cannot do so without provable evidence. | Several independent entry points or a decentralized board; a ballot is recorded unless a threshold colludes | One entry point, but the voter holds binding evidence of submission, so censorship is provable to third parties | One entry point can drop ballots; the voter detects it at best and cannot prove it |
| F1 | Ballot expressiveness | Which election types the ballot format and the tally support. | Any ballot and any counting rule, elimination methods (IRV/STV) or write-ins included (mixnet reveal or general FHE circuit) | Additive tallies with configurable validity rules: approval, k-of-L, range/score, budget or quadratic cost, weights | Yes/no or 1-of-L only |
| F2 | Voter-device cost | Bytes the voter uploads and time to build ballot plus proofs on a commodity device. | ≤ 100 KB and ≤ 1 s on one commodity thread | ≤ 1 MB and ≤ 10 s | Above either bound. **n/s**: not measured |
| F3 | Scalability | Largest measured end-to-end election with all proofs, and how tally and audit cost grow with the number of voters. | Measured ≥ 10^6 ballots end to end with all proofs, or linear cost with ≤ 10 ms per ballot per authority **and** a measured run ≥ 10^5 | Linear cost, measured 10^3 to 10^5 with all proofs, extrapolation to 10^6 plausible | Measured below 10^3 or primitives only, superlinear cost, or a hard cap below 10^5 |
| F4 | Infrastructure cost | CPU, storage and bandwidth per ballot per authority, and for a public auditor. | ≤ 10 ms CPU and ≤ 100 KB stored or transferred per ballot per authority; commodity hardware | ≤ 1 s and ≤ 1 MB | Above either bound, or special hardware (GPU, hundreds of GB of RAM) |
| F5 | Feasibility and maturity of the implementation | How far the protocol is from running an election. | Used in a real election, or an externally audited end-to-end implementation | End-to-end prototype (network, persistence, client prover, tally, audit) with integrated benchmarks and tests | Benchmarks of cryptographic operations only. **None**: paper only |
| F6 | Openness of spec and code (new) | Whether the specification and the source are published, and under what terms. | Full specification and source under an OSI licence, benchmarks reproducible | Source available with restrictions, or code without a full specification | Not published |

**Scoring rules.**
- **Levels:** take the lower level when a cell falls between two, and say why.
- **Modes:** score the paper's main or secure mode.
- **Costs:** costs use the paper's own measurements, with hardware stated; no number means "?".

## Appendix B: why each protocol scored what it did

The main cells behind each total. The full cell-by-cell notes with citations are kept with the
scoring records.

- **vocdoni-wardens (67.0).**
  - **High** on:
    - privacy (fewer than θ wardens can learn nothing, even with a malicious hub);
    - fairness and ballot independence (context-bound signed packages, replay refused);
    - universal verifiability (full public audit; conditional on the stated extraction
      assumption);
    - eligibility (organizer-signed census fixed before voting);
    - PQ coverage;
    - setup (independent warden keys, transparent matrix and STARK).
  - **None** on cast-as-intended and receipt-freeness, and **Low** on coercion: revoting is
    public, and the voter can open its own commitments.
  - **Low** on:
    - unlinkability and participation privacy (public key-linked voter id);
    - everlasting privacy;
    - censorship (the single hub can drop a ballot before logging).
  - **Medium** on the proof model and analysis: no QROM, and no protocol theorem.
- **T-EVOLVE (59.7).**
  - **High** on:
    - universal verifiability and the security analysis (protocol theorems with every
      authority corrupt);
    - setup (public seed);
    - PQ coverage and openness (MIT).
  - **Medium** on privacy (needs an honest board) and on eligibility (PKI keys, no fixed
    census).
  - **Low** on the board, censorship and maturity: encryption, signatures and complaints are
    not built.
- **Karuta (52.7).**
  - **High** on:
    - universal verifiability (public checks hold even if every mixer and trustee colludes);
    - election types (any ballot);
    - voter cost (40.7 KB and 148 ms).
  - Four cells are unstated because the paper does not specify voter credentials: P2, P3, V4
    and T2. PQ coverage is Medium for the same reason.
  - **Low** on result disclosure (every ballot is published), recorded-as-cast (no individual
    check) and the board (assumed).
- **PQKryvos (51.3).**
  - **High** on:
    - result disclosure (tally-hiding);
    - the proof model (QROM claimed) and the analysis (KTV theorems);
    - election types and openness.
  - **Medium** on universal verifiability: its judge leaves ballot validity to the honest
    board.
  - **Low** on robustness (every tallier needed) and on eligibility (the board alone checks it).
- **BHM20 (46.7).**
  - **High** on election types, voter cost and infrastructure cost.
  - **Medium** on universal verifiability, which needs an honest auditor.
  - **Low** on:
    - parameters (trip-wire detection is far below 100 bits);
    - robustness (any mixer or auditor can abort);
    - maturity and openness.
- **DAVINCI v3-PQ (65.7, integrity not PQ).**
  - **High** on:
    - privacy (fewer than θ wardens);
    - fairness and ballot independence;
    - universal and eligibility verifiability (every step proven, census and PQ key map pinned
      at creation);
    - decentralization and censorship (permissionless sequencers, an Ethereum contract as
      coordinator).
  - **Medium** on:
    - cast-as-intended: a Benaloh audit, but a device holding the voter's key can later
      overwrite the vote invisibly;
    - coercion: hidden revoting;
    - PQ coverage: the BN254 wrapper, KZG and ECDSA key registration are classical.
  - **Low** on:
    - the proof model (no proofs, conjectured FRI bounds);
    - setup (the KZG and PLONK ceremonies leave toxic waste);
    - scalability, infrastructure and maturity (32 GB GPUs, a draft with component PoCs only).
  - Voter cost is unstated, because the final ballot circuit does not exist yet.
- **KMSS26 polling (57.7, integrity not PQ).**
  - **High** on fairness, decentralization and censorship, thanks to the public chain.
  - **Medium** on PQ coverage: Pedersen and Ristretto255 proofs are classical.
  - **Low** on eligibility (no census) and unlinkability.
- **Bonte–Nicolas–Smart (47.7, integrity not PQ).**
  - **Medium** on PQ coverage (pairing-based ballot proofs) and on universal verifiability
    (decryption is not publicly verifiable).
  - **Low** on infrastructure cost: it was benchmarked on a 512 GB machine.
- **ABGST21 (57.0, broken).**
  - It has the highest coercion score (38, shared with DAVINCI v3-PQ; hidden revoting) and
    return codes for cast-as-intended.
  - **Low** on universal verifiability (the shuffle flaw), privacy (the return-code generator
    learns revotes) and setup (a single key holder).
- **EVOLVE (46.7, broken).**
  - **Low** on universal verifiability and parameters: binding is broken at its published
    parameters.
  - **Low** on ballot independence: the proof does not bind the voter's identity, so a ballot
    can be copied under another identity. This is the scorer's reading of the paper; it was not
    executed.
  - **Low** on robustness (every authority needed).
  - **High** on the security analysis.
- **Epoque (46.3, broken).**
  - **High** on the analysis, and **Medium** on cast-as-intended (return codes).
  - **Low** on universal verifiability: it inherits EVOLVE's broken parameters.
  - **Low** on privacy: the return-code authority can learn votes.
- **ABGS23 (46.3, broken).**
  - **Low** on universal verifiability (the shuffle flaw) and setup (trusted setup in its main
    presentation).
  - **High** on election types and openness.
- **HSS-NTRU (40.0, broken).**
  - **Low** on universal verifiability (the shuffle flaw) and setup (a trusted dealer).
  - Five cells are unstated: unlinkability, participation privacy, eligibility, the board and
    voter cost.

## Appendix C: how the weights were agreed

Category totals (out of 100) in each round, and the weight of PQ coverage (Q1):

| Round | Privacy | Verifiability | PQ security | Coercion | Trust | Availability | Practicality | Q1 |
|---|---|---|---|---|---|---|---|---|
| Fable, first proposal | 24 | 26 | 17 | 5 | 9 | 7 | 12 | 5 |
| Astra, first proposal | 19 | 26 | 17 | 9 | 5 | 9 | 15 | 5 |
| Fable, round 1 | 21 | 25 | 21 | 6 | 6 | 8 | 13 | 9 |
| Astra, round 1 | 21 | 26 | 22 | 7 | 5 | 7 | 12 | 9 |
| **Agreed** | **21** | **25** | **22** | **7** | **6** | **7** | **12** | **9** |

**The main arguments:**
- **Q1:** the owner of the comparison fixed it as the single highest weight. Both experts then
  raised everlasting privacy (P4) and the quantum proof model (Q2) for the same reason.
- **Coercion:** Astra argued that a missing solution does not make coercion less important.
  Fable argued that no candidate reaches High, so a large weight mostly rewards plain revoting.
  They settled on 4 for C2.
- **Cast-as-intended:** Astra pointed to malicious devices as the central remote-voting threat.
  Fable noted that an audit layer can be added to most designs. They settled on 6.
- **T2:** both agreed it double-counts privacy, the tally and eligibility, so it has weight 0
  and stays as a diagnostic.
- **Practicality:** at 12 points in total. Costs improve with engineering; the security design
  of a protocol does not.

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
- Vocdoni. *DAVINCI v3-PQ: Post-Quantum Protocol Specification*, draft v1.6, 2026-11-10.
  https://spec.davinci.vote/v3-pq/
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
- Council of Europe. *Recommendation CM/Rec(2017)5 on standards for e-voting*, 2017.
- Swiss Federal Chancellery. *Ordinance on Electronic Voting (OEV/VEleS)*, SR 161.116, 2022.
- Cortier, Galindo, Küsters, Müller, Truderung. *SoK: Verifiability Notions for E-Voting
  Protocols*. S&P 2016, ePrint 2016/287.
- Bernhard, Cortier, Galindo, Pereira, Warinschi. *SoK: A Comprehensive Analysis of Game-Based
  Ballot Privacy Definitions*. S&P 2015, ePrint 2015/255.
- Küsters, Truderung, Vogt. *Accountability: Definition and Relationship to Verifiability*. CCS
  2010, ePrint 2010/236.
- Juels, Catalano, Jakobsson. *Coercion-Resistant Electronic Elections*. WPES 2005, ePrint
  2002/165.
- Benaloh, Tuinstra. *Receipt-Free Secret-Ballot Elections*. STOC 1994.
- Landis, Koch. *The Measurement of Observer Agreement for Categorical Data*. Biometrics 33(1),
  1977.
