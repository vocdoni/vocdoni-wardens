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
| **Epoque** (EuroS&P 2021) | one honest trustee, honest devices | relaxed (from EVOLVE) | not measured | not measured | not measured | as EVOLVE | protocol theorems, honest board | IBE only |
| **EVOLVE** (CCS 2017) | one honest authority | relaxed | 78 KB (original parameters, later shown invalid) | 8.5 ms | 2.9 ms (T-EVOLVE remeasure) | 18 KB and 0.15–0.22 s per voter per authority | classical ROM | C prototype, 11,000 voters |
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
  only, and a later paper showed its published parameters do not hold.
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

## Verdict: ranking

We ranked complete voting protocols on five criteria, in this order:

1. sound and PQ integrity;
2. how much trust privacy needs;
3. how much of the system is built and measured;
4. efficiency;
5. ballot flexibility.

Building blocks, designs without parameters and partly classical schemes are listed after the
ranking. We wrote this ranking about our own work, so read our place in it with that in mind.

1. **Karuta** (Kimura, Aranha, Acharya, ePrint 2026/3154). The best-rounded published PQ
   voting system.
   - A shuffle that avoids the known flaw, threshold trustees (one corrupt of four tolerated),
     small records, any ballot format, ROM proofs for mixing and decryption, and an end-to-end
     implementation.
   - Weak spots: heavy per-ballot work for authorities, full elections only up to 16,384
     ballots, no theorem for the whole protocol, no check for the voter, and every ballot made
     public.
2. **vocdoni-wardens.** The largest verified run reported here, no per-ballot tally material
   and rich ballot rules, built on PQ primitives only.
   - Held back by the lack of a protocol-level security theorem, large ballots and no
     cast-as-intended check. It is an unaudited prototype.
   - This place rests on criterion 3. A reader who puts proofs before implementation would
     place T-EVOLVE and PQKryvos above us.
3. **T-EVOLVE** (Alizadeh, Imamverdiyev, Huseynli, ePrint 2026/2500). Our architecture with
   smaller ballots and a theorem.
   - Held back by per-ballot tally proofs, simple ballots only, and no encryption or complaints
     built.
4. **PQKryvos** (Huber, Reisert, Küsters, PoPETs 2026). The most flexible results (IRV,
   Condorcet, tally hiding) and a claimed QROM proof for its proof system.
   - Held back by needing every tallier, slow proving and verification, and a partial
     implementation.
5. **Epoque** (Boyen, Haines, Müller, EuroS&P 2021). A PQ scheme with an end-to-end
   verifiability and accountability proof, plus return codes.
   - Held back by needing every trustee, an honest bulletin board and a mostly unbuilt system.
6. **BHM20** (Boyen, Haines, Müller, ESORICS 2020). Simple and very fast.
   - Verifiability rests on trusted auditors.
7. **EVOLVE** (del Pino, Lyubashevsky, Neven, Seiler, CCS 2017). Historically important, but
   superseded and with invalid published parameters.
8. **ABGS23 and HSS-NTRU.** Careful systems with measured numbers, but their shuffle proof is
   broken until the BLM25 fix is applied and measured.
9. **ABGST21 and its Helios port.** A single server sees every vote, and the shuffle is broken.

**Not ranked.**

- **Building blocks:** BLM25 (the shuffle fix, sizes only), FPSW25 and FWK22 (components).
- **Designs without parameters or proofs:** Costa et al., Kaim et al., FHE-JCJ, Chillotti et
  al., Goldhahn–Gjøsteen.
- **Integrity not PQ:** Bonte–Nicolas–Smart (the only implemented IRV count on encrypted
  ballots in this list), KMSS26 polling, de Perthuis–Peters.
- **Polling station only:** Haechi.
- **Single trustee and an unsettled soundness level:** HMM-LPN25.

**What would move us to first place:**

- a protocol-level security proof;
- a smaller ballot proof, through recursive aggregation or tuned FRI parameters;
- issues #1 to #5.

T-EVOLVE has a protocol theorem, and both T-EVOLVE and Karuta have smaller ballots.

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
