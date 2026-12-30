# ballot-sumcheck-proof specification

We specify the ballot-sumcheck-proof protocol for ballot validity. The proof establishes that the public ballot commitments admit a witness satisfying the election policy. We define the ballot relation, its arithmetization, and the prover and verifier algorithms.

**Notation.** $\mathbb{F}$ is a prime field whose multiplicative group contains a subgroup $H_N$ of every power-of-two order $N$ used below, and $\mathbb{K} = \mathbb{F}[u]/(u^2 - \delta)$ a quadratic extension, the field of every challenge. An element $a + u\,b \in \mathbb{K}$ is identified with its coordinates $(a, b) \in \mathbb{F}^2$. For $N = 2^n$, a vector $v \in \mathbb{F}^N$ is indexed by $x \in \{0,1\}^n$ through $x \mapsto \sum_k 2^k x_k$, low bit first, and

$$
\operatorname{eq}(z, x) = \prod_{k < n} \big(z_k x_k + (1 - z_k)(1 - x_k)\big),
\qquad
\tilde v(X) = \sum_{x \in \{0,1\}^n} \operatorname{eq}(X, x)\, v[x]
$$

are the equality indicator and the multilinear extension (MLE) of $v$. $\mathbf{1}_{<\ell}$ is the indicator of the first $\ell$ points of a cube. $\mathcal{H}$ denotes the hash function; every commitment and the Fiat–Shamir transcript use $\mathcal{H}$ and nothing else.

**Lattice parameters.** $\mathcal{R} = \mathbb{F}[X]/(X^d + 1)$ with $d$ a power of two; $\mathbb{F}$ contains a primitive $2d$-th root of unity $\psi$, so $X^d + 1 = \prod_{e < d} (X - \omega_e)$ over the odd powers $\omega_e$ of $\psi$ in a fixed order, and the *negacyclic NTT* of $f \in \mathcal{R}$ is $\hat f[e] = f(\omega_e) = \sum_{t < d} f[t]\, \omega_e^{\,t}$. The commitment matrix is $\hat A \in \mathcal{R}^{\eta \times m}$ and the row $\hat b \in \mathcal{R}^{m}$, both given in NTT form; $b$ denotes the coefficient form of $\hat b$, which clause 7 and the map of §3.4 read. $\beta$ is the shortness bound and $\operatorname{lift}$ maps an integer in $[-\beta, \beta]$ to its residue in $\mathbb{F}$.

## 1 The ballot relation

An election fixes the field count $n_f$, the interval $[\mathsf{min},\mathsf{max}]$, a set $\mathcal D$ of pairs of field indices required to differ, a cost exponent $e\in\{1,2,3\}$, and the lower cost bound $\mathsf{minSum}$. Pairwise distinctness corresponds to $\mathcal D=\{(a,b):0\le a<b<n_f\}$, and $\mathcal D=\varnothing$ imposes no distinctness condition. The public policy also specifies the functions $\mathsf{limit}(w)$ and $\mathsf{wt}(w)$ of the eligibility weight $w$. The former is either the constant $\mathsf{maxSum}$ or the identity, and the latter is either the constant $1$ or the identity. Below, $\mathsf{limit}$ and $\mathsf{wt}$ abbreviate the values of these functions at the public eligibility weight. Other public parameters are $\mathsf{maxWeight}$, the packing into $L$ lanes of $k_s$ slots of $B$ bits, the committee size $\nu$, the threshold $\theta$, and the matrix $(\hat A,b)$. The public ballot data include a commitment $(\hat t_{0,i},t_{1,i})$ for each $i<\nu$, with $\hat t_{0,i}\in\mathbb F^{\eta\times d}$ and $t_{1,i}\in\mathbb F^L$.

**Public input.**

$$
\mathsf{x} = \big(\mathsf{paramsDigest},\ \mathsf{pkgDigest},\ (\hat t_{0,i})_{i < \nu},\
(t_{1,i,l})_{i < \nu,\, l < L},\ \mathsf{weight}\big),
$$

which the verifier builds from the package, the voter's eligibility weight and its own policy.

**Witness.**

$$
\mathsf{w} = \big((v_j)_{j < n_f},\ (a_{l,k})_{l < L,\ 1 \le k < \theta},\ (r_i)_{i < \nu}\big),
\qquad r_i \in \mathbb{Z}^{m \times d}.
$$

**Relation $\mathcal{R}_{\mathrm{ballot}}$.** $(\mathsf{x}, \mathsf{w}) \in \mathcal{R}_{\mathrm{ballot}}$ iff

1. *(validity)* Every $v_j\in[\mathsf{min},\mathsf{max}]$, and $v_a\ne v_b$ for every $(a,b)\in\mathcal D$. The cost $\mathsf{cost}=\sum_j v_j^e$ lies in $[\mathsf{minSum},\mathsf{limit}(\mathsf{weight})]$.
2. *(packing)* $\mathsf{lane}_l=\sum_{j:\lfloor j/k_s\rfloor=l} \mathsf{wt}(\mathsf{weight})\,v_j\,2^{B(j\bmod k_s)}$.
3. *(weight)* $1 \le \mathsf{weight} \le \mathsf{maxWeight}$;
4. *(one polynomial per lane)* $s_{i,l} = \mathsf{lane}_l + \sum_{k=1}^{\theta - 1} a_{l,k}\, (i+1)^k$ for every $i < \nu$, $l < L$;
5. *(shortness)* every coefficient of every $r_i$ lies in $[-\beta, \beta]$;
6. *(commitment, first half)* $\hat t_{0,i}[k][e] = \sum_{j < m} \hat A_{k,j}[e]\, \hat r_{i,j}[e]$ for $k < \eta$, $e < d$, with $\hat r_{i,j}[e] = \sum_{t < d} r_{i,j}[t]\, \omega_e^{\,t}$;
7. *(commitment, second half)* $t_{1,i,l} = s_{i,l} + [X^l]\big(\textstyle\sum_{j < m} b_j\, r_{i,j}\big)$ in $\mathcal{R}$.

Clauses 5 to 7 say that $(s_i, r_i)$ is a *short opening* of party $i$'s commitment. The two digests are read by no clause: they bind the proof through its transcript so that a proof cannot be moved to another package or election.

## 2 Building blocks

### 2.1 Multilinear and Möbius forms

Sumcheck treats the witness as a multilinear polynomial. The Möbius transform gives a coefficient representation that also lets a univariate commitment scheme such as FRI authenticate the witness. The univariate binding argument in §3.6 first batches the claims at arbitrary multilinear points into a polynomial identity, then checks that identity at one univariate point using FRI openings. The multilinear binding route opens the witness directly at its final multilinear point.

For $v \in \mathbb{F}^N$ the *Möbius transform* $c = \mu(v)$ is defined per variable by $(v_0, v_1) \mapsto (v_0, v_1 - v_0)$, so that $v[x] = \sum_{i \subseteq x} c_i$ (bitwise inclusion) and

$$
\tilde v(X) = \sum_{i} c_i \prod_{k :\, i_k = 1} X_k .
$$

The *Möbius polynomial* of $v$ is the univariate $P_v(Y) = \sum_{i < N} c_i\, Y^i$. Substituting $X_k = Y^{2^k}$ in $\tilde v$ turns the monomial of $i$ into $Y^{\sum_k 2^k i_k} = Y^i$, so

$$
P_v(Y) = \tilde v\big(Y, Y^2, Y^4, \dots, Y^{2^{n-1}}\big).
$$

A univariate commitment scheme commits and opens $P_v$; a multilinear one opens $\tilde v$ directly. A Möbius opening at $\zeta$ is the multilinear opening at $(\zeta^{2^k})_k$, so the two forms are interchangeable at the interface.

*Aligned blocks.* If a block of $2^{m'}$ entries starts at index $\mathrm{id} \cdot 2^{m'}$ of $v$, then for $\sigma \in \mathbb{K}^{m'}$ the block's MLE at $\sigma$ is $\tilde v$ at the point $(\sigma, \mathrm{bits}(\mathrm{id}))$: the block-local variables followed by the block's address bits as constants. Every block of the witness vector below is aligned, so every block-level evaluation is one point evaluation of $\tilde w$.

*Closed forms.* The indicator of the first $\ell$ points of a $2^{m'}$-cube has the $O(m')$ closed form $\widetilde{\mathbf{1}_{<\ell}}(z) = \sum_{k :\, \ell_k = 1} (1 - z_k) \prod_{k' > k} \operatorname{eq}(\ell_{k'}, z_{k'})$, and $\sum_x f(x) = 2^{m'} \tilde f(\tfrac12, \dots, \tfrac12)$ for any multilinear $f$. The verifier uses both so that it never builds a table of size $2^{m'}$.

### 2.2 Sumcheck

Let $f : \mathbb{K}^s \to \mathbb{K}$ be a polynomial of degree at most $\mathrm{d}$ in each variable, given to the verifier as an expression in a few multilinear "columns". The prover claims $\sum_{x \in \{0,1\}^s} f(x) = C_0$. In round $i = 0, \dots, s-1$:

- the prover sends the univariate

  $$
  h_i(X) = \sum_{x' \in \{0,1\}^{s-i-1}} f(r_0, \dots, r_{i-1}, X, x')
  $$

  as its values at $\mathrm{d} + 1$ fixed nodes;
- the verifier checks $h_i(0) + h_i(1) = C_i$, samples $r_i \in \mathbb{K}$ and sets $C_{i+1} = h_i(r_i)$ by Lagrange interpolation on the nodes.

At the end the verifier must check $C_s = f(r_0, \dots, r_{s-1})$: it obtains the columns' values at $r$ (from the prover, bound later to the commitments) and evaluates the expression itself. A false claim survives with probability at most $s\,\mathrm{d} / \lvert \mathbb{K} \rvert$. The prover computes $h_i$ from tables of the columns, each halved per round by $T[x'] \leftarrow T[0, x'] + r_i\,(T[1, x'] - T[0, x'])$, in time linear in $2^s$.

### 2.3 Zero-checks and Libra masks

To prove that a family of constraints $C_1, \dots, C_M$ in the columns vanishes on every active row of the cube, with $\mathsf{act} : \{0,1\}^s \to \{0,1\}$ a public indicator, the verifier draws $\tau \in \mathbb{K}^s$ and $\gamma \in \mathbb{K}$ and the prover runs the sumcheck of

$$
F(x) = \operatorname{eq}(\tau, x)\,\mathsf{act}(x) \sum_{m} \gamma^{m}\, C_m(\text{cols}(x))
\qquad\text{with claim } \textstyle\sum_x F(x) = 0 .
$$

Since $\sum_x \operatorname{eq}(\tau, x) G(x) = \tilde G(\tau)$, the claim says $\tilde G(\tau) = 0$ for $G = \mathsf{act} \cdot \sum_m \gamma^m C_m$; if some constraint fails on some active row, $G \not\equiv 0$ on the cube except with probability $(M-1)/\lvert \mathbb{K} \rvert$ over $\gamma$, and then $\tilde G(\tau) \ne 0$ except with probability $s / \lvert \mathbb{K} \rvert$ over $\tau$. The round polynomials have degree $\deg C + 2$ in $X$: one from $\operatorname{eq}$, one from $\mathsf{act}$.

The round polynomials of a plain sumcheck leak information about the columns. A *Libra mask* is a random polynomial

$$
g(x) = c_0 + \sum_{i < s} \sum_{k=1}^{\mathrm{d}} c_{i,k}\, x_i^k,
\qquad
G_S := \sum_{x \in \{0,1\}^s} g(x) = 2^s c_0 + 2^{s-1} \sum_{i,k} c_{i,k}
$$

(as $x_i^k = x_i$ on the cube), whose coefficients the prover commits with the witness and whose sum $G_S$ it publishes. The sumcheck runs on $F + \lambda g$ with claim $\lambda G_S$, for a verifier challenge $\lambda$. Round $i$'s polynomial of $g$ is

$$
g_i(X) = 2^{s-i-1}\Big(c_0 + \sum_{j < i}\sum_k c_{j,k}\, r_j^k + \sum_k c_{i,k} X^k\Big)
+ 2^{s-i-2} \sum_{j > i}\sum_k c_{j,k},
$$

whose $X^1, \dots, X^{\mathrm{d}}$ coefficients are the fresh uniform $c_{i,k}$; with the constant term fixed by $h_i(0) + h_i(1) = C_i$, every round polynomial is uniform given the relation the verifier already checks. At the end the verifier needs $g(\sigma)$ and $G_S$; both are public linear functionals of the committed coefficients and are bound as linear claims (§2.4). The mask has the degree of the round polynomial it hides, so no coefficient of $h_i$ comes from the witness alone.

### 2.4 Linear claims

A *linear claim* on a committed vector $f \in \mathbb{F}^N$ is a pair $(A, c)$ with $A : \{0,1\}^n \to \mathbb{K}$ public and $c \in \mathbb{K}$, stating $\sum_x A(x) f(x) = c$. Four shapes occur:

- *point*: $A = \operatorname{eq}(z, \cdot)$, the statement $\tilde f(z) = c$;
- *sparse*: $A = \sum_j \kappa_j \operatorname{eq}(x_j, \cdot)$ for a few indices $x_j$ and coefficients $\kappa_j \in \mathbb{K}$, a public linear relation among a few cells;
- *prefix*: $A = \kappa \cdot \mathbf{1}_{<\ell}$ on an aligned block, a scaled block sum;
- *map*: for a public matrix $M \in \mathbb{F}^{2^a \times N}$ and a verifier challenge $\rho \in \mathbb{K}^a$, $A = \tilde M(\rho, \cdot) = \sum_{\text{out}} \operatorname{eq}(\rho, \text{out})\, M[\text{out}, \cdot]$ and $c = \tilde y(\rho)$ for a public $y \in \mathbb{F}^{2^a}$. Since $\sum_x \tilde M(\rho, x) f(x) = \widetilde{(Mf)}(\rho)$, the claim holds for random $\rho$ only if $Mf = y$, except with probability $a / \lvert \mathbb{K} \rvert$.

Every claim is known to the verifier through two quantities, $\tilde A(z)$ at any point $z$ and $\sum_x A(x)$, both computable in closed form without a table of size $N$. Claims on several columns are batched with fresh random weights into one claim per column; a false claim survives the batch with probability $1 / \lvert \mathbb{K} \rvert$.

### 2.5 LogUp

For a committed block $(w_x)_{x \in R}$ and a public table $T = (T_v)_{v < \lvert T \rvert}$ of distinct values, every $w_x$ lies in $T$ iff there are multiplicities $\mu \in \mathbb{F}^{\lvert T \rvert}$ with

$$
\sum_{x \in R} \frac{1}{\alpha - w_x} = \sum_{v} \frac{\mu_v}{\alpha - T_v}
$$

as rational functions of $\alpha$: the poles on the left are exactly the values taken, the right side has poles only at table values, and $\lvert R \rvert < p$ so no multiplicity wraps. A random $\alpha \in \mathbb{K}$ tests the identity with error $(\lvert R \rvert + \lvert T \rvert)/\lvert \mathbb{K} \rvert$. The identity is proved by committing the inverses as a column and running sumchecks on them (§3.3).

### 2.6 Hash-based polynomial commitment

A scheme $\mathsf{PCS}$ with $\mathsf{Commit}(v_1, \dots, v_c)$ for a round of columns $v_j \in \mathbb{F}^N$ (one Merkle root under $\mathcal{H}$ over an encoding of the columns, with uniform salts in every leaf) and an opening protocol that, for every committed column of every round, proves the value of $\tilde v_j$ at one point: a multilinear point $r \in \mathbb{K}^n$, or the Möbius value $P_{v_j}(\zeta)$ at $\zeta \in \mathbb{K}$. The instantiations in §3.9 are FRI (Möbius openings only), Basefold, Ligero and WHIR (both forms). Each is a Reed–Solomon proximity test with public rate and query parameters. The commitment scheme binds every committed column to a polynomial of degree at most $N$ (Möbius form) or to a multilinear polynomial in $n$ variables, and its soundness is the backend's. Every other error term in the protocol is a sumcheck or batching term, a small degree divided by $\lvert \mathbb{K} \rvert$.

## 3 The ballot-sumcheck-proof protocol

The proof establishes the existence of a single witness satisfying $\mathcal R_{\mathrm{ballot}}$ through three families of claims.

1. **Ballot validity (§3.2).** Each field lies in its allowed interval, the pairs in $\mathcal D$ differ, and the total cost lies in the prescribed interval. The verifier checks the public eligibility weight directly.
2. **Shortness (§3.3).** Every coefficient of each opening vector $r_i$ lies in $[-\beta,\beta]$. The LogUp identity expresses this as membership in the public shortness table.
3. **Packing, sharing, and commitment consistency (§3.4).** The ballot fields determine the packed lanes, each lane is the constant term of its sharing polynomial, and the resulting shares and short openings reproduce the public commitments. These equations form one linear map claim $Mw=y$.

The prover commits to the witness and auxiliary vectors in §3.1. Sections 3.5 and 3.6 collect the resulting linear claims and bind them to those commitments. Section 3.7 gives the message order and verification checks.

### 3.1 The committed vectors

**The witness vector $w \in \mathbb{F}^N$**, $N$ the smallest power of two that holds the blocks, in aligned blocks:

| block | content |
|---|---|
| $\mathsf{R}$ | $\operatorname{lift}(r_{i,j}[t])$ at index $(m i + j)\,d + t$: the unpadded prefix of $w$, $\nu m d$ entries |
| $\mathsf{A}$ | $a_{l,k}$ for $l < L$, $1 \le k < \theta$ |
| $\mathsf{V}$, $\mathsf{VLO}_c$, $\mathsf{VHI}_c$, $\mathsf{P2}$, $\mathsf{P3}$ | $v_j$; the bits of $v_j - \mathsf{min}$ and of $\mathsf{max} - v_j$; $v_j^2$ and $v_j^3$, as required by $e$ |
| $\mathsf{DIF}$, $\mathsf{INV}$ | $v_a - v_b$ and $(v_a - v_b)^{-1}$ for $(a,b)\in\mathcal D$ |
| $\mathsf{S}$ | $\mathsf{cost}$, then the bits $\mathsf{clo}_c$ of $\mathsf{cost} - \mathsf{minSum}$ and $\mathsf{chi}_c$ of $\mathsf{limit} - \mathsf{cost}$ |
| $\mathsf{MU}$ | the LogUp multiplicities $\mu_v$, $\lvert T \rvert$ live entries |
| $\mathsf{G}$ | the Libra mask coefficients for the sumchecks used by the policy, each $\mathbb{K}$ coefficient as two base cells |
| pads | uniform entries past the live rows of every block opened at a point (at least $[\mathbb{K} : \mathbb{F}] = 2$ per such block), in every alignment gap from $\mathsf{V}$ on, and in the second half of the $\mathsf{MU}$ block; $\mathsf{A}$ is read by the map claim only, never at a point, and its tail is zero |
| $\mathsf{PADW}$ | an aligned block of uniform entries at the end of $w$, at least $q_{\mathrm{clear}} + 2 \cdot 7$ long, where $q_{\mathrm{clear}}$ is the number of positions of one committed column the backend opens in the clear (§3.8) and $7$ the number of points $w$ or $h$ is opened at; $h$ carries a block of the same size at the same address |

The lane values are linear expressions in $v$ with public coefficients (§3.4). The bit widths come from the policy: $b = \mathrm{bitlen}(\mathsf{max} - \mathsf{min})$ bits for $\mathsf{VLO}$ and $\mathsf{VHI}$ ($\mathsf{VHI}$ absent when $\mathsf{max} - \mathsf{min} = 2^b - 1$, both absent when the width is $0$ or $1$), and $c = \mathrm{bitlen}(\mathsf{limit}_{\max} - \mathsf{minSum})$ for $\mathsf{clo}$ and $\mathsf{chi}$.

**The mask $Z = Z_0 + u\, Z_1$**, two uniform base columns $Z_0, Z_1 \in \mathbb{F}^N$ committed in the same round as $w$. Every value the PCS reveals is an evaluation of $\tilde Z$ plus an evaluation of $\tilde w$ or $\tilde h$ at the same point, so $Z$ masks the openings (§3.8).

**The inverse column $h \in \mathbb{F}^N$**, committed after the LogUp challenge $\alpha$. It is indexed by *groups* $g < N/2$, each a pair $(2g, 2g+1)$ of rows of $w$, and holds one $\mathbb{K}$ value per group as two base cells, $h(g) = h[g] + u\, h[N/2 + g]$:

$$
h(g) = \frac{1}{(\alpha - w_{2g})(\alpha - w_{2g+1})}\ \text{ on the live groups of } \mathsf{R},
\qquad
h(\mathrm{HT} + v) = \frac{\mu_v}{\alpha - T_v}\ \text{ for } v < \lvert T \rvert,
$$

where $\mathrm{HT}$ is the group address of the $\mathsf{MU}$ block and every other group is a fresh uniform sample. The lookup table is $T = \{\operatorname{lift}(z) : z \in [-\beta, \beta]\}$, padded with one more zero to a power of two $\lvert T \rvert$ (the duplicate only lets the multiplicity of $0$ split over two slots; the honest prover uses the first). The $\mathrm{HT}$ block has $2 \lvert T \rvert$ groups: the public $T$ column of `ZC-T` repeats the table over the inactive half, so that $\tilde T$ is defined on the whole block.

### 3.2 Ballot validity as zero-checks (clauses 1, 3)

The field and cost checks, and the distinctness check when required, use the zero-check of §2.3 over their respective cubes.

**`ZC-F`** over the $\mathsf{V}$-block cube, with $\mathsf{act}_F = \mathbf{1}_{< n_f}$ and columns $(v, \mathsf{vlo}_0, \dots, \mathsf{vhi}_0, \dots, p_2, p_3)$ read from the blocks at the same row:

$$
\mathsf{vlo}_c(\mathsf{vlo}_c - 1),\quad
\mathsf{vhi}_c(\mathsf{vhi}_c - 1),\quad
v - \mathsf{min} - \sum_c 2^c\, \mathsf{vlo}_c,\quad
\mathsf{max} - v - \sum_c 2^c\, \mathsf{vhi}_c,\quad
p_2 - v^2,\quad
p_3 - p_2\, v ,
$$

with the degenerate shapes $(v - \mathsf{min})(v - \mathsf{min} - 1)$ for a range of width $1$ and $v - \mathsf{min}$ for width $0$, and the power rows only where $e$ needs them.

**`ZC-P`** (if $\mathcal D\ne\varnothing$) over the $\mathsf{DIF}$-block cube, $\mathsf{act}_P = \mathbf{1}_{< |\mathcal D|}$, columns $(\mathsf{dif}, \mathsf{inv})$: $\mathsf{dif} \cdot \mathsf{inv} - 1$.

**`ZC-S`** over the $\mathsf{S}$-block cube, $\mathsf{act}_S = \mathbf{1}_{[1,\, 1 + 2c)}$ (the bit rows, not the cost cell), one column $s$: $s(s - 1)$.

Each constraint has degree $2$ in the columns, so the round polynomials have degree $4$. The relations that cross rows are linear with public coefficients and are *sparse claims* on $w$ (§3.5):

$$
\mathsf{cost} - \sum_j c_j = 0\ \ (c_j \in \{v_j, p_{2,j}, p_{3,j}\} \text{ by } e),\qquad
\mathsf{cost} - \sum_c 2^c\, \mathsf{clo}_c = \mathsf{minSum},\qquad
\mathsf{cost} + \sum_c 2^c\, \mathsf{chi}_c = \mathsf{limit},\qquad
\mathsf{dif}_{ab} - v_a + v_b = 0 .
$$

The policy bounds every honest value, power and sum far below $p/2$ and the bit widths are sized for the honest range only, so each field equation is an integer equation: a value outside its range would need a negative difference, whose residue is larger than any $b$- or $c$-bit number and so has no decomposition. The weight (clause 3) is a public value the verifier range-checks itself; it enters the proof only as a coefficient, in $\mathsf{limit}$ and in the packing map.

### 3.3 Shortness as a LogUp lookup (clause 5)

Three sumchecks tie $h$ to $w$ and $\mu$. `ZC-G` and `SC-SUM` run over the $n - 1$ group variables with the four columns $h_{\mathrm{lo}}(g) = h[g]$, $h_{\mathrm{hi}}(g) = h[N/2 + g]$, $w_{\mathrm{even}}(g) = w_{2g}$, $w_{\mathrm{odd}}(g) = w_{2g+1}$ and $\mathsf{act}_G = \mathbf{1}_{< \nu m d / 2}$, the live groups of $\mathsf{R}$; `ZC-T` runs over the variables of the $\mathrm{HT}$ block with columns $(\mathsf{ht}_{\mathrm{lo}}, \mathsf{ht}_{\mathrm{hi}}, \mu, T)$, $T$ public and $\mathsf{act}_T = \mathbf{1}_{< \lvert T \rvert}$:

$$
\begin{aligned}
\texttt{ZC-G}:&\quad \mathsf{act}_G(g)\,\Big(\big(h_{\mathrm{lo}} + u\, h_{\mathrm{hi}}\big)(g)\,(\alpha - w_{2g})(\alpha - w_{2g+1}) - 1\Big) = 0, \\
\texttt{ZC-T}:&\quad \mathsf{act}_T(v)\,\Big(\big(\mathsf{ht}_{\mathrm{lo}} + u\, \mathsf{ht}_{\mathrm{hi}}\big)(v)\,(\alpha - T_v) - \mu_v\Big) = 0, \\
\texttt{SC-SUM}:&\quad \sum_g \mathsf{act}_G(g)\,\big(h_{\mathrm{lo}} + u\, h_{\mathrm{hi}}\big)(g)\,\big(2\alpha - w_{2g} - w_{2g+1}\big) = S .
\end{aligned}
$$

`SC-SUM` is a plain sumcheck (weight $1$, no $\operatorname{eq}$) whose value $S$ the prover sends before the rounds; by partial fractions

$$
\frac{2\alpha - a - b}{(\alpha - a)(\alpha - b)} = \frac{1}{\alpha - a} + \frac{1}{\alpha - b},
$$

so with `ZC-G` its left side is $\sum_{x \in \mathsf{R}} 1/(\alpha - w_x)$. The right side of the LogUp identity is bound by the *prefix claim* $S = \sum_{v < \lvert T \rvert} h(\mathrm{HT} + v)$ on $h$ (coefficient $1$ on the low half of the block, $u$ on the high half), and `ZC-T` makes each $h(\mathrm{HT} + v)$ equal $\mu_v / (\alpha - T_v)$. Together the three sumchecks and the prefix claim are the identity of §2.5, so every entry of $\mathsf{R}$ is the lift of an integer in $[-\beta, \beta]$. `ZC-G`'s constraint has degree $3$ in the columns, so its round polynomials have degree $5$; the other two have degree $4$. Sharing one inverse per pair halves the length of $h$ and removes one sumcheck variable.

### 3.4 The lattice half as one linear map (clauses 2, 4, 6, 7)

Clause 6 reads, slot by slot, and clause 7, coefficient by coefficient:

$$
\hat t_{0,i}[k][e] = \sum_{j<m}\sum_{t<d} \underbrace{\hat A_{k,j}[e]\,\omega_e^{\,t}}_{M[(i,k,e),\ \mathsf{R}(i,j,t)]}\, r_{i,j}[t],
\qquad
t_{1,i,l} = \sum_{k=1}^{\theta-1} \underbrace{(i+1)^k}_{M[(i,l),\ \mathsf{A}(l,k)]} a_{l,k}
+ \sum_{j : \lfloor j/k_s \rfloor = l} \underbrace{\mathsf{wt}\, 2^{B (j \bmod k_s)}}_{M[(i,l),\ \mathsf{V}(j)]} v_j
+ \sum_{j,t} \underbrace{\operatorname{sgn}(l,t)\, b_j[(l-t) \bmod d]}_{M[(i,l),\ \mathsf{R}(i,j,t)]}\, r_{i,j}[t],
$$

with $\operatorname{sgn}(l, t) = -1$ when $t > l$ (the wrap through $X^{d} = -1$) and $+1$ otherwise. So clauses 2, 4, 6 and 7 for all parties together are one public linear system

$$
M\, w = y,
\qquad
y = \big(\hat t_{0,0}, \dots, \hat t_{0,\nu-1},\ t_{1,0}, \dots, t_{1,\nu-1}\big)
\in \mathbb{F}^{\nu \eta d + \nu L},
$$

$M$ block-diagonal on $\mathsf{R}$, shared on $\mathsf{A}$ and $\mathsf{V}$, zero on every other block, and $y$ zero-padded to length $2^{a}$. It is checked as the *map claim* of §2.4, $\sum_x \tilde M(\rho, x)\, w(x) = \tilde y(\rho)$, for a verifier challenge $\rho \in \mathbb{K}^a$ drawn after $w$ is committed.

Nothing of the NTT is committed. The prover tabulates $\tilde M(\rho, \cdot)$ over the cube: on $\mathsf{R}(i, j, \cdot)$ the $\hat t_0$ part is $t \mapsto \sum_e \big(\sum_k \operatorname{eq}(\rho, (i,k,e))\, \hat A_{k,j}[e]\big)\, \omega_e^{\,t}$, one transposed negacyclic NTT of length $d$ per $(i, j)$. The verifier evaluates $\tilde M(\rho, \sigma)$ at any $\sigma \in \mathbb{K}^n$ in closed form. Writing $\sigma = (\sigma_{\mathrm{lo}}, \sigma_{\mathrm{mid}}, \sigma_{\mathrm{tail}})$ with $\log_2 d$ variables for $t$, $\lceil \log_2 \nu m \rceil$ for $(i, j)$ and the block-selecting tail,

$$
\sum_{t < d} \operatorname{eq}(\sigma_{\mathrm{lo}}, t)\, \omega_e^{\,t}
= \prod_{\beta' < \log_2 d} \big((1 - \sigma_{\mathrm{lo},\beta'}) + \sigma_{\mathrm{lo},\beta'}\, \omega_e^{\,2^{\beta'}}\big)
=: V(e, \sigma_{\mathrm{lo}}),
$$

so the $\hat t_0$ contribution is $\sum_{i,j} \operatorname{eq}(\sigma_{\mathrm{mid}}, m i + j) \sum_e V(e, \sigma_{\mathrm{lo}}) \sum_k \operatorname{eq}(\rho, (i,k,e))\, \hat A_{k,j}[e]$, $O(\nu\, \eta\, m\, d)$ field operations, and the $t_1$, $\mathsf{A}$ and $\mathsf{V}$ contributions are short sums over their live entries weighted by $\operatorname{eq}$. The verifier also evaluates $\tilde y(\rho) = \sum_{\text{out}} \operatorname{eq}(\rho, \text{out})\, y[\text{out}]$ from the public values. With the univariate binding it further needs $\sum_x \tilde M(\rho, x) = N\, \tilde M(\rho, (\tfrac12, \dots, \tfrac12))$, one more closed-form call.

### 3.5 The claim list

After the six sumchecks the verifier holds, for each, the point $\sigma$ it ended at, the prover's claimed column values at $\sigma$, the mask value $g(\sigma)$ and the mask sum $G_S$. It has already checked each final round value against

$$
\operatorname{eq}(\tau, \sigma)\, \widetilde{\mathsf{act}}(\sigma) \sum_m \gamma^m C_m(\text{values}) + \lambda\, g(\sigma)
$$

(with weight $1$ instead of $\operatorname{eq}(\tau, \sigma)$ for `SC-SUM`, and the public $\tilde T(\sigma_T)$ computed by the verifier itself for `ZC-T`), so the remaining task is to show that those values are the committed columns' values. Every one is a linear claim:

*On $w$.*

- For `ZC-F`, `ZC-P`, `ZC-S`: one point claim per column, at $(\sigma, \mathrm{bits}(\text{block}))$.
- For `ZC-G` and `SC-SUM`: the two point claims $\tilde w(0, \sigma) = w_{\mathrm{even}}$, $\tilde w(1, \sigma) = w_{\mathrm{odd}}$ (the pair bit is the low variable).
- For `ZC-T`: the point claim on $\mathsf{MU}$ at $(\sigma_T, \mathrm{bits}(\mathsf{MU}))$.
- For every sumcheck: two sparse claims on $\mathsf{G}$ with $\mathbb{K}$ coefficients, $g(\sigma) = c_0 + \sum_{i,k} c_{i,k} \sigma_i^k$ and $G_S = 2^s c_0 + 2^{s-1} \sum c_{i,k}$, each coefficient read as $\mathrm{cell}_{\mathrm{lo}} + u\, \mathrm{cell}_{\mathrm{hi}}$.
- The four ballot relations of §3.2 as sparse claims, and the map claim of §3.4.

*On $h$.*

- For `ZC-G` and `SC-SUM`: $\tilde h(\sigma, 0) = h_{\mathrm{lo}}$, $\tilde h(\sigma, 1) = h_{\mathrm{hi}}$ (the half bit is the top variable).
- For `ZC-T`: the same two at $((\sigma_T, \mathrm{bits}(\mathrm{HT})), b)$.
- The prefix claim $\sum_{v < \lvert T \rvert} h(\mathrm{HT} + v) = S$.

*On $Z$.* One point claim $\tilde Z(\zeta_1) = \delta_Z$ at a fresh $\zeta_1 \in \mathbb{K}^n$, where $\tilde Z = \tilde Z_0 + u\, \tilde Z_1$. Its role is masking, not soundness (§3.8).

### 3.6 Binding the claims to the commitments

With verifier weights $\gamma_M, \gamma_Z$ and one $\gamma_m$ per claim, the list collapses to one identity over the cube,

$$
\sum_{x \in \{0,1\}^n} \Big[ W_w(x)\, w(x) + W_h(x)\, h(x) + W_Z(x)\, Z(x) \Big] = C,
$$

$$
W_w = \gamma_M\, \tilde M(\rho, \cdot) + \sum_{m \in \text{w-claims}} \gamma_m A_m,\quad
W_h = \sum_{m \in \text{h-claims}} \gamma_m A_m,\quad
W_Z = \gamma_Z \operatorname{eq}(\zeta_1, \cdot),\quad
C = \gamma_M\, \tilde y(\rho) + \sum_m \gamma_m c_m + \gamma_Z\, \delta_Z .
$$

Two ways to prove it, chosen by the backend.

**Multilinear binding (`U-LIN-ML`, with Basefold, Ligero or WHIR).** The identity is a sumcheck of degree $2$ per variable over the four base columns $w, h, Z_0, Z_1$ with weights $W_w, W_h, W_Z, u\, W_Z$: $n$ rounds of three values each, ending at $r \in \mathbb{K}^n$ with a running claim $C_n$. The prover reports $\tilde w(r), \tilde h(r), \tilde Z_0(r), \tilde Z_1(r)$ and the verifier checks

$$
C_n = \tilde W_w(r)\, \tilde w(r) + \tilde W_h(r)\, \tilde h(r) + \tilde W_Z(r)\, \tilde Z(r),
$$

evaluating every $\tilde W(r)$ in closed form: $\tilde M(\rho, r)$ by §3.4, each point claim as $\operatorname{eq}(z, r)$, each sparse claim as $\sum_j \kappa_j \operatorname{eq}(x_j, r)$, the prefix claim by the prefix closed form, and $\tilde W_Z(r) = \gamma_Z \operatorname{eq}(\zeta_1, r)$. Then the PCS opens the four columns at $r$ and the verifier checks the opened values equal the four reported ones. The opened values are absorbed before the backend draws its batching challenge, so each column's value is fixed before the columns are combined.

**Univariate binding (`U-LIN`, with FRI).** FRI opens Möbius values, so the same identity is written as a sum over $H_N$. For a weight vector $W$ define $E_W$ as the unique polynomial of degree $< N$ with

$$
\sum_{Y \in H_N} E_W(Y)\, P_v(Y) = \sum_x W(x)\, v(x) \quad \text{for every } v .
$$

Writing $c = \mu(v)$, the orthogonality $\sum_{Y \in H_N} Y^{i} Y^{j} = N\,[i + j \equiv 0 \bmod N]$ and $v(x) = \sum_{i \subseteq x} c_i$ give $\sum_x W(x) v(x) = \sum_i c_i \hat W_i$ with $\hat W_i = \sum_{x \supseteq i} W(x)$, hence

$$
E_W(Y) = \frac{1}{N}\Big(\hat W_0 + \sum_{i \ge 1} \hat W_i\, Y^{N - i}\Big)
= \frac{1}{N}\Big((1 - Y^N)\, \hat W_0 + Y^N \sum_{i} \hat W_i\, Y^{-i}\Big).
$$

The last sum is $\sum_x W(x) \prod_{k : x_k = 1} (1 + Y^{-2^k}) = \sum_x W(x) \prod_k (1 + x_k Y^{-2^k})$, and since for $x_k \in \{0, 1\}$ the factor $(1 + x_k Y^{-2^k})$ equals $(2 + Y^{-2^k}) \operatorname{eq}(z^\star_k, x_k)$ with $z^\star_k = (1 + Y^{-2^k})/(2 + Y^{-2^k})$,

$$
E_W(\zeta) = \frac{1}{N}\Big[(1 - \zeta^N) \sum_x W(x) + \zeta^N \prod_{k < n} \big(2 + \zeta^{-2^k}\big)\, \tilde W(z^\star)\Big],
\qquad z^\star_k = \frac{1 + \zeta^{-2^k}}{2 + \zeta^{-2^k}} .
$$

So the verifier can evaluate $E_W(\zeta)$ for every weight vector from the two quantities it knows about each claim, $\sum_x A(x)$ and $\tilde A(z^\star)$. The identity becomes $\sum_{Y \in H_N} p(Y) = C$ for $p = E_{W_w} P_w + E_{W_h} P_h + E_{W_Z} P_Z$, $\deg p \le 2N - 2$. The prover computes the *Aurora decomposition*: $p = p_{\mathrm{lo}} + Y^N p_{\mathrm{hi}}$, $q := p_{\mathrm{hi}}$, $\bar r := p_{\mathrm{lo}} + p_{\mathrm{hi}}$ (so $p \equiv \bar r \bmod Z_H$, $Z_H = Y^N - 1$), and since $\sum_{H_N} \bar r = N \bar r_0$ the claim is $\bar r_0 = C/N$ and $\bar r = C/N + Y\, g$ with $g = (\bar r - \bar r_0)/Y$, $\deg g \le N - 2$:

$$
p = q\, Z_H + Y\, g + C/N .
$$

The prover commits $q$ and $g$ as $\mathbb{K}$-polynomials (two base columns each, the hypercube vectors whose Möbius polynomials are the coefficient vectors). The verifier draws $\zeta$, receives the Möbius values of all columns at $\zeta$ from the PCS and checks

$$
E_{W_w}(\zeta) P_w(\zeta) + E_{W_h}(\zeta) P_h(\zeta) + E_{W_Z}(\zeta) P_Z(\zeta)
= q(\zeta)\,(\zeta^N - 1) + \zeta\, g(\zeta) + C/N .
$$

Soundness needs $\deg g \le N - 2$: $\sum_{Y \in H_N} Y g(Y) = N g_{N-1}$, so a $g$ of degree $N - 1$ absorbs any mismatch of $C$ ($g' = g + \delta' Y^{N-1}$, $q' = q - \delta'$, $C' = C - N \delta'$). The PCS alone bounds a committed column at degree $\le N$. The prover therefore also commits $s = Y^2 g - c\, Z_H$ with $c = g_{N-2}$, sends $c$ before $\zeta$, and the verifier checks the *degree gate*

$$
s(\zeta) = \zeta^2 g(\zeta) - c\,(\zeta^N - 1):
$$

if $\deg g \ge N - 1$ then $\deg(Y^2 g - c Z_H) \ge N + 1$, which no committed column can have, so the identity at random $\zeta$ fails except with probability $O(N)/\lvert \mathbb{K} \rvert$.

### 3.7 The protocol

The transcript is Fiat–Shamir over a hash chain built on $\mathcal{H}$. It first absorbs a domain separator, the version byte of the backend profile, the two public digests and $\mathsf{weight}$. Each sumcheck and the binding are preceded by a label, and each sumcheck absorbs its claim before its first round. The $\hat t_0$ and $t_1$ values are not absorbed: $\mathsf{pkgDigest}$ covers the package that carries them and the verifier reads them from that package, so every challenge binds them through the digest. Every message below is absorbed before the next challenge is squeezed.

**Prover** $\mathsf{P}(\mathsf{x}, \mathsf{w})$:

1. *Witness and masks.* Form $w$ as in §3.1, with lookup multiplicities $\mu_v=|\{x\in\mathsf{R}:w_x=T_v\}|$. Sample the Libra masks and padding from the indicated fields and choose $Z_0,Z_1$ independently and uniformly in $\mathbb F^N$.
2. *Round 1.* $\mathsf{cm}_1 = \mathsf{PCS.Commit}(w, Z_0, Z_1)$. Absorb $\mathsf{cm}_1$ and the mask sums $G_S$. Squeeze $\rho \in \mathbb{K}^a$.
3. *Ballot zero-checks.* For `ZC-F`, `ZC-P` (if $\mathcal D\ne\varnothing$), `ZC-S` in turn: squeeze $\tau, \gamma, \lambda$; run the Libra-masked sumcheck of §2.3 (absorbing the claim $\lambda G_S$, each round's values before its challenge, and the final value); absorb the column values at $\sigma$. Squeeze $\alpha$.
4. *Round 2.* Define $h$ by the rational expressions in §3.1. Abort if any denominator is zero. $\mathsf{cm}_2 = \mathsf{PCS.Commit}(h)$; absorb it.
5. *Lookup sumchecks.* `ZC-G` and `ZC-T` as in step 3; then `SC-SUM`: absorb $S = \sum_{v} h(\mathrm{HT} + v)$, squeeze $\gamma, \lambda$, run the masked plain sumcheck with claim $S + \lambda G_S$, absorb the column values.
6. *Mask point.* Squeeze $\zeta_1 \in \mathbb{K}^n$; absorb $\delta_Z = \tilde Z_0(\zeta_1) + u\, \tilde Z_1(\zeta_1)$.
7. *Batch weights.* Squeeze $\gamma_M, \gamma_Z$, then one $\gamma_m$ per $w$-claim and per $h$-claim of §3.5 in a fixed order. Tabulate $W_w, W_h, W_Z$ and compute $C$.
8. *Binding.* Either (multilinear) run the collapse sumcheck of §3.6, absorbing three values per round and squeezing $r_i$, then $\mathsf{PCS.Open}(\{w, Z_0, Z_1\}, \{h\};\ r)$; or (univariate) compute $E_{W_w}, E_{W_h}, E_{W_Z}$ as coefficient vectors, the products with $P_w, P_h, P_Z$ in $\mathbb K[Y]$, the decomposition $(q, g, s, c)$, $\mathsf{cm}_3 = \mathsf{PCS.Commit}(q_0, q_1, g_0, g_1, s_0, s_1)$, absorb $\mathsf{cm}_3$ and $c$, squeeze $\zeta$, and $\mathsf{PCS.Open}(\{w, Z_0, Z_1\}, \{h\}, \{q_0, \dots, s_1\};\ \zeta)$. The backend absorbs its own messages and squeezes its own challenges from the same sponge.
9. *Output.* The commitments, the mask sums, every sumcheck's round values, final value, column values and $g(\sigma)$, $\delta_Z$, $S$, the opened values, the binding data (the collapse rounds, or $\mathsf{cm}_3$, its opened values and $c$) and the backend's opening proof.

**Verifier** $\mathsf{V}(\mathsf{x}, \pi)$:

1. Check $\mathsf{weight}\in[1,\mathsf{maxWeight}]$ and that it equals the weight field of the package, and interpret $\pi$ according to the message spaces fixed by the public parameters.
2. Replay steps 2 to 7 of the prover on the transcript, squeezing the same challenges. For each sumcheck, check $h_i(0) + h_i(1) = C_i$ in every round, fold $C_{i+1} = h_i(r_i)$, and check the final value against $\operatorname{eq}(\tau, \sigma)\, \widetilde{\mathsf{act}}(\sigma) \sum_m \gamma^m C_m(\text{values}) + \lambda g(\sigma)$ with $\widetilde{\mathsf{act}}$ by the prefix closed form; for `ZC-T` also check the claimed $T$-column value against $\tilde T(\sigma_T)$. Assemble the claim list of §3.5 and $C$, using $\tilde y(\rho)$ from the public values.
3. *Multilinear:* fold the collapse rounds from $C$ to $C_n$ at $r$, evaluate every $\tilde W(r)$ in closed form and check $C_n = \tilde W_w(r) \tilde w(r) + \tilde W_h(r) \tilde h(r) + \tilde W_Z(r) \tilde Z(r)$ on the opened values; then $\mathsf{PCS.Verify}$ of the openings at $r$. *Univariate:* absorb $\mathsf{cm}_3$ and $c$, squeeze $\zeta$, compute $z^\star$ and the $E_W(\zeta)$ of every weight vector from the claims' sums and $\tilde A(z^\star)$, check the identity and the degree gate of §3.6, then $\mathsf{PCS.Verify}$ of the openings at $\zeta$.
4. Accept if every check passes.

### 3.8 Security

**Completeness** is algebraic: §3.4 rewrites clauses 6 and 7 with $X^{d} = -1$; an honest $\mathsf{R}$ lies in $T$ so the LogUp identity holds for every $\alpha$ with the prover's $\mu$; the Aurora decomposition exists with $\deg g \le N - 2$ because $\deg p \le 2N - 2$.

**Knowledge soundness.** Given an accepting prover, the PCS extractor yields $w, Z, h$ (and $q, g, s$) as the committed polynomials. If the batched identity holds for random weights, every claim holds on its own except with probability $(\#\text{claims} + 1)/\lvert \mathbb{K} \rvert$. Then: the point claims make the sumchecks' final checks statements about the committed columns, so each sumcheck's zero (or sum) statement holds up to its $s\,\mathrm{d} / \lvert \mathbb{K} \rvert$ and $(s + M)/\lvert \mathbb{K} \rvert$ terms; `ZC-G`, `ZC-T`, `SC-SUM` and the prefix claim give the LogUp identity at $\alpha$, hence $\mathsf{R} \subset T$ (error $(\nu m d + \lvert T \rvert)/\lvert \mathbb{K} \rvert$ over $\alpha$); the map claim gives $M w = y$ (error $a / \lvert \mathbb{K} \rvert$ over $\rho$), which is clauses 2, 4, 6, 7 for the extracted $v, a, r$; `ZC-F`, `ZC-P`, `ZC-S` and the four sparse claims give clause 1 as integer statements; the verifier's own range check gives clause 3. Hence the extracted witness satisfies $\mathcal{R}_{\mathrm{ballot}}$. Every field term is a small degree over $\lvert \mathbb{K} \rvert$; the security level of an instantiation is set by the backend's proximity test (§3.9).

**Non-malleability.** The challenges depend on the digests and the weight, so a proof verifies only against the package and weight it was made for; moving it to another package requires a fresh proof, hence the witness.

**Honest-verifier zero knowledge.** Three independent masks cover three disjoint reveal sets. (i) The Libra masks make every round polynomial of every sumcheck uniform given the consistency relation (§2.3). (ii) Every value the binding exposes on the batched columns, the collapse round values, $\delta_Z$, the opened values and the backend's own round values, is an evaluation of $\tilde Z$ (with a fresh $\operatorname{eq}$ weight) plus the corresponding evaluation of $\tilde w$ or $\tilde h$; the $\operatorname{eq}$ vectors of these observations have full rank over $\mathbb{K}$ minus exactly the $2n + 1$ sumcheck relations the verifier recomputes, so with $Z$ uniform the observations are uniform subject to those relations. The leaves a query opens hold the columns separately, so a queried position of the codeword of $w$ or $h$ is revealed in the clear: it is a public linear functional of the column with full support, and the uniform $\mathsf{PADW}$ (or $h$-random) block makes the revealed positions jointly uniform as long as their number stays under the block's size, which the layout rule of §3.1 enforces ($q_{\mathrm{clear}}$ is $t\,2^{k}$ for FRI and Basefold, $t\,2^{k_0} + 2$ for WHIR and $0$ for Ligero, whose row pads already randomize every opened symbol). (iii) Every column value revealed at a sumcheck point $\sigma$ is $\sum_{\text{live}} \operatorname{eq}(\sigma, x) w_x + \sum_{\text{pads}} \operatorname{eq}(\sigma, x)\, p_x$; a $\mathbb{K}$ value is $[\mathbb{K} : \mathbb{F}]$ base equations, and as many uniform base pads whose $\operatorname{eq}$ weights are $\mathbb{F}$-independent solve them for any live values, so the reveal is uniform in $\mathbb{K}$. The Merkle leaves carry uniform salts. A simulator draws each reveal class as uniform, derives the rest from the public relations and commits to random columns; the composition is perfect up to the hiding of the commitments.

### 3.9 Polynomial commitment instantiations

All four instantiations use salted Merkle commitments under $\mathcal H$ and reduce evaluation claims to Reed–Solomon proximity checks. A profile may put a proof of work before a challenge: the prover sends a witness that the transcript absorbs, and the verifier checks its leading zero bits before squeezing; every profile grinds before its query positions, and the WHIR profiles tuned for the proven bar also before each folding and batching challenge.

- **FRI** (univariate). A column is committed as the evaluations of $P_v$ on a coset of the evaluation domain. To open every column at $\zeta$, prover and verifier batch the quotients $(P_{v_j}(Y) - P_{v_j}(\zeta))/(Y - \zeta)$ with powers of a challenge and run the FRI folding rounds down to a final polynomial sent in the clear; each query opens one position per committed layer and checks the folds.
- **Basefold** (multilinear). A column is committed as the Reed–Solomon codeword of its coefficient form $\mu(v)$. The claim $\tilde v(z) = y$ is the sumcheck of $\sum_b v(b) \operatorname{eq}(z, b)$; fixing $X_0 = r_i$ in the coefficient form is exactly the FRI fold of the codeword by $r_i$, so each sumcheck round is paired with a fold, the folded codewords are committed every few rounds, and queries check the folds against the committed layers. The last claim is checked against $\operatorname{eq}(z_{\mathrm{head}}, r)\, \tilde v_{\mathrm{final}} (z_{\mathrm{tail}})$ on the sent final coefficients.
- **Ligero** (multilinear and Möbius). The coefficient vector is cut into rows, each padded with as many uniform coefficients as there are queries and Reed–Solomon encoded; a leaf is one position of every row. Both $P_v(\zeta) = \sum_r \zeta^{r \ell} \sum_j c_{r,j} \zeta^j$ and $\tilde v(r) = \sum_i c_i \prod_{k \in i} r_k$ are tensor functionals $a^{\top} C\, b$ of the coefficient matrix $C$, so the prover sends $a^{\top} C$ (batched over columns) together with a random combination of the rows, the verifier checks $\langle a^{\top} C, b \rangle$ against the claimed values and, at the queried positions, that both combinations agree with the opened symbols. The pads make the opened positions independent of the row data.
- **WHIR** (multilinear and Möbius). Basefold's commitment and sumcheck-with-folds with three changes: the evaluation domain only halves per round, so a fold of several variables improves the rate; after every commitment the verifier samples out-of-domain points whose answers join the constraints; and a query's folded value is not re-opened in the next layer but becomes an $\operatorname{eq}$-constraint of the next round's sumcheck, weighted by a fresh challenge. Its parameters can be chosen so that every proximity, fold, out-of-domain and query term is bounded by the proven (Johnson-bound) mutual-correlated-agreement theorems at the target security level.
