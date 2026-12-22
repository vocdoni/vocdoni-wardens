//! The gate program of one shard verification (STATEMENT.md "Program"): a straight-line
//! sequence of `K` gates compiled once per shard shape from the symbolic constraints of the
//! shard's tables, which computes the batch-STARK verifier's field arithmetic at `ζ`:
//!
//! - the Lagrange selectors `is_first_row`, `is_last_row`, `is_transition` of each table's
//!   domain at `ζ` and the vanishing polynomial `Z_H(ζ)`;
//! - the folded constraint sum `acc = Σ_m α^{M−1−m} C_m`, every AIR and LogUp constraint of
//!   the table in the verifier's order, from the opened trace, preprocessed and permutation
//!   values, the public values and the lookup challenges;
//! - the quotient `q(ζ) = Σ_i zps_i · (c_{i,0} + c_{i,1}·u)` recomposed from the chunk
//!   openings, with `zps_i = Π_{j≠i} Z_{D_j}(ζ) / Z_{D_j}(first(D_i))`;
//! - the identity `acc − q(ζ)·Z_H(ζ) = 0`, which is the verifier's
//!   `acc · Z_H(ζ)^{-1} = q(ζ)`.
//!
//! Inputs (openings and challenges) are the first gates; every other gate reads earlier wires.

use std::collections::HashMap;

use ballot_sumcheck_proof::field::K;
use ballots_aggr_proof::config::{Config, Val};
use ballots_aggr_proof::tables::Table;
use p3_air::{
    AirLayout, BaseAir, BaseEntry, BaseLeaf, ExtEntry, ExtLeaf, SymbolicExpr, SymbolicExpression,
    SymbolicExpressionExt,
};
use p3_batch_stark::CommonData;
use p3_batch_stark::symbolic::get_symbolic_constraints;
use p3_commit::PolynomialSpace;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64, TwoAdicField};
use p3_lookup::LogUpGadget;

use crate::replay::ShardOpening;

/// A gate's operation. `Input` gates take their value from the shard opening; `Const` gates
/// carry a public constant; the rest read earlier wires `a` and `b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Input,
    Const,
    Add,
    Sub,
    Mul,
    /// `out · a = 1`.
    Inv,
    /// `a = 0`; `out` is unused.
    Assert,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Gate {
    pub op: Op,
    pub a: usize,
    pub b: usize,
    pub konst: K,
}

/// Where each input gate's value comes from in a `ShardOpening`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputSource {
    Zeta,
    Alpha,
    TraceLocal {
        instance: usize,
        index: usize,
    },
    TraceNext {
        instance: usize,
        index: usize,
    },
    Preprocessed {
        instance: usize,
        index: usize,
    },
    PermutationLocal {
        instance: usize,
        index: usize,
    },
    PermutationNext {
        instance: usize,
        index: usize,
    },
    Terminal {
        instance: usize,
    },
    QuotientChunk {
        instance: usize,
        chunk: usize,
        coefficient: usize,
    },
    LookupChallenge {
        instance: usize,
        index: usize,
    },
}

#[derive(Clone, Debug)]
pub struct Program {
    pub gates: Vec<Gate>,
    /// One per leading `Input` gate, in gate order.
    pub inputs: Vec<InputSource>,
    /// Fan-out of every wire: how many gates read it.
    pub fanout: Vec<u32>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProgramError {
    #[error("the shard shape has no quotient chunk count for table {0}")]
    QuotientChunks(usize),
    #[error("a domain of the shard shape could not be built")]
    Domain,
    #[error("the opening lacks input {0:?}")]
    MissingInput(usize),
    #[error("gate {0} inverts zero")]
    Inverse(usize),
    #[error("gate {0}: the identity does not hold")]
    Assert(usize),
    #[error("gate {0} reads a wire that does not exist")]
    Wire(usize),
}

struct Builder {
    gates: Vec<Gate>,
    inputs: Vec<InputSource>,
    consts: HashMap<(u64, u64), usize>,
    base_memo: HashMap<usize, usize>,
    ext_memo: HashMap<usize, usize>,
}

/// The shard's AIRs with the data the program compiles against.
pub struct ChildShape<'a> {
    pub airs: &'a [Table],
    pub common: &'a CommonData<Config>,
    pub public_values: &'a [Vec<Val>],
    /// Log2 of each table's trace height (the proof's `degree_bits`, non-ZK).
    pub log_heights: &'a [usize],
    pub log_blowup: usize,
}

impl Builder {
    fn new() -> Self {
        Self {
            gates: Vec::new(),
            inputs: Vec::new(),
            consts: HashMap::new(),
            base_memo: HashMap::new(),
            ext_memo: HashMap::new(),
        }
    }

    fn push(&mut self, op: Op, a: usize, b: usize, konst: K) -> usize {
        self.gates.push(Gate { op, a, b, konst });
        self.gates.len() - 1
    }

    fn input(&mut self, src: InputSource) -> usize {
        self.inputs.push(src);
        self.push(Op::Input, 0, 0, K::ZERO)
    }

    fn konst(&mut self, c: K) -> usize {
        let key = {
            let s: &[Val] = c.as_basis_coefficients_slice();
            let a = s.first().map(|x| x.as_canonical_u64()).unwrap_or(0);
            let b = s.get(1).map(|x| x.as_canonical_u64()).unwrap_or(0);
            (a, b)
        };
        if let Some(&w) = self.consts.get(&key) {
            return w;
        }
        let w = self.push(Op::Const, 0, 0, c);
        self.consts.insert(key, w);
        w
    }

    fn add(&mut self, a: usize, b: usize) -> usize {
        self.push(Op::Add, a, b, K::ZERO)
    }
    fn sub(&mut self, a: usize, b: usize) -> usize {
        self.push(Op::Sub, a, b, K::ZERO)
    }
    fn mul(&mut self, a: usize, b: usize) -> usize {
        self.push(Op::Mul, a, b, K::ZERO)
    }
    fn inv(&mut self, a: usize) -> usize {
        self.push(Op::Inv, a, 0, K::ZERO)
    }
    fn assert_zero(&mut self, a: usize) -> usize {
        self.push(Op::Assert, a, 0, K::ZERO)
    }
    fn neg(&mut self, a: usize) -> usize {
        let z = self.konst(K::ZERO);
        self.sub(z, a)
    }

    /// `x^(2^k)` by `k` squarings.
    fn pow2(&mut self, x: usize, k: usize) -> usize {
        let mut w = x;
        for _ in 0..k {
            w = self.mul(w, w);
        }
        w
    }
}

/// Wires of one table's inputs and selectors while its constraints compile.
struct InstanceWires {
    trace_local: Vec<usize>,
    trace_next: Vec<usize>,
    preprocessed: Vec<usize>,
    permutation_local: Vec<usize>,
    permutation_next: Vec<usize>,
    terminal: usize,
    lookup_challenges: Vec<usize>,
    public_values: Vec<K>,
    is_first_row: usize,
    is_last_row: usize,
    is_transition: usize,
}

fn compile_base(
    b: &mut Builder,
    w: &InstanceWires,
    e: &SymbolicExpression<Val>,
) -> Result<usize, ProgramError> {
    let key = e as *const SymbolicExpression<Val> as usize;
    if let Some(&wire) = b.base_memo.get(&key) {
        return Ok(wire);
    }
    let wire = match e {
        SymbolicExpr::Leaf(leaf) => match leaf {
            BaseLeaf::Variable(v) => {
                let list = match v.entry {
                    BaseEntry::Main { offset: 0 } => &w.trace_local,
                    BaseEntry::Main { .. } => &w.trace_next,
                    BaseEntry::Preprocessed { offset: 0 } => &w.preprocessed,
                    BaseEntry::Preprocessed { .. } => return Err(ProgramError::Wire(v.index)),
                    BaseEntry::Public => {
                        let c = w
                            .public_values
                            .get(v.index)
                            .copied()
                            .ok_or(ProgramError::Wire(v.index))?;
                        return Ok(b.konst(c));
                    }
                    BaseEntry::Periodic => return Err(ProgramError::Wire(v.index)),
                };
                list.get(v.index)
                    .copied()
                    .ok_or(ProgramError::Wire(v.index))?
            }
            BaseLeaf::IsFirstRow => w.is_first_row,
            BaseLeaf::IsLastRow => w.is_last_row,
            BaseLeaf::IsTransition => w.is_transition,
            BaseLeaf::Constant(c) => b.konst(K::from(*c)),
        },
        SymbolicExpr::Add { x, y, .. } => {
            let (x, y) = (compile_base(b, w, x)?, compile_base(b, w, y)?);
            b.add(x, y)
        }
        SymbolicExpr::Sub { x, y, .. } => {
            let (x, y) = (compile_base(b, w, x)?, compile_base(b, w, y)?);
            b.sub(x, y)
        }
        SymbolicExpr::Neg { x, .. } => {
            let x = compile_base(b, w, x)?;
            b.neg(x)
        }
        SymbolicExpr::Mul { x, y, .. } => {
            let (x, y) = (compile_base(b, w, x)?, compile_base(b, w, y)?);
            b.mul(x, y)
        }
    };
    b.base_memo.insert(key, wire);
    Ok(wire)
}

fn compile_ext(
    b: &mut Builder,
    w: &InstanceWires,
    e: &SymbolicExpressionExt<Val, K>,
) -> Result<usize, ProgramError> {
    let key = e as *const SymbolicExpressionExt<Val, K> as usize;
    if let Some(&wire) = b.ext_memo.get(&key) {
        return Ok(wire);
    }
    let wire = match e {
        SymbolicExpr::Leaf(leaf) => match leaf {
            ExtLeaf::Base(inner) => compile_base(b, w, inner)?,
            ExtLeaf::ExtVariable(v) => {
                let list = match v.entry {
                    ExtEntry::Permutation { offset: 0 } => &w.permutation_local,
                    ExtEntry::Permutation { .. } => &w.permutation_next,
                    ExtEntry::Challenge => &w.lookup_challenges,
                    ExtEntry::PermutationValue => return Ok(w.terminal),
                };
                list.get(v.index)
                    .copied()
                    .ok_or(ProgramError::Wire(v.index))?
            }
            ExtLeaf::ExtConstant(c) => b.konst(*c),
        },
        SymbolicExpr::Add { x, y, .. } => {
            let (x, y) = (compile_ext(b, w, x)?, compile_ext(b, w, y)?);
            b.add(x, y)
        }
        SymbolicExpr::Sub { x, y, .. } => {
            let (x, y) = (compile_ext(b, w, x)?, compile_ext(b, w, y)?);
            b.sub(x, y)
        }
        SymbolicExpr::Neg { x, .. } => {
            let x = compile_ext(b, w, x)?;
            b.neg(x)
        }
        SymbolicExpr::Mul { x, y, .. } => {
            let (x, y) = (compile_ext(b, w, x)?, compile_ext(b, w, y)?);
            b.mul(x, y)
        }
    };
    b.ext_memo.insert(key, wire);
    Ok(wire)
}

impl Program {
    /// Compiles the verification program of one shard shape.
    pub fn compile(shape: &ChildShape<'_>) -> Result<Self, ProgramError> {
        let mut b = Builder::new();
        let zeta = b.input(InputSource::Zeta);
        let alpha = b.input(InputSource::Alpha);
        let one = b.konst(K::ONE);
        let unit = b.konst(
            K::from_basis_coefficients_iter([Val::ZERO, Val::ONE].into_iter()).unwrap_or(K::ZERO),
        );
        let gadget = LogUpGadget::new();

        for (i, air) in shape.airs.iter().enumerate() {
            let log_n = *shape.log_heights.get(i).ok_or(ProgramError::Domain)?;
            let lookups: &[p3_lookup::Lookup<Val>] = shape
                .common
                .lookups
                .get(i)
                .map(|l| l.as_ref())
                .unwrap_or(&[]);
            let pvs = shape.public_values.get(i).cloned().unwrap_or_default();
            let pre_w = BaseAir::<Val>::preprocessed_width(air);
            let width = BaseAir::<Val>::width(air);
            let n_lookups = lookups.len();
            let perm_w = if n_lookups == 0 { 0 } else { n_lookups + 1 };

            // Inputs of this table.
            let mk = |b: &mut Builder, n: usize, f: &dyn Fn(usize) -> InputSource| -> Vec<usize> {
                (0..n).map(|k| b.input(f(k))).collect()
            };
            let trace_local = mk(&mut b, width, &|k| InputSource::TraceLocal {
                instance: i,
                index: k,
            });
            let trace_next = mk(&mut b, width, &|k| InputSource::TraceNext {
                instance: i,
                index: k,
            });
            let preprocessed = mk(&mut b, pre_w, &|k| InputSource::Preprocessed {
                instance: i,
                index: k,
            });
            let permutation_local = mk(&mut b, perm_w, &|k| InputSource::PermutationLocal {
                instance: i,
                index: k,
            });
            let permutation_next = mk(&mut b, perm_w, &|k| InputSource::PermutationNext {
                instance: i,
                index: k,
            });
            let terminal = b.input(InputSource::Terminal { instance: i });
            let lookup_challenges = mk(&mut b, 2 * n_lookups, &|k| InputSource::LookupChallenge {
                instance: i,
                index: k,
            });

            // Selectors of the trace domain (shift 1, generator g) at ζ.
            let g_inv = K::from(Val::two_adic_generator(log_n).inverse());
            let z_h_pow = b.pow2(zeta, log_n);
            let z_h = b.sub(z_h_pow, one);
            let zm1 = b.sub(zeta, one);
            let inv_zm1 = b.inv(zm1);
            let is_first_row = b.mul(z_h, inv_zm1);
            let g_inv_w = b.konst(g_inv);
            let is_transition = b.sub(zeta, g_inv_w);
            let inv_tr = b.inv(is_transition);
            let is_last_row = b.mul(z_h, inv_tr);

            let w = InstanceWires {
                trace_local,
                trace_next,
                preprocessed,
                permutation_local,
                permutation_next,
                terminal,
                lookup_challenges,
                public_values: pvs.iter().map(|v| K::from(*v)).collect(),
                is_first_row,
                is_last_row,
                is_transition,
            };

            // The constraints in the verifier's order: the AIR's base constraints, then the
            // LogUp extension constraints, folded as acc = acc·α + c.
            let layout = AirLayout {
                preprocessed_width: pre_w,
                main_width: width,
                num_public_values: pvs.len(),
                num_periodic_columns: 0,
                ..Default::default()
            };
            let (base, ext) = get_symbolic_constraints::<Val, K, Table, LogUpGadget>(
                air, layout, lookups, &gadget,
            );
            b.base_memo.clear();
            b.ext_memo.clear();
            let mut acc: Option<usize> = None;
            let mut fold = |b: &mut Builder, c: usize| {
                acc = Some(match acc {
                    None => c,
                    Some(prev) => {
                        let t = b.mul(prev, alpha);
                        b.add(t, c)
                    }
                });
            };
            for c in &base {
                let wire = compile_base(&mut b, &w, c)?;
                fold(&mut b, wire);
            }
            for c in &ext {
                let wire = compile_ext(&mut b, &w, c)?;
                fold(&mut b, wire);
            }
            let acc = acc.unwrap_or(one);

            // Quotient recomposition from the chunk openings.
            let log_chunks = shape
                .common
                .cached_log_quotient_chunks(i, log_n)
                .ok_or(ProgramError::QuotientChunks(i))?;
            let n_chunks = 1usize << log_chunks;
            let trace_domain =
                TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).ok_or(ProgramError::Domain)?;
            let qdom = trace_domain.create_disjoint_domain(1usize << (log_n + log_chunks));
            let chunk_domains = qdom.split_domains(n_chunks);
            // Z_{D_j}(ζ) = (ζ·shift_j^{-1})^{|D_j|} − 1 for every chunk.
            let mut z_at_zeta = Vec::with_capacity(n_chunks);
            for d in &chunk_domains {
                let s_inv = b.konst(K::from(d.shift_inverse()));
                let t = b.mul(zeta, s_inv);
                let p = b.pow2(t, d.log_size());
                z_at_zeta.push(b.sub(p, one));
            }
            let mut quotient: Option<usize> = None;
            for (ci, d) in chunk_domains.iter().enumerate() {
                // zps_i = Π_{j≠i} Z_{D_j}(ζ) · Z_{D_j}(first(D_i))^{-1}; the second factor is public.
                let mut zps: Option<usize> = None;
                for (cj, other) in chunk_domains.iter().enumerate() {
                    if cj == ci {
                        continue;
                    }
                    let denom: K = other.vanishing_poly_at_point(K::from(d.first_point()));
                    let denom_inv = b.konst(denom.try_inverse().ok_or(ProgramError::Domain)?);
                    let zj = *z_at_zeta.get(cj).ok_or(ProgramError::Domain)?;
                    let term = b.mul(zj, denom_inv);
                    zps = Some(match zps {
                        None => term,
                        Some(p) => b.mul(p, term),
                    });
                }
                let zps = zps.unwrap_or(one);
                let c0 = b.input(InputSource::QuotientChunk {
                    instance: i,
                    chunk: ci,
                    coefficient: 0,
                });
                let c1 = b.input(InputSource::QuotientChunk {
                    instance: i,
                    chunk: ci,
                    coefficient: 1,
                });
                let c1u = b.mul(c1, unit);
                let q_i = b.add(c0, c1u);
                let term = b.mul(zps, q_i);
                quotient = Some(match quotient {
                    None => term,
                    Some(q) => b.add(q, term),
                });
            }
            let quotient = quotient.unwrap_or(one);
            // acc − q(ζ)·Z_H(ζ) = 0.
            let rhs = b.mul(quotient, z_h);
            let diff = b.sub(acc, rhs);
            b.assert_zero(diff);
        }

        let mut fanout = vec![0u32; b.gates.len()];
        for g in &b.gates {
            let reads: &[usize] = match g.op {
                Op::Input | Op::Const => &[],
                Op::Inv | Op::Assert => std::slice::from_ref(&g.a),
                Op::Add | Op::Sub | Op::Mul => &[g.a, g.b],
            };
            for &r in reads {
                if let Some(f) = fanout.get_mut(r) {
                    *f += 1;
                }
            }
        }
        // Input gates are placed where the compiler needs them, so some are not leading; the
        // trace builder reads `inputs` in gate order of the `Input` ops.
        Ok(Self {
            gates: b.gates,
            inputs: b.inputs,
            fanout,
        })
    }

    /// The value of every input gate for `opening`, in `Input` gate order.
    pub fn input_values(&self, opening: &ShardOpening) -> Result<Vec<K>, ProgramError> {
        self.inputs
            .iter()
            .enumerate()
            .map(|(n, src)| {
                let inst = |i: usize| {
                    opening
                        .instances
                        .get(i)
                        .ok_or(ProgramError::MissingInput(n))
                };
                Ok(match *src {
                    InputSource::Zeta => opening.zeta,
                    InputSource::Alpha => opening.alpha,
                    InputSource::TraceLocal { instance, index } => *inst(instance)?
                        .trace_local
                        .get(index)
                        .ok_or(ProgramError::MissingInput(n))?,
                    InputSource::TraceNext { instance, index } => *inst(instance)?
                        .trace_next
                        .get(index)
                        .ok_or(ProgramError::MissingInput(n))?,
                    InputSource::Preprocessed { instance, index } => *inst(instance)?
                        .preprocessed_local
                        .get(index)
                        .ok_or(ProgramError::MissingInput(n))?,
                    InputSource::PermutationLocal { instance, index } => *inst(instance)?
                        .permutation_local
                        .get(index)
                        .ok_or(ProgramError::MissingInput(n))?,
                    InputSource::PermutationNext { instance, index } => *inst(instance)?
                        .permutation_next
                        .get(index)
                        .ok_or(ProgramError::MissingInput(n))?,
                    InputSource::Terminal { instance } => inst(instance)?.terminal,
                    InputSource::QuotientChunk {
                        instance,
                        chunk,
                        coefficient,
                    } => *inst(instance)?
                        .quotient_chunks
                        .get(chunk)
                        .and_then(|c| c.get(coefficient))
                        .ok_or(ProgramError::MissingInput(n))?,
                    InputSource::LookupChallenge { instance, index } => *inst(instance)?
                        .lookup_challenges
                        .get(index)
                        .ok_or(ProgramError::MissingInput(n))?,
                })
            })
            .collect()
    }

    /// Runs the program on `inputs` (one per `Input` gate, in order) and returns every wire's
    /// value; fails where the verifier would.
    pub fn execute(&self, inputs: &[K]) -> Result<Vec<K>, ProgramError> {
        self.execute_with(inputs, &HashMap::new())
    }

    /// `execute` with the value of each gate in `overrides` replaced after it is computed, the
    /// later gates reading the replacement: what a dishonest row looks like downstream (tests).
    pub fn execute_with(
        &self,
        inputs: &[K],
        overrides: &HashMap<usize, K>,
    ) -> Result<Vec<K>, ProgramError> {
        let mut wires = Vec::with_capacity(self.gates.len());
        let mut next_input = 0usize;
        for (idx, g) in self.gates.iter().enumerate() {
            let read = |w: usize| wires.get(w).copied().ok_or(ProgramError::Wire(idx));
            if let Some(v) = overrides.get(&idx) {
                // An overridden assert still has to hold on the value it reads.
                if g.op == Op::Input {
                    next_input += 1;
                }
                wires.push(*v);
                continue;
            }
            let v = match g.op {
                Op::Input => {
                    let v = *inputs
                        .get(next_input)
                        .ok_or(ProgramError::MissingInput(next_input))?;
                    next_input += 1;
                    v
                }
                Op::Const => g.konst,
                Op::Add => read(g.a)? + read(g.b)?,
                Op::Sub => read(g.a)? - read(g.b)?,
                Op::Mul => read(g.a)? * read(g.b)?,
                Op::Inv => read(g.a)?.try_inverse().ok_or(ProgramError::Inverse(idx))?,
                Op::Assert => {
                    if read(g.a)? != K::ZERO {
                        return Err(ProgramError::Assert(idx));
                    }
                    K::ZERO
                }
            };
            wires.push(v);
        }
        Ok(wires)
    }

    pub fn len(&self) -> usize {
        self.gates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.gates.is_empty()
    }
}
