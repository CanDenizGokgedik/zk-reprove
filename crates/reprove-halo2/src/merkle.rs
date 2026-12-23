//! Batched Merkle membership: "I know the secrets behind N leaves of the tree with this root".
//!
//! Leaves are `Poseidon(secret, 0)`; paths have [`DEPTH`] levels. Only the root is public.
//! `N` is as many memberships as fit in `2^k` rows.

use crate::{
    poseidon::{self, is_full, PARAMS, ROUNDS, WIDTH},
    Workload,
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, Region, SimpleFloorPlanner, Value},
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, ErrorFront, Expression, Fixed, Instance,
        Selector,
    },
    poly::Rotation,
};
use halo2curves::{
    bn256::Fr,
    ff::{Field, PrimeField},
};

pub const DEPTH: usize = 20;
/// Smallest supported `k`: one membership needs 1406 rows.
pub const MIN_K: u32 = 11;

/// One row per round, plus the output.
const HASH_ROWS: usize = ROUNDS + 1;
/// A level is a row that orders the children, then their hash.
const MEMBERSHIP_ROWS: usize = HASH_ROWS + DEPTH * (1 + HASH_ROWS);
/// Room for the blinding rows.
const RESERVED_ROWS: usize = 16;

#[derive(Clone, Debug)]
pub struct Config {
    state: [Column<Advice>; WIDTH],
    round_constants: [Column<Fixed>; WIDTH],
    root: Column<Instance>,
    q_full: Selector,
    q_partial: Selector,
    q_leaf: Selector,
    q_level: Selector,
}

#[derive(Clone, Debug)]
struct Membership {
    secret: Fr,
    /// `(sibling, bit)` from the leaf up; the bit is 1 if the sibling is the left child.
    path: Vec<(Fr, Fr)>,
}

impl Membership {
    fn root(&self) -> Fr {
        self.path
            .iter()
            .fold(leaf(self.secret), |node, &(sibling, bit)| {
                if bit == Fr::ZERO {
                    poseidon::hash(node, sibling)
                } else {
                    poseidon::hash(sibling, node)
                }
            })
    }
}

fn leaf(secret: Fr) -> Fr {
    poseidon::hash(secret, Fr::ZERO)
}

#[derive(Clone, Debug)]
pub struct MerkleBatch {
    members: Vec<Membership>,
    known: bool,
}

impl Workload for MerkleBatch {
    fn new(k: u32) -> Self {
        assert!(k >= MIN_K, "one membership needs k >= {MIN_K}");
        let count = ((1usize << k) - RESERVED_ROWS) / MEMBERSHIP_ROWS;
        let secrets: Vec<Fr> = (0..count as u64).map(|i| Fr::from(1000 + i)).collect();

        // The batch fills one small subtree; made-up siblings connect it to the root.
        let mut layer: Vec<Fr> = secrets.iter().map(|&s| leaf(s)).collect();
        layer.resize(count.next_power_of_two(), Fr::ZERO);
        let mut paths = vec![Vec::with_capacity(DEPTH); count];
        for level in 0..DEPTH {
            if layer.len() == 1 {
                let (sibling, bit) = (Fr::from(7 + level as u64), Fr::from(level as u64 % 2));
                paths.iter_mut().for_each(|p| p.push((sibling, bit)));
                continue;
            }
            for (i, path) in paths.iter_mut().enumerate() {
                let node = i >> level;
                path.push((layer[node ^ 1], Fr::from(node as u64 & 1)));
            }
            layer = layer
                .chunks(2)
                .map(|pair| poseidon::hash(pair[0], pair[1]))
                .collect();
        }
        Self {
            members: secrets
                .into_iter()
                .zip(paths)
                .map(|(secret, path)| Membership { secret, path })
                .collect(),
            known: true,
        }
    }

    fn instances(&self) -> Vec<Vec<Fr>> {
        vec![vec![self.members[0].root()]]
    }

    fn witness_bytes(&self) -> Vec<u8> {
        self.members
            .iter()
            .flat_map(|m| {
                let path = m.path.iter().flat_map(|&(sibling, bit)| [sibling, bit]);
                std::iter::once(m.secret).chain(path)
            })
            .flat_map(|v| v.to_repr().as_ref().to_vec())
            .collect()
    }
}

impl MerkleBatch {
    fn value(&self, v: Fr) -> Value<Fr> {
        if self.known {
            Value::known(v)
        } else {
            Value::unknown()
        }
    }

    /// Hashes the state whose first row is `offset`; returns the digest cell and its value.
    /// The caller constrains the first row.
    fn hash(
        &self,
        cfg: &Config,
        region: &mut Region<'_, Fr>,
        offset: usize,
        left: Fr,
        right: Fr,
    ) -> Result<(AssignedCell<Fr, Fr>, Fr), ErrorFront> {
        let mut state = [Fr::ZERO, left, right];
        for r in 0..ROUNDS {
            let row = offset + r;
            let selector = if is_full(r) {
                cfg.q_full
            } else {
                cfg.q_partial
            };
            selector.enable(region, row)?;
            #[allow(clippy::needless_range_loop)] // indexes the columns too
            for i in 0..WIDTH {
                region.assign_advice(|| "state", cfg.state[i], row, || self.value(state[i]))?;
                let constant = PARAMS.round_constants[r][i];
                region.assign_fixed(
                    || "rc",
                    cfg.round_constants[i],
                    row,
                    || Value::known(constant),
                )?;
            }
            state = poseidon::round(r, state);
        }
        let row = offset + ROUNDS;
        #[allow(clippy::needless_range_loop)] // indexes the columns too
        for i in 1..WIDTH {
            region.assign_advice(|| "state", cfg.state[i], row, || self.value(state[i]))?;
        }
        let digest =
            region.assign_advice(|| "digest", cfg.state[0], row, || self.value(state[0]))?;
        Ok((digest, state[0]))
    }
}

impl Circuit<Fr> for MerkleBatch {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            known: false,
            ..self.clone()
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Config {
        let state = [(); WIDTH].map(|_| meta.advice_column());
        let round_constants = [(); WIDTH].map(|_| meta.fixed_column());
        let root = meta.instance_column();
        meta.enable_equality(state[0]);
        meta.enable_equality(root);
        let [q_full, q_partial, q_leaf, q_level] = [(); 4].map(|_| meta.selector());

        for (q, name, sboxes) in [
            (q_full, "full round", WIDTH),
            (q_partial, "partial round", 1),
        ] {
            meta.create_gate(name, |meta| {
                let q = meta.query_selector(q);
                let mut i = 0;
                let after_sbox = state.map(|column| {
                    let x = meta.query_advice(column, Rotation::cur())
                        + meta.query_fixed(round_constants[i], Rotation::cur());
                    i += 1;
                    if i <= sboxes {
                        let x2 = x.clone() * x.clone();
                        x2.clone() * x2 * x
                    } else {
                        x
                    }
                });
                let next = state.map(|column| meta.query_advice(column, Rotation::next()));
                next.into_iter()
                    .zip(PARAMS.mds)
                    .map(|(next, row)| {
                        let mixed = row
                            .into_iter()
                            .zip(after_sbox.clone())
                            .fold(Expression::Constant(Fr::ZERO), |acc, (m, x)| acc + x * m);
                        q.clone() * (next - mixed)
                    })
                    .collect::<Vec<_>>()
            });
        }
        meta.create_gate("leaf hashes (secret, 0)", |meta| {
            let q = meta.query_selector(q_leaf);
            let [capacity, _, right] = state.map(|c| meta.query_advice(c, Rotation::cur()));
            vec![q.clone() * capacity, q * right]
        });
        meta.create_gate("order the children", |meta| {
            let q = meta.query_selector(q_level);
            let [node, sibling, bit] = state.map(|c| meta.query_advice(c, Rotation::cur()));
            let [capacity, left, right] = state.map(|c| meta.query_advice(c, Rotation::next()));
            let one = Expression::Constant(Fr::ONE);
            let swap = bit.clone() * (sibling.clone() - node.clone());
            vec![
                q.clone() * bit.clone() * (one - bit),
                q.clone() * capacity,
                q.clone() * (left - node.clone() - swap.clone()),
                q * (right - sibling + swap),
            ]
        });

        Config {
            state,
            round_constants,
            root,
            q_full,
            q_partial,
            q_leaf,
            q_level,
        }
    }

    fn synthesize(&self, cfg: Config, mut layouter: impl Layouter<Fr>) -> Result<(), ErrorFront> {
        for member in &self.members {
            let root = layouter.assign_region(
                || "membership",
                |mut region| {
                    cfg.q_leaf.enable(&mut region, 0)?;
                    let (mut cell, mut node) =
                        self.hash(&cfg, &mut region, 0, member.secret, Fr::ZERO)?;
                    for (level, &(sibling, bit)) in member.path.iter().enumerate() {
                        let row = HASH_ROWS + level * (1 + HASH_ROWS);
                        cfg.q_level.enable(&mut region, row)?;
                        cell.copy_advice(|| "node", &mut region, cfg.state[0], row)?;
                        region.assign_advice(
                            || "sibling",
                            cfg.state[1],
                            row,
                            || self.value(sibling),
                        )?;
                        region.assign_advice(|| "bit", cfg.state[2], row, || self.value(bit))?;
                        let swap = bit * (sibling - node);
                        (cell, node) =
                            self.hash(&cfg, &mut region, row + 1, node + swap, sibling - swap)?;
                    }
                    Ok(cell)
                },
            )?;
            layouter.constrain_instance(root.cell(), cfg.root, 0)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;

    fn accepts(circuit: &MerkleBatch, root: Fr) -> bool {
        MockProver::run(MIN_K + 1, circuit, vec![vec![root]])
            .unwrap()
            .verify()
            .is_ok()
    }

    #[test]
    fn all_members_share_the_root() {
        let batch = MerkleBatch::new(14);
        assert_eq!(batch.members.len(), 11);
        assert!(batch
            .members
            .iter()
            .all(|m| m.root() == batch.members[0].root()));
        assert!(batch.members.iter().all(|m| m.path.len() == DEPTH));
    }

    #[test]
    fn only_honest_witnesses_are_accepted() {
        let good = MerkleBatch::new(MIN_K + 1);
        let root = good.instances()[0][0];
        assert_eq!(good.members.len(), 2);
        assert!(accepts(&good, root));
        assert!(!accepts(&good, root + Fr::ONE));

        // Each change is made to the second member only: every membership must be checked.
        let tamper = |change: fn(&mut Membership)| {
            let mut bad = good.clone();
            change(&mut bad.members[1]);
            accepts(&bad, root)
        };
        assert!(tamper(|_| ()));
        assert!(!tamper(|m| m.secret += Fr::ONE));
        assert!(!tamper(|m| m.path[0].0 += Fr::ONE));
        assert!(!tamper(|m| m.path[DEPTH - 1].0 += Fr::ONE));
        assert!(!tamper(|m| m.path[3].1 = Fr::ONE - m.path[3].1));
    }

    /// With a non-boolean bit, a prover could mix node and sibling freely. Everything but
    /// the bit is consistent here, so only the booleanity check can fail.
    #[test]
    fn direction_bits_must_be_boolean() {
        let mut bad = MerkleBatch::new(MIN_K);
        let member = &mut bad.members[0];
        member.path[0].1 = Fr::from(2);
        let mut node = leaf(member.secret);
        for &(sibling, bit) in &member.path {
            let swap = bit * (sibling - node);
            node = poseidon::hash(node + swap, sibling - swap);
        }
        let failures = MockProver::run(MIN_K, &bad, vec![vec![node]])
            .unwrap()
            .verify()
            .unwrap_err();
        assert_eq!(failures.len(), 1, "{failures:?}");
    }
}
