//! The hash as gates: one row per round, plus the output.

use super::{is_full, round, PARAMS, ROUNDS, WIDTH};
use halo2_proofs::{
    circuit::{AssignedCell, Region, Value},
    plonk::{Advice, Column, ConstraintSystem, ErrorFront, Expression, Fixed, Selector},
    poly::Rotation,
};
use halo2curves::{bn256::Fr, ff::Field};

pub const HASH_ROWS: usize = ROUNDS + 1;

#[derive(Clone, Debug)]
pub struct Config {
    pub state: [Column<Advice>; WIDTH],
    round_constants: [Column<Fixed>; WIDTH],
    q_full: Selector,
    q_partial: Selector,
}

impl Config {
    pub fn new(meta: &mut ConstraintSystem<Fr>) -> Self {
        let state = [(); WIDTH].map(|_| meta.advice_column());
        let round_constants = [(); WIDTH].map(|_| meta.fixed_column());
        let [q_full, q_partial] = [(); 2].map(|_| meta.selector());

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
        Self {
            state,
            round_constants,
            q_full,
            q_partial,
        }
    }

    /// Hashes the state whose first row is `offset`; returns the digest cell and its value.
    /// The caller constrains the first row, which must hold `0, inputs[0], inputs[1]`.
    pub fn hash(
        &self,
        region: &mut Region<'_, Fr>,
        offset: usize,
        inputs: [Fr; 2],
        known: impl Fn(Fr) -> Value<Fr>,
    ) -> Result<(AssignedCell<Fr, Fr>, Fr), ErrorFront> {
        let mut state = [Fr::ZERO, inputs[0], inputs[1]];
        for r in 0..ROUNDS {
            let row = offset + r;
            let selector = if is_full(r) {
                self.q_full
            } else {
                self.q_partial
            };
            selector.enable(region, row)?;
            #[allow(clippy::needless_range_loop)] // indexes the columns too
            for i in 0..WIDTH {
                region.assign_advice(|| "state", self.state[i], row, || known(state[i]))?;
                let constant = PARAMS.round_constants[r][i];
                region.assign_fixed(
                    || "rc",
                    self.round_constants[i],
                    row,
                    || Value::known(constant),
                )?;
            }
            state = round(r, state);
        }
        let row = offset + ROUNDS;
        #[allow(clippy::needless_range_loop)] // indexes the columns too
        for i in 1..WIDTH {
            region.assign_advice(|| "state", self.state[i], row, || known(state[i]))?;
        }
        let digest = region.assign_advice(|| "digest", self.state[0], row, || known(state[0]))?;
        Ok((digest, state[0]))
    }
}
