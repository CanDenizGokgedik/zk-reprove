//! Proof of liabilities: "the balances behind this commitment add up to this total, and none of
//! them is negative". An exchange can show with it how much it owes without showing to whom.
//!
//! The commitment is a Poseidon chain over the balances that starts from a secret nonce. Each
//! balance is split into [`BYTES`] bytes with a lookup, because a "negative" one, close to the
//! field's modulus, would lower the total. The commitment and the total are public.

use crate::{
    poseidon::{
        self,
        chip::{self, HASH_ROWS},
        WIDTH,
    },
    Workload,
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, ErrorFront, Expression, Instance, Selector,
        TableColumn,
    },
    poly::Rotation,
};
use halo2curves::{
    bn256::Fr,
    ff::{Field, PrimeField},
};

/// Size of a balance.
pub const BYTES: usize = 8;
/// Smallest supported `k`: the table needs 256 rows and the blinding a few more.
pub const MIN_K: u32 = 9;
/// Room for the blinding rows.
const RESERVED_ROWS: usize = 16;

#[derive(Clone, Debug)]
pub struct Config {
    poseidon: chip::Config,
    /// The balance's leading bytes: one more on each row, all of them on the last.
    prefix: Column<Advice>,
    /// Total before the balance, and on the next row after it.
    total: Column<Advice>,
    public: Column<Instance>,
    bytes: TableColumn,
    q_first: Selector,
    q_balance: Selector,
    q_first_byte: Selector,
    q_next_byte: Selector,
}

#[derive(Clone, Debug)]
pub struct Liabilities {
    nonce: Fr,
    /// Field elements, so that tests can try balances that do not fit.
    balances: Vec<Fr>,
    known: bool,
}

/// `v` without its lowest `bytes` bytes.
fn shift(v: Fr, bytes: usize) -> Fr {
    let repr = v.to_repr();
    let mut shifted = <Fr as PrimeField>::Repr::default();
    let kept = &repr.as_ref()[bytes..];
    shifted.as_mut()[..kept.len()].copy_from_slice(kept);
    Fr::from_repr(shifted).expect("smaller than a field element")
}

impl Workload for Liabilities {
    fn new(k: u32) -> Self {
        assert!(k >= MIN_K, "the byte table needs k >= {MIN_K}");
        let count = ((1u64 << k) - RESERVED_ROWS as u64) / HASH_ROWS as u64;
        // Any spread-out values will do.
        let balance = |i: u64| (i + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        Self {
            nonce: Fr::from(99),
            balances: (0..count).map(|i| Fr::from(balance(i))).collect(),
            known: true,
        }
    }

    fn instances(&self) -> Vec<Vec<Fr>> {
        let commitment = self
            .balances
            .iter()
            .fold(self.nonce, |chain, &balance| poseidon::hash(chain, balance));
        vec![vec![commitment, self.balances.iter().sum()]]
    }

    fn witness_bytes(&self) -> Vec<u8> {
        std::iter::once(&self.nonce)
            .chain(&self.balances)
            .flat_map(|v| v.to_repr().as_ref().to_vec())
            .collect()
    }
}

impl Circuit<Fr> for Liabilities {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            known: false,
            ..self.clone()
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Config {
        let poseidon = chip::Config::new(meta);
        let [prefix, total] = [(); 2].map(|_| meta.advice_column());
        let public = meta.instance_column();
        let bytes = meta.lookup_table_column();
        let [q_first, q_balance] = [(); 2].map(|_| meta.selector());
        let [q_first_byte, q_next_byte] = [(); 2].map(|_| meta.complex_selector());
        for column in poseidon.state.into_iter().chain([prefix, total]) {
            meta.enable_equality(column);
        }
        meta.enable_equality(public);

        meta.create_gate("the total starts at zero", |meta| {
            let q = meta.query_selector(q_first);
            vec![q * meta.query_advice(total, Rotation::cur())]
        });
        meta.create_gate("hash and add the balance", |meta| {
            let q = meta.query_selector(q_balance);
            let [capacity, _, balance] = poseidon
                .state
                .map(|c| meta.query_advice(c, Rotation::cur()));
            let before = meta.query_advice(total, Rotation::cur());
            let after = meta.query_advice(total, Rotation::next());
            vec![q.clone() * capacity, q * (after - before - balance)]
        });
        meta.lookup("each step appends one byte", |meta| {
            let first = meta.query_selector(q_first_byte);
            let next = meta.query_selector(q_next_byte);
            let now = meta.query_advice(prefix, Rotation::cur());
            let before = meta.query_advice(prefix, Rotation::prev());
            let shifted = before * Expression::Constant(Fr::from(256));
            vec![(first * now.clone() + next * (now - shifted), bytes)]
        });

        Config {
            poseidon,
            prefix,
            total,
            public,
            bytes,
            q_first,
            q_balance,
            q_first_byte,
            q_next_byte,
        }
    }

    fn synthesize(&self, cfg: Config, mut layouter: impl Layouter<Fr>) -> Result<(), ErrorFront> {
        let value = |v: Fr| {
            if self.known {
                Value::known(v)
            } else {
                Value::unknown()
            }
        };
        layouter.assign_table(
            || "bytes",
            |mut table| {
                for i in 0..256 {
                    let byte = Value::known(Fr::from(i as u64));
                    table.assign_cell(|| "byte", cfg.bytes, i, || byte)?;
                }
                Ok(())
            },
        )?;
        let state: [Column<Advice>; WIDTH] = cfg.poseidon.state;
        let outputs = layouter.assign_region(
            || "balances",
            |mut region| {
                let (mut chain, mut sum) = (self.nonce, Fr::ZERO);
                // The commitment and the total so far.
                let mut last: Option<[AssignedCell<Fr, Fr>; 2]> = None;
                cfg.q_first.enable(&mut region, 0)?;
                for (i, &balance) in self.balances.iter().enumerate() {
                    let row = i * HASH_ROWS;
                    cfg.q_balance.enable(&mut region, row)?;
                    let inputs = [chain, balance];
                    let (digest_cell, digest) =
                        cfg.poseidon.hash(&mut region, row, inputs, value)?;

                    let before = region.assign_advice(|| "total", cfg.total, row, || value(sum))?;
                    if let Some([digest, total]) = &last {
                        // The cells already hold these values; the copies tie them together.
                        digest.copy_advice(|| "chain", &mut region, state[1], row)?;
                        region.constrain_equal(before.cell(), total.cell())?;
                    }
                    sum += balance;
                    let after =
                        region.assign_advice(|| "total", cfg.total, row + 1, || value(sum))?;

                    for byte in 0..BYTES {
                        let q = [cfg.q_next_byte, cfg.q_first_byte][(byte == 0) as usize];
                        q.enable(&mut region, row + byte)?;
                        let prefix = shift(balance, BYTES - 1 - byte);
                        let cell = region.assign_advice(
                            || "prefix",
                            cfg.prefix,
                            row + byte,
                            || value(prefix),
                        )?;
                        if byte == BYTES - 1 {
                            cell.copy_advice(|| "balance", &mut region, state[2], row)?;
                        }
                    }
                    chain = digest;
                    last = Some([digest_cell, after]);
                }
                Ok(last.expect("at least one balance"))
            },
        )?;
        for (i, cell) in outputs.iter().enumerate() {
            layouter.constrain_instance(cell.cell(), cfg.public, i)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::{MockProver, VerifyFailure};

    fn failures(circuit: &Liabilities, public: Vec<Vec<Fr>>) -> Vec<VerifyFailure> {
        MockProver::run(MIN_K, circuit, public)
            .unwrap()
            .verify()
            .err()
            .unwrap_or_default()
    }

    #[test]
    fn only_the_right_commitment_and_total_are_accepted() {
        let good = Liabilities::new(MIN_K);
        assert_eq!(good.balances.len(), 7);
        let public = good.instances();
        assert!(failures(&good, public.clone()).is_empty());
        for i in 0..2 {
            let mut wrong = public.clone();
            wrong[0][i] += Fr::ONE;
            assert!(!failures(&good, wrong).is_empty());
        }
        for i in 0..good.balances.len() {
            let mut other = good.clone();
            other.balances[i] += Fr::ONE;
            // Neither with the old total nor with the old commitment.
            for keep in 0..2 {
                let mut mixed = other.instances();
                mixed[0][keep] = public[0][keep];
                assert!(!failures(&other, mixed).is_empty());
            }
        }
    }

    /// The commitment and the total are consistent here, so only the byte lookup can fail. It
    /// must do so for every account.
    #[test]
    fn balances_must_fit() {
        let limit = Fr::from(u64::MAX) + Fr::ONE;
        let mut circuit = Liabilities::new(MIN_K);
        for i in 0..circuit.balances.len() {
            let old = circuit.balances[i];
            for (balance, fits) in [
                (Fr::ZERO, true),
                (limit - Fr::ONE, true),
                (limit, false),
                (-Fr::ONE, false),
            ] {
                circuit.balances[i] = balance;
                let failures = failures(&circuit, circuit.instances());
                assert_eq!(failures.is_empty(), fits, "account {i}: {failures:?}");
                let only_lookups = failures
                    .iter()
                    .all(|f| matches!(f, VerifyFailure::Lookup { .. }));
                assert!(only_lookups, "{failures:?}");
            }
            circuit.balances[i] = old;
        }
    }
}
