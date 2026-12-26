//! Resumable halo2 proving: see [`prover`] to use it with a circuit of your own.
//!
//! The rest is the experiment harness: test circuits, a fixed SRS and a chosen thread count.

pub mod liabilities;
pub mod merkle;
pub mod poseidon;
pub mod prover;
pub mod resume;

use halo2_middleware::zal::impls::H2cEngine;
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        keygen_pk, keygen_vk, Advice, Challenge, Circuit, Column, ConstraintSystem, ErrorFront,
        FirstPhase, Instance, ProvingKey, SecondPhase, Selector, TableColumn,
    },
    poly::{kzg::commitment::ParamsKZG, Rotation},
};
use halo2curves::bn256::{Bn256, Fr, G1Affine};
use prover::{Multiopen, Resumed};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use reprove_rand::Seed;
use resume::Saved;
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct Config {
    a: Column<Advice>,
    b: Column<Advice>,
    /// Second-phase column: `c = a * challenge`.
    c: Column<Advice>,
    instance: Column<Instance>,
    table: TableColumn,
    q: Selector,
    challenge: Challenge,
}

/// A circuit with a fixed witness, sized to fill `2^k` rows.
pub trait Workload: Circuit<Fr> + Clone + Sync {
    fn new(k: u32) -> Self;
    fn instances(&self) -> Vec<Vec<Fr>>;
    /// Everything secret the proof depends on, encoded injectively for a given circuit. It must
    /// determine every value the circuit assigns: if two runs assign different values for the
    /// same bytes, they use the same masks for different polynomials.
    fn witness_bytes(&self) -> Vec<u8>;
}

/// Exercises every blinding site of the prover: two-phase advice, a lookup (`a` in range), a permutation argument (copies and the
/// public input) and a shuffle (`b` is `a` reversed).
#[derive(Clone)]
pub struct AllArguments {
    k: u32,
    offset: Option<u64>,
}

impl AllArguments {
    fn rows(&self) -> usize {
        1 << (self.k - 1)
    }

    fn value(&self, row: usize) -> Option<u64> {
        self.offset
            .map(|o| (row as u64 * 7 + o) % self.rows() as u64)
    }
}

impl Workload for AllArguments {
    fn new(k: u32) -> Self {
        Self { k, offset: Some(3) }
    }

    fn instances(&self) -> Vec<Vec<Fr>> {
        vec![vec![Fr::from(self.value(0).unwrap())]]
    }

    fn witness_bytes(&self) -> Vec<u8> {
        (0..self.rows())
            .flat_map(|i| self.value(i).unwrap().to_le_bytes())
            .collect()
    }
}

impl Circuit<Fr> for AllArguments {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            k: self.k,
            offset: None,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Config {
        let [a, b] = [(); 2].map(|_| meta.advice_column_in(FirstPhase));
        let challenge = meta.challenge_usable_after(FirstPhase);
        let c = meta.advice_column_in(SecondPhase);
        let instance = meta.instance_column();
        let table = meta.lookup_table_column();
        let q = meta.complex_selector();
        meta.enable_equality(a);
        meta.enable_equality(b);
        meta.enable_equality(instance);

        meta.create_gate("c = a * challenge", |meta| {
            let q = meta.query_selector(q);
            let a = meta.query_advice(a, Rotation::cur());
            let c = meta.query_advice(c, Rotation::cur());
            let challenge = meta.query_challenge(challenge);
            vec![q * (c - a * challenge)]
        });
        meta.lookup("a in range", |meta| {
            let q = meta.query_selector(q);
            let a = meta.query_advice(a, Rotation::cur());
            vec![(q * a, table)]
        });
        meta.shuffle("b permutes a", |meta| {
            let q = meta.query_selector(q);
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            vec![(q.clone() * a, q * b)]
        });

        Config {
            a,
            b,
            c,
            instance,
            table,
            q,
            challenge,
        }
    }

    fn synthesize(&self, cfg: Config, mut layouter: impl Layouter<Fr>) -> Result<(), ErrorFront> {
        let rows = self.rows();
        let value = |row| self.value(row).map_or(Value::unknown(), Value::known);
        let challenge = layouter.get_challenge(cfg.challenge);

        layouter.assign_table(
            || "range",
            |mut table| {
                for i in 0..rows {
                    table.assign_cell(|| "", cfg.table, i, || Value::known(Fr::from(i as u64)))?;
                }
                Ok(())
            },
        )?;
        let first = layouter.assign_region(
            || "main",
            |mut region| {
                let mut cells = Vec::with_capacity(rows);
                for i in 0..rows {
                    cfg.q.enable(&mut region, i)?;
                    let v = value(i).map(Fr::from);
                    cells.push(region.assign_advice(|| "a", cfg.a, i, || v)?);
                    region.assign_advice(|| "c", cfg.c, i, || v * challenge)?;
                }
                for (i, cell) in cells.iter().rev().enumerate() {
                    cell.copy_advice(|| "b", &mut region, cfg.b, i)?;
                }
                Ok(cells[0].cell())
            },
        )?;
        layouter.constrain_instance(first, cfg.instance, 0)
    }
}

/// Fixed proving inputs, plus the blinding seed.
pub struct ProvingJob<C> {
    params: ParamsKZG<Bn256>,
    /// Digest of the whole SRS, taken while it is in memory, so that it does not depend on
    /// whether the SRS is streamed later.
    params_digest: [u8; 32],
    pk: ProvingKey<G1Affine>,
    circuits: Vec<C>,
    instances: Vec<Vec<Vec<Fr>>>,
    seed: Seed,
}

/// A job for the circuit that uses every argument.
pub type Job = ProvingJob<AllArguments>;
/// A job for batched Merkle membership.
pub type MerkleJob = ProvingJob<merkle::MerkleBatch>;
/// A job for a proof of liabilities.
pub type LiabilitiesJob = ProvingJob<liabilities::Liabilities>;

impl<C: Workload> ProvingJob<C> {
    /// One circuit. The SRS secret is derived from a constant: test use only.
    pub fn new(k: u32, seed: [u8; 32]) -> Self {
        Self::with_circuits(k, seed, 1)
    }

    /// A single proof for `count` identical circuits with identical witnesses.
    pub fn with_circuits(k: u32, seed: [u8; 32], count: usize) -> Self {
        let srs_rng = ChaCha20Rng::from_seed([0x5a; 32]);
        let params = ParamsKZG::<Bn256>::setup(k, srs_rng);
        let params_digest = prover::params_digest(&params);
        let circuit = C::new(k);
        let vk = keygen_vk(&params, &circuit).expect("keygen_vk");
        let pk = keygen_pk(&params, vk, &circuit).expect("keygen_pk");
        Self {
            params,
            params_digest,
            pk,
            instances: vec![circuit.instances(); count],
            circuits: vec![circuit; count],
            seed: Seed::new(seed),
        }
    }

    /// Replaces the seed, for example by one from a seed file.
    pub fn with_seed(mut self, seed: Seed) -> Self {
        self.seed = seed;
        self
    }

    /// Moves the SRS out of memory: writes it to files in `dir` and from then on reads it in
    /// blocks of `block` points for each commitment. The proof stays the same, and checkpoints
    /// work across both modes. The files must stay in place while the job is in use.
    pub fn stream_srs(&mut self, dir: &Path, block: usize) -> io::Result<()> {
        self.params
            .enable_streaming(dir.join("g.srs"), dir.join("g_lagrange.srs"), block)
    }

    fn with_job<R: Send>(&self, threads: usize, run: impl FnOnce(prover::Job<C>) -> R + Send) -> R {
        let witness: Vec<u8> = self
            .circuits
            .iter()
            .flat_map(|c| c.witness_bytes())
            .collect();
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("thread pool")
            .install(|| {
                run(prover::Job::new(
                    &self.params,
                    &self.params_digest,
                    &self.pk,
                    &self.circuits,
                    &self.instances,
                    &witness,
                    &self.seed,
                ))
            })
    }

    /// Proves on a dedicated pool of `threads` threads.
    pub fn prove(&self, threads: usize) -> Vec<u8> {
        self.with_job(threads, |job| job.prove().expect("valid job"))
    }

    /// As [`Self::prove`], with the caller's RNG in place of the job key.
    pub fn prove_with_rng(&self, threads: usize, rng: impl RngCore + Send) -> Vec<u8> {
        self.with_job(threads, |job| {
            job.prove_with(rng, H2cEngine::new()).expect("valid job")
        })
    }

    /// As [`prover::Job::prove_resumable`], on a dedicated pool of `threads` threads.
    pub fn prove_resumable(
        &self,
        threads: usize,
        path: &Path,
        on_save: impl FnMut(Saved) + Send,
    ) -> Result<Resumed, prover::Error> {
        self.with_job(threads, |job| job.prove_resumable(path, on_save))
    }

    /// See [`prover::Job::quotient_path`].
    pub fn quotient_path(&self, path: &Path, part: usize) -> PathBuf {
        self.with_job(1, |job| job.quotient_path(path, part))
    }

    /// Number of parts the quotient is computed in.
    pub fn quotient_parts(&self) -> usize {
        self.pk.get_vk().get_domain().get_quotient_poly_degree()
    }

    /// See [`prover::Job::discard_checkpoint`].
    pub fn discard_checkpoint(&self, path: &Path) -> io::Result<()> {
        self.with_job(1, |job| job.discard_checkpoint(path))
    }

    /// Checks a proof with the fork's verifier, which ReProve does not modify.
    pub fn verify(&self, proof: &[u8]) -> bool {
        prover::verify(
            &self.params,
            &self.pk,
            &self.instances,
            Multiopen::Shplonk,
            proof,
        )
    }

    /// As [`Self::verify`], against a different public input.
    pub fn verify_for_input(&self, proof: &[u8], x: u64) -> bool {
        prover::verify(
            &self.params,
            &self.pk,
            &[vec![vec![Fr::from(x)]]],
            Multiopen::Shplonk,
            proof,
        )
    }
}

/// Hex digest identifying a proof.
pub fn proof_hash(proof: &[u8]) -> String {
    prover::digest(proof)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
