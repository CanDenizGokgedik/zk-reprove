//! Experiment harness: circuits proved from a fixed job key under a chosen thread count.

pub mod merkle;
pub mod poseidon;
pub mod resume;

use blake2b_simd::Params as Blake2b;
use halo2_middleware::zal::{
    impls::{H2cEngine, PlonkEngineConfig},
    traits::MsmAccel,
};
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        create_proof_with_engine, keygen_pk, keygen_vk, verify_proof_multi, Advice, Challenge,
        Circuit, Column, ConstraintSystem, ErrorFront, FirstPhase, Instance, ProvingKey,
        SecondPhase, Selector, TableColumn,
    },
    poly::{
        commitment::Params,
        kzg::{
            commitment::{KZGCommitmentScheme, ParamsKZG},
            multiopen::{ProverSHPLONK, VerifierSHPLONK},
            strategy::SingleStrategy,
        },
        Rotation,
    },
    transcript::{
        Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
    },
};
use halo2curves::{
    bn256::{Bn256, Fr, G1Affine},
    ff::PrimeField,
};
use rand_core::RngCore;
use reprove_checkpoint::{Checkpoint, Keys, Rejection, Sealed};
use reprove_rand::{RandomnessSource, Seed};
use resume::{part_path, ResumableMsm, Saved};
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

impl<C: Workload> ProvingJob<C> {
    /// One circuit. The SRS secret is derived from a constant: test use only.
    pub fn new(k: u32, seed: [u8; 32]) -> Self {
        Self::with_circuits(k, seed, 1)
    }

    /// A single proof for `count` identical circuits with identical witnesses.
    pub fn with_circuits(k: u32, seed: [u8; 32], count: usize) -> Self {
        let srs_rng = RandomnessSource::from_key([0x5a; 32]).sequential_rng();
        let params = ParamsKZG::<Bn256>::setup(k, srs_rng);
        let mut pp = Vec::new();
        params.write(&mut pp).expect("write to Vec");
        let params_digest = digest(&pp);
        drop(pp);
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

    fn source(&self) -> RandomnessSource {
        let x: Vec<u8> = self
            .instances
            .iter()
            .flat_map(|circuit| &circuit[0])
            .flat_map(|v| v.to_repr().as_ref().to_vec())
            .collect();
        let witness: Vec<u8> = self
            .circuits
            .iter()
            .flat_map(|c| c.witness_bytes())
            .collect();
        RandomnessSource::derive(
            &self.seed,
            &self.params_digest,
            &digest(self.pk.get_vk().transcript_repr().to_repr().as_ref()),
            &x,
            &digest(&witness),
        )
    }

    /// Proves on a dedicated pool of `threads` threads.
    pub fn prove(&self, threads: usize) -> Vec<u8> {
        self.prove_with_rng(threads, self.source().sequential_rng())
    }

    /// As [`Self::prove`], with the caller's RNG in place of the job key.
    pub fn prove_with_rng(&self, threads: usize, rng: impl RngCore + Send) -> Vec<u8> {
        self.prove_with_engine(threads, rng, H2cEngine::new())
    }

    /// Proves while keeping a checkpoint at `path`, continuing from it if it is usable.
    /// `on_save` runs each time more progress is on disk.
    pub fn prove_resumable(
        &self,
        threads: usize,
        path: &Path,
        on_save: impl FnMut(Saved) + Send,
    ) -> io::Result<Resumed> {
        let source = self.source();
        let (checkpoint, rejection) = Checkpoint::open(
            path,
            Keys {
                job_id: source.subkey("job-id"),
                mac: source.subkey("checkpoint-mac"),
            },
        )?;
        let engine = ResumableMsm::new(
            H2cEngine::new(),
            checkpoint,
            quotient_prefix(path, &source),
            source.subkey("quotient-cache"),
            source.subkey("commitment-tag"),
            on_save,
        );
        let proof = self.prove_with_engine(threads, source.sequential_rng(), &engine);
        let stats = engine.into_stats();
        Ok(Resumed {
            proof,
            rejection,
            reused: stats.reused,
            computed: stats.computed,
            diverged: stats.diverged,
            save_error: stats.save_error,
            quotient_reused: stats.quotient_reused,
            quotient_computed: stats.quotient_computed,
            cache_error: stats.cache_error,
        })
    }

    /// Where [`Self::prove_resumable`] keeps a part of the quotient for this job.
    pub fn quotient_path(&self, path: &Path, part: usize) -> PathBuf {
        part_path(&quotient_prefix(path, &self.source()), part)
    }

    /// Number of parts the quotient is computed in.
    pub fn quotient_parts(&self) -> usize {
        self.pk.get_vk().get_domain().get_quotient_poly_degree()
    }

    /// Deletes this job's files, including what its killed runs left behind. Call it once the
    /// proof is stored safely. A run of the same job still in progress can no longer be resumed.
    pub fn discard_checkpoint(&self, path: &Path) -> io::Result<()> {
        let source = self.source();
        Checkpoint::discard(path, &source.subkey("job-id"))?;
        let prefix = quotient_prefix(path, &source);
        (0..self.quotient_parts()).try_for_each(|part| Sealed::discard(&part_path(&prefix, part)))
    }

    fn prove_with_engine(
        &self,
        threads: usize,
        rng: impl RngCore + Send,
        msm: impl MsmAccel<G1Affine> + Send,
    ) -> Vec<u8> {
        let engine = PlonkEngineConfig::new()
            .set_curve::<G1Affine>()
            .set_msm(msm)
            .build();
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("thread pool")
            .install(|| {
                let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);
                create_proof_with_engine::<
                    KZGCommitmentScheme<Bn256>,
                    ProverSHPLONK<'_, Bn256>,
                    _,
                    _,
                    _,
                    _,
                    _,
                >(
                    engine,
                    &self.params,
                    &self.pk,
                    &self.circuits,
                    &self.instances,
                    rng,
                    &mut transcript,
                )
                .expect("create_proof");
                transcript.finalize()
            })
    }

    /// Checks a proof with the fork's verifier, which ReProve does not modify.
    pub fn verify(&self, proof: &[u8]) -> bool {
        self.verify_with(proof, &self.instances)
    }

    /// As [`Self::verify`], against a different public input.
    pub fn verify_for_input(&self, proof: &[u8], x: u64) -> bool {
        self.verify_with(proof, &[vec![vec![Fr::from(x)]]])
    }

    fn verify_with(&self, proof: &[u8], instances: &[Vec<Vec<Fr>>]) -> bool {
        let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<_>>::init(proof);
        verify_proof_multi::<
            KZGCommitmentScheme<Bn256>,
            VerifierSHPLONK<Bn256>,
            _,
            _,
            SingleStrategy<_>,
        >(
            &self.params.verifier_params(),
            self.pk.get_vk(),
            instances,
            &mut transcript,
        )
    }
}

/// Result of [`ProvingJob::prove_resumable`].
pub struct Resumed {
    pub proof: Vec<u8>,
    /// Why an existing checkpoint was not used, if there was one.
    pub rejection: Option<Rejection>,
    /// Commitments taken from the checkpoint.
    pub reused: usize,
    /// Commitments computed in this run.
    pub computed: usize,
    /// An earlier run of this very job committed to something else, so the same masks now hide
    /// two different polynomials. Do not publish the proof: start over with a new seed. The usual
    /// cause is a [`Workload::witness_bytes`] that does not determine the whole witness.
    pub diverged: bool,
    /// First failure to write the checkpoint. The proof itself is unaffected.
    pub save_error: Option<io::Error>,
    /// Parts of the quotient read from their encrypted files, and computed in this run.
    pub quotient_reused: usize,
    pub quotient_computed: usize,
    /// First failure to write such a file. The proof itself is unaffected.
    pub cache_error: Option<io::Error>,
}

/// Named after the job, so that jobs sharing a checkpoint path do not evict each other.
fn quotient_prefix(path: &Path, source: &RandomnessSource) -> PathBuf {
    let id: String = source.subkey("job-id")[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{id}.quotient."));
    name.into()
}

fn digest(data: &[u8]) -> [u8; 32] {
    let hash = Blake2b::new().hash_length(32).hash(data);
    hash.as_bytes().try_into().expect("32-byte digest")
}

/// Hex digest identifying a proof.
pub fn proof_hash(proof: &[u8]) -> String {
    digest(proof).iter().map(|b| format!("{b:02x}")).collect()
}
