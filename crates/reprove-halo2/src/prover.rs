//! Resumable proving for any halo2 circuit over BN254 (KZG, with SHPLONK or GWC openings).
//!
//! ```no_run
//! # use halo2_proofs::{plonk::*, poly::kzg::commitment::ParamsKZG};
//! # use halo2curves::bn256::{Bn256, Fr, G1Affine};
//! # fn example<C: Circuit<Fr>>(params: ParamsKZG<Bn256>, pk: ProvingKey<G1Affine>, circuit: C,
//! #     public: Vec<Vec<Fr>>, secret_input: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
//! use reprove_halo2::prover::{params_digest, Job};
//!
//! let seed = reprove_seed::load("job.seed".as_ref())?;
//! let digest = params_digest(&params);
//! let (circuits, instances) = ([circuit], [public]);
//! let job = Job::new(&params, &digest, &pk, &circuits, &instances, secret_input, &seed);
//! // Killed at any point, the same call continues where it stopped.
//! let run = job.prove_resumable("job.ckpt".as_ref(), |_| {})?;
//! reprove_checkpoint::write_file("job.proof".as_ref(), &run.proof)?;
//! job.discard_checkpoint("job.ckpt".as_ref())?;
//! # Ok(())
//! # }
//! ```

use crate::resume::{part_path, with_checkpoint, Diverged, Files, Saved};
use blake2b_simd::{Params as Blake2b, State};
use halo2_middleware::zal::{
    impls::{H2cEngine, PlonkEngineConfig},
    traits::MsmAccel,
};
use halo2_proofs::{
    plonk::{
        create_proof_with_engine, verify_proof_multi, Circuit, Error as ProofError, ProvingKey,
    },
    poly::{
        commitment::{self, Params},
        kzg::{
            commitment::{KZGCommitmentScheme, ParamsKZG},
            multiopen::{ProverGWC, ProverSHPLONK, VerifierGWC, VerifierSHPLONK},
            strategy::SingleStrategy,
        },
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
use reprove_rand::{JobKey, Seed};
use std::{
    fmt, io,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
};

/// How the prover opens its commitments at the end. The verifier must use the same one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Multiopen {
    #[default]
    Shplonk,
    Gwc,
}

/// Why there is no proof.
#[derive(Debug)]
pub enum Error {
    /// The prover refused the job, for example because the public inputs do not fit the circuit.
    Proof(ProofError),
    /// An existing checkpoint could not be read or moved aside.
    Checkpoint(io::Error),
    /// Another run of this very job, earlier or at the same time, committed to something else at
    /// this commitment. Finishing could hide two different polynomials behind the same masks, and
    /// publishing both proofs could then leak the witness. The checkpoint is left alone, so that
    /// every later run stops too: start over with a new seed. The usual cause is witness
    /// generation that is not deterministic.
    Diverged { commitment: usize },
    /// The SRS is streamed from disk, and a file could not be read or is not the one that
    /// `ParamsKZG::enable_streaming` wrote. The checkpoint stays good: restore the files and
    /// prove again.
    Srs(io::Error),
    /// The finished proof does not verify, so it is withheld: a wrong proof is useless and, after
    /// a fault, might leak the witness. Usually the witness or the public inputs do not satisfy
    /// the circuit. If they do, something went wrong while computing. The checkpoint is kept and
    /// would lead to the same result: call [`Job::discard_checkpoint`] and start over with a new
    /// seed.
    Invalid,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proof(e) => write!(f, "proving failed: {e}"),
            Self::Checkpoint(e) => write!(f, "the checkpoint cannot be used: {e}"),
            Self::Diverged { commitment } => write!(
                f,
                "another run of this job computed a different commitment {commitment}: \
                 use a new seed"
            ),
            Self::Srs(e) => write!(f, "the SRS cannot be read: {e}"),
            Self::Invalid => write!(
                f,
                "the proof does not verify: the inputs do not satisfy the circuit, \
                 or the computation went wrong"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Result of [`Job::prove_resumable`].
pub struct Resumed {
    /// Already verified.
    pub proof: Vec<u8>,
    /// Why an existing checkpoint was not used, if there was one.
    pub rejection: Option<Rejection>,
    /// Commitments taken from the checkpoint.
    pub reused: usize,
    /// Commitments computed in this run.
    pub computed: usize,
    /// First failure to write the checkpoint. The proof itself is unaffected, and later saves
    /// were still tried.
    pub save_error: Option<io::Error>,
    /// Parts of the quotient read from their encrypted files, and computed in this run.
    pub quotient_reused: usize,
    pub quotient_computed: usize,
    /// First failure to write such a file. The proof itself is unaffected.
    pub cache_error: Option<io::Error>,
}

/// One proof to make. The same inputs always give the same proof.
///
/// Proving runs on the current rayon pool.
pub struct Job<'a, C> {
    params: &'a ParamsKZG<Bn256>,
    pk: &'a ProvingKey<G1Affine>,
    circuits: &'a [C],
    instances: &'a [Vec<Vec<Fr>>],
    multiopen: Multiopen,
    key: JobKey,
}

impl<'a, C: Circuit<Fr>> Job<'a, C> {
    /// `instances[c][i]` is instance column `i` of `circuits[c]`. `params_digest` comes from
    /// [`params_digest`], taken once per SRS.
    ///
    /// `witness` stands for all secret inputs of all circuits, in an unambiguous encoding. It
    /// must determine every value the circuits assign, except what follows from the public inputs
    /// and the challenges. Otherwise the job cannot be resumed and, if the circuits have several
    /// advice phases, two proofs of it could leak the witness. See `docs/security.md`.
    pub fn new(
        params: &'a ParamsKZG<Bn256>,
        params_digest: &[u8; 32],
        pk: &'a ProvingKey<G1Affine>,
        circuits: &'a [C],
        instances: &'a [Vec<Vec<Fr>>],
        witness: &[u8],
        seed: &Seed,
    ) -> Self {
        let multiopen = Multiopen::Shplonk;
        Self::with_multiopen(
            params,
            params_digest,
            pk,
            circuits,
            instances,
            witness,
            seed,
            multiopen,
        )
    }

    /// As [`Self::new`], with a choice of opening. The two are different jobs with different
    /// masks.
    #[allow(clippy::too_many_arguments)]
    pub fn with_multiopen(
        params: &'a ParamsKZG<Bn256>,
        params_digest: &[u8; 32],
        pk: &'a ProvingKey<G1Affine>,
        circuits: &'a [C],
        instances: &'a [Vec<Vec<Fr>>],
        witness: &[u8],
        seed: &Seed,
        multiopen: Multiopen,
    ) -> Self {
        let mut x = encode_instances(instances);
        // The encoding above shows its own end, so a suffix cannot be mistaken for a value.
        if multiopen == Multiopen::Gwc {
            x.extend(b"GWC");
        }
        let key = JobKey::derive(
            seed,
            params_digest,
            &digest(pk.get_vk().transcript_repr().to_repr().as_ref()),
            &x,
            &digest(witness),
        );
        Self {
            params,
            pk,
            circuits,
            instances,
            multiopen,
            key,
        }
    }

    /// Proves without a checkpoint. The proof is verified before it is returned.
    pub fn prove(&self) -> Result<Vec<u8>, Error> {
        self.checked(self.prove_with(self.key.prover_rng(), H2cEngine::new())?)
    }

    fn checked(&self, proof: Vec<u8>) -> Result<Vec<u8>, Error> {
        if self.verify(&proof) {
            Ok(proof)
        } else {
            Err(Error::Invalid)
        }
    }

    /// Proves while keeping a checkpoint at `path`, continuing from it if it is usable.
    /// `on_save` runs each time more progress is on disk, on the thread that writes it. The prover
    /// does not wait for the disk, except at the end. The proof is verified before it is returned.
    pub fn prove_resumable(
        &self,
        path: &Path,
        on_save: impl FnMut(Saved) + Send,
    ) -> Result<Resumed, Error> {
        let key = &self.key;
        let keys = Keys {
            job_id: key.subkey("job-id"),
            mac: key.subkey("checkpoint-mac"),
        };
        let (checkpoint, rejection) = Checkpoint::open(path, keys).map_err(Error::Checkpoint)?;
        let files = Files {
            quotient_path: self.quotient_prefix(path),
            quotient_key: key.subkey("quotient-cache"),
            tag_key: key.subkey("commitment-tag"),
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            with_checkpoint(H2cEngine::new(), checkpoint, files, on_save, |engine| {
                self.prove_with(key.prover_rng(), engine)
            })
        }));
        let (proof, stats) = match result {
            Ok(done) => done,
            Err(panic) => match panic.downcast::<Diverged>() {
                Ok(d) => {
                    return Err(Error::Diverged {
                        commitment: d.commitment,
                    })
                }
                Err(panic) => resume_unwind(panic),
            },
        };
        Ok(Resumed {
            proof: self.checked(proof?)?,
            rejection,
            reused: stats.reused,
            computed: stats.computed,
            save_error: stats.save_error,
            quotient_reused: stats.quotient_reused,
            quotient_computed: stats.quotient_computed,
            cache_error: stats.cache_error,
        })
    }

    /// Checks a proof with the fork's verifier, which ReProve does not modify.
    pub fn verify(&self, proof: &[u8]) -> bool {
        verify(self.params, self.pk, self.instances, self.multiopen, proof)
    }

    /// Where [`Self::prove_resumable`] keeps a part of the quotient for this job.
    pub fn quotient_path(&self, path: &Path, part: usize) -> PathBuf {
        part_path(&self.quotient_prefix(path), part)
    }

    /// Number of parts the quotient is computed in.
    pub fn quotient_parts(&self) -> usize {
        self.pk.get_vk().get_domain().get_quotient_poly_degree()
    }

    /// Deletes this job's files, including what its killed runs left behind. Call it once the
    /// proof is stored safely. A run of the same job still in progress can no longer be resumed.
    pub fn discard_checkpoint(&self, path: &Path) -> io::Result<()> {
        Checkpoint::discard(path, &self.key.subkey("job-id"))?;
        (0..self.quotient_parts())
            .try_for_each(|part| Sealed::discard(&self.quotient_path(path, part)))
    }

    /// Named after the job, so that jobs sharing a checkpoint path do not evict each other.
    fn quotient_prefix(&self, path: &Path) -> PathBuf {
        let id: String = self.key.subkey("job-id")[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".{id}.quotient."));
        name.into()
    }

    pub(crate) fn prove_with(
        &self,
        rng: impl RngCore,
        msm: impl MsmAccel<G1Affine>,
    ) -> Result<Vec<u8>, Error> {
        match self.multiopen {
            Multiopen::Shplonk => self.create::<ProverSHPLONK<'_, Bn256>>(rng, msm),
            Multiopen::Gwc => self.create::<ProverGWC<'_, Bn256>>(rng, msm),
        }
    }

    fn create<P: commitment::Prover<'a, Scheme>>(
        &self,
        rng: impl RngCore,
        msm: impl MsmAccel<G1Affine>,
    ) -> Result<Vec<u8>, Error> {
        let engine = PlonkEngineConfig::new()
            .set_curve::<G1Affine>()
            .set_msm(msm)
            .build();
        let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);
        let result = catch_unwind(AssertUnwindSafe(|| {
            create_proof_with_engine::<Scheme, P, _, _, _, _, _>(
                engine,
                self.params,
                self.pk,
                self.circuits,
                self.instances,
                rng,
                &mut transcript,
            )
        }));
        match result {
            Ok(Ok(())) => Ok(transcript.finalize()),
            Ok(Err(e)) => Err(Error::Proof(e)),
            // How the streaming code reports an unusable file.
            Err(panic) => match panic.downcast::<io::Error>() {
                Ok(e) => Err(Error::Srs(*e)),
                Err(panic) => resume_unwind(panic),
            },
        }
    }
}

type Scheme = KZGCommitmentScheme<Bn256>;

pub(crate) fn verify(
    params: &ParamsKZG<Bn256>,
    pk: &ProvingKey<G1Affine>,
    instances: &[Vec<Vec<Fr>>],
    multiopen: Multiopen,
    proof: &[u8],
) -> bool {
    let params = params.verifier_params();
    let vk = pk.get_vk();
    let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<_>>::init(proof);
    match multiopen {
        Multiopen::Shplonk => verify_proof_multi::<
            Scheme,
            VerifierSHPLONK<Bn256>,
            _,
            _,
            SingleStrategy<_>,
        >(&params, vk, instances, &mut transcript),
        Multiopen::Gwc => {
            verify_proof_multi::<Scheme, VerifierGWC<Bn256>, _, _, SingleStrategy<_>>(
                &params,
                vk,
                instances,
                &mut transcript,
            )
        }
    }
}

/// Digest of the whole SRS. Take it while the SRS is in memory, before
/// `ParamsKZG::enable_streaming`; the job key must not depend on where the SRS is kept.
pub fn params_digest(params: &ParamsKZG<Bn256>) -> [u8; 32] {
    struct Hasher(State);
    impl io::Write for Hasher {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.update(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut hasher = Hasher(Blake2b::new().hash_length(32).to_state());
    params.write(&mut hasher).expect("hashing does not fail");
    hasher
        .0
        .finalize()
        .as_bytes()
        .try_into()
        .expect("32-byte digest")
}

/// All public inputs. Every list is preceded by its length, so that values cannot move from one
/// column or circuit to another without changing the encoding.
fn encode_instances(instances: &[Vec<Vec<Fr>>]) -> Vec<u8> {
    let mut out = Vec::new();
    let length = |out: &mut Vec<u8>, n: usize| out.extend((n as u64).to_le_bytes());
    length(&mut out, instances.len());
    for circuit in instances {
        length(&mut out, circuit.len());
        for column in circuit {
            length(&mut out, column.len());
            for value in column {
                out.extend(value.to_repr().as_ref());
            }
        }
    }
    out
}

pub(crate) fn digest(data: &[u8]) -> [u8; 32] {
    let hash = Blake2b::new().hash_length(32).hash(data);
    hash.as_bytes().try_into().expect("32-byte digest")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_inputs_are_encoded_unambiguously() {
        let v = |n: u64| Fr::from(n);
        let all = [
            vec![vec![vec![v(1), v(2)]]],
            vec![vec![vec![v(1)], vec![v(2)]]],
            vec![vec![vec![v(1)]], vec![vec![v(2)]]],
            vec![vec![vec![v(1), v(2)], vec![]]],
            vec![vec![vec![], vec![v(1), v(2)]]],
            vec![vec![vec![v(1), v(3)]]],
            vec![vec![vec![v(1), v(2), v(0)]]],
        ];
        let distinct: std::collections::HashSet<_> =
            all.iter().map(|x| encode_instances(x)).collect();
        assert_eq!(distinct.len(), all.len());
    }
}
