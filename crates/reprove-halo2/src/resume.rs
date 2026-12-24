//! Resume, as an MSM engine.
//!
//! The prover computes its commitments one after another through its MSM engine,
//! and with position-indexed blinding the n-th call has the same input in every run of a
//! job. So the engine records each result, and on resume returns it instead of computing
//! it again. The prover rebuilds everything else (witness, blinding, transcript).
//!
//! The quotient polynomial is the costliest step left. The prover evaluates it in independent
//! parts, and each is kept in its own file, encrypted because it derives from the witness. A
//! part is a function of the job, its number and the polynomials committed before it; the file
//! is bound to all three, so a value from any other state does not open.
//!
//! Files are written by a thread of their own, one after another, so that the prover does not
//! wait for the disk. An interruption loses what is still queued, at most a few saves.
//!
//! With the SRS streamed from disk the engine does not compute the MSMs, but it is still asked
//! for each commitment. The scalars are the same, so a checkpoint fits both modes.

use blake2b_simd::Params as Blake2b;
use halo2_middleware::zal::traits::MsmAccel;
use halo2curves::{
    ff::PrimeField,
    group::{Curve, GroupEncoding},
    CurveAffine,
};
use rayon::prelude::*;
use reprove_checkpoint::{Checkpoint, Entry, SaveError, Sealed, Unsealed};
use std::{
    io,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{
        mpsc::{sync_channel, SyncSender},
        Mutex,
    },
    thread,
};
use zeroize::Zeroizing;

/// Coefficients per block of a tag.
const TAG_BLOCK: usize = 4096;

/// What has just become durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saved {
    /// The checkpoint now holds this many commitments.
    Commitments(usize),
    /// This part of the quotient is on disk.
    QuotientPart(usize),
}

#[derive(Default)]
pub struct Stats {
    pub reused: usize,
    pub computed: usize,
    /// First failed save. Every later one is still tried, and holds all commitments so far.
    pub save_error: Option<io::Error>,
    /// Quotient parts read from disk, and computed in this run.
    pub quotient_reused: usize,
    pub quotient_computed: usize,
    /// First failure to write a quotient part. Costs only time on a later resume.
    pub cache_error: Option<io::Error>,
}

/// Panic payload of [`with_checkpoint`]: this commitment's tag is not the one in the checkpoint.
/// The MSM interface has no way to return an error.
#[derive(Clone, Copy, Debug)]
pub struct Diverged {
    pub commitment: usize,
}

/// Saves waiting for the disk. More would cost memory: a quotient part takes `32 n` bytes.
const QUEUE: usize = 1;

enum Save {
    Commitments(usize, Checkpoint),
    QuotientPart {
        part: usize,
        file: Sealed,
        context: [u8; 32],
        values: Zeroizing<Vec<u8>>,
    },
}

/// First failures to write a checkpoint and a quotient part.
type SaveErrors = (Option<io::Error>, Option<io::Error>);

/// Runs on its own thread until the prover is done.
fn write_saves(
    saves: impl IntoIterator<Item = Save>,
    mut on_save: impl FnMut(Saved),
) -> SaveErrors {
    let (mut save_error, mut cache_error) = (None, None);
    for save in saves {
        let (result, saved, error) = match save {
            Save::Commitments(n, checkpoint) => {
                let result = match checkpoint.save() {
                    Ok(()) => Ok(()),
                    Err(SaveError::Io(e)) => Err(e),
                    // The prover stops at its next save, or before it returns the proof.
                    Err(SaveError::Conflict(commitment)) => {
                        resume_unwind(Box::new(Diverged { commitment }))
                    }
                };
                (result, Saved::Commitments(n), &mut save_error)
            }
            Save::QuotientPart {
                part,
                file,
                context,
                values,
            } => (
                file.store(&context, &values),
                Saved::QuotientPart(part),
                &mut cache_error,
            ),
        };
        match result {
            Ok(()) => on_save(saved),
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    (save_error, cache_error)
}

struct State {
    checkpoint: Checkpoint,
    calls: usize,
    /// Running hash of the tags of all commitments so far.
    history: blake2b_simd::State,
    stats: Stats,
}

/// Wraps an MSM engine with a checkpoint.
pub struct ResumableMsm<M> {
    inner: M,
    saves: SyncSender<Save>,
    files: Files,
    state: Mutex<State>,
}

/// Where a job keeps its quotient parts, and the keys that protect its files.
pub struct Files {
    pub quotient_path: PathBuf,
    pub quotient_key: [u8; 32],
    pub tag_key: [u8; 32],
}

/// Runs `prove` with an engine that continues from `checkpoint` and extends it. Returns once
/// everything is on disk. `on_save` runs on the writing thread; if it panics, so does this.
pub fn with_checkpoint<M, R>(
    inner: M,
    checkpoint: Checkpoint,
    files: Files,
    on_save: impl FnMut(Saved) + Send,
    prove: impl FnOnce(&ResumableMsm<M>) -> R,
) -> (R, Stats) {
    thread::scope(|scope| {
        let (saves, queue) = sync_channel(QUEUE);
        let writer = scope.spawn(move || write_saves(queue, on_save));
        let engine = ResumableMsm {
            inner,
            saves,
            files,
            state: Mutex::new(State {
                checkpoint,
                calls: 0,
                history: Blake2b::new().hash_length(32).to_state(),
                stats: Stats::default(),
            }),
        };
        let result = catch_unwind(AssertUnwindSafe(|| prove(&engine)));
        let ResumableMsm { saves, state, .. } = engine;
        drop(saves);
        // The writer's panic comes first: it may be what stopped the prover.
        let (save_error, cache_error) = writer.join().unwrap_or_else(|e| resume_unwind(e));
        let result = result.unwrap_or_else(|e| resume_unwind(e));
        let mut stats = state.into_inner().unwrap().stats;
        stats.save_error = save_error;
        stats.cache_error = cache_error;
        (result, stats)
    })
}

/// Keyed, because an unblinded polynomial could otherwise be guessed from its hash.
///
/// Blocks are hashed in parallel, then their hashes. The block size is part of the tag, so it
/// must not depend on the number of threads. Changing anything here needs a new
/// [`reprove_checkpoint::FORMAT_VERSION`]: an old tag would look like a reused mask.
fn tag<S: PrimeField>(key: &[u8; 32], call: usize, coeffs: &[S]) -> [u8; 32] {
    let hasher = |personal: &[u8; 16]| {
        let mut params = Blake2b::new();
        params.hash_length(32).key(key).personal(personal);
        params
    };
    let blocks: Vec<_> = coeffs
        .par_chunks(TAG_BLOCK)
        .map(|block| {
            let mut hash = hasher(b"ReProve-tag-leaf").to_state();
            for c in block {
                hash.update(c.to_repr().as_ref());
            }
            hash.finalize()
        })
        .collect();
    let mut hash = hasher(b"ReProve-tag-root").to_state();
    hash.update(&(call as u64).to_le_bytes());
    hash.update(&(coeffs.len() as u64).to_le_bytes());
    for block in &blocks {
        hash.update(block.as_bytes());
    }
    hash.finalize().as_bytes().try_into().expect("32-byte tag")
}

impl<M> ResumableMsm<M> {
    fn save(&self, save: Save) {
        if self.saves.send(save).is_err() {
            // The writer panicked. `with_checkpoint` passes that panic on.
            resume_unwind(Box::new("the checkpoint writer stopped"));
        }
    }

    /// The next commitment of the job: from the checkpoint if it has it, else computed and saved.
    fn next_commitment<C: CurveAffine + GroupEncoding>(
        &self,
        coeffs: &[C::Scalar],
        compute: impl FnOnce() -> C::Curve,
    ) -> C::Curve {
        let call = {
            let mut state = self.state.lock().unwrap();
            state.calls += 1;
            state.calls - 1
        };
        let tag = tag(&self.files.tag_key, call, coeffs);
        {
            let mut state = self.state.lock().unwrap();
            state.history.update(&tag);
            if let Some(entry) = state.checkpoint.entries().get(call) {
                if entry.tag != tag {
                    // Leave the file as it is: overwriting it would hide this from the next run.
                    drop(state);
                    resume_unwind(Box::new(Diverged { commitment: call }));
                }
                let mut repr = <C as GroupEncoding>::Repr::default();
                if repr.as_ref().len() == entry.commitment.len() {
                    repr.as_mut().copy_from_slice(&entry.commitment);
                    if let Some(point) = Option::<C>::from(<C as GroupEncoding>::from_bytes(&repr))
                    {
                        state.stats.reused += 1;
                        return point.into();
                    }
                }
                state.checkpoint.truncate(call);
            }
        }

        let result = compute();

        let checkpoint = {
            let mut state = self.state.lock().unwrap();
            state.stats.computed += 1;
            state.checkpoint.push(Entry {
                tag,
                commitment: result.to_affine().to_bytes().as_ref().to_vec(),
            });
            state.checkpoint.clone()
        };
        self.save(Save::Commitments(call + 1, checkpoint));
        result
    }
}

impl<C, M> MsmAccel<C> for &ResumableMsm<M>
where
    C: CurveAffine + GroupEncoding,
    M: MsmAccel<C>,
{
    fn msm(&self, coeffs: &[C::Scalar], base: &[C]) -> C::Curve {
        self.next_commitment::<C>(coeffs, || self.inner.msm(coeffs, base))
    }

    fn commitment(&self, coeffs: &[C::Scalar], compute: &mut dyn FnMut() -> C::Curve) -> C::Curve {
        self.next_commitment::<C>(coeffs, compute)
    }

    fn cached(&self, part: usize, compute: &mut dyn FnMut() -> Vec<C::Scalar>) -> Vec<C::Scalar> {
        let mut context = self.state.lock().unwrap().history.clone();
        context.update(&(part as u64).to_le_bytes());
        let context = context.finalize().as_bytes().try_into().expect("32 bytes");
        let file = Sealed::new(
            &part_path(&self.files.quotient_path, part),
            self.files.quotient_key,
        );

        if let Unsealed::Value(bytes) = file.load(&context) {
            if let Some(values) = decode(&bytes) {
                self.state.lock().unwrap().stats.quotient_reused += 1;
                return values;
            }
        }
        let values = compute();
        self.state.lock().unwrap().stats.quotient_computed += 1;
        self.save(Save::QuotientPart {
            part,
            file,
            context,
            values: encode(&values),
        });
        values
    }

    // The prover does not use the descriptor API; these calls are not recorded.

    type CoeffsDescriptor<'c> = M::CoeffsDescriptor<'c>;
    type BaseDescriptor<'b> = M::BaseDescriptor<'b>;

    fn get_coeffs_descriptor<'c>(&self, coeffs: &'c [C::Scalar]) -> Self::CoeffsDescriptor<'c> {
        self.inner.get_coeffs_descriptor(coeffs)
    }

    fn get_base_descriptor<'b>(&self, base: &'b [C]) -> Self::BaseDescriptor<'b> {
        self.inner.get_base_descriptor(base)
    }

    fn msm_with_cached_scalars(&self, coeffs: &Self::CoeffsDescriptor<'_>, base: &[C]) -> C::Curve {
        self.inner.msm_with_cached_scalars(coeffs, base)
    }

    fn msm_with_cached_base(
        &self,
        coeffs: &[C::Scalar],
        base: &Self::BaseDescriptor<'_>,
    ) -> C::Curve {
        self.inner.msm_with_cached_base(coeffs, base)
    }

    fn msm_with_cached_inputs(
        &self,
        coeffs: &Self::CoeffsDescriptor<'_>,
        base: &Self::BaseDescriptor<'_>,
    ) -> C::Curve {
        self.inner.msm_with_cached_inputs(coeffs, base)
    }
}

/// File of one quotient part, given the common prefix.
pub fn part_path(prefix: &Path, part: usize) -> PathBuf {
    let mut name = prefix.as_os_str().to_owned();
    name.push(part.to_string());
    name.into()
}

fn encode<S: PrimeField>(values: &[S]) -> Zeroizing<Vec<u8>> {
    let size = S::Repr::default().as_ref().len();
    let mut bytes = Zeroizing::new(vec![0; size * values.len()]);
    bytes
        .par_chunks_exact_mut(size)
        .zip(values)
        .for_each(|(out, v)| out.copy_from_slice(v.to_repr().as_ref()));
    bytes
}

fn decode<S: PrimeField>(bytes: &[u8]) -> Option<Vec<S>> {
    bytes
        .par_chunks(S::Repr::default().as_ref().len())
        .map(|chunk| {
            let mut repr = S::Repr::default();
            (repr.as_ref().len() == chunk.len()).then(|| repr.as_mut().copy_from_slice(chunk))?;
            S::from_repr_vartime(repr)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_middleware::zal::impls::H2cEngine;
    use halo2curves::bn256::{Fr, G1Affine, G1};
    use reprove_checkpoint::Keys;
    use std::fs;

    /// Runs `prove` with a checkpoint in `dir`.
    fn run_in<R>(dir: &Path, prove: impl FnOnce(&ResumableMsm<H2cEngine>) -> R) -> (R, Stats) {
        let keys = Keys {
            job_id: [1; 32],
            mac: [2; 32],
        };
        let (checkpoint, rejection) = Checkpoint::open(&dir.join("job.ckpt"), keys).unwrap();
        assert!(rejection.is_none());
        let files = Files {
            quotient_path: dir.join("part"),
            quotient_key: [4; 32],
            tag_key: [3; 32],
        };
        with_checkpoint(H2cEngine::new(), checkpoint, files, |_| {}, prove)
    }

    /// Tags are stored, so they must not change with the thread count or by accident. Computed
    /// separately with Python's hashlib.
    #[test]
    fn tags_are_stable() {
        let coeffs: Vec<_> = (0..2 * TAG_BLOCK as u64 + 5).map(Fr::from).collect();
        for threads in [1, 3, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let tag: String = pool
                .install(|| tag(&[3; 32], 7, &coeffs))
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                tag,
                "ca3c38165161d804f88cf870bbeadcb2ddc93d86a35f94a9a8c72765d3a8c63d"
            );
        }
    }

    /// A disk that is full for a while costs only the saves it refused.
    #[test]
    fn saving_goes_on_after_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        // Saving fails while this directory is missing.
        let parent = dir.path().join("later");
        let path = parent.join("job.ckpt");
        let keys = || Keys {
            job_id: [1; 32],
            mac: [2; 32],
        };
        let (mut checkpoint, _) = Checkpoint::open(&path, keys()).unwrap();
        let saves = (1..=3).map(|n| {
            if n == 2 {
                fs::create_dir(&parent).unwrap();
            }
            checkpoint.push(Entry {
                tag: [n as u8; 32],
                commitment: vec![n as u8],
            });
            Save::Commitments(n, checkpoint.clone())
        });
        let mut saved = Vec::new();
        let (save_error, cache_error) = write_saves(saves, |s| saved.push(s));
        assert!(save_error.is_some() && cache_error.is_none());
        assert_eq!(saved, [Saved::Commitments(2), Saved::Commitments(3)]);
        let (checkpoint, _) = Checkpoint::open(&path, keys()).unwrap();
        assert_eq!(checkpoint.entries().len(), 3);
    }

    /// An authentic file whose content no longer matches what the prover commits to.
    #[test]
    fn commitment_with_a_wrong_tag_stops_the_prover() {
        let dir = tempfile::tempdir().unwrap();
        let run = |scalars: [u64; 3]| {
            let base = [G1Affine::generator()];
            let (points, stats) = run_in(dir.path(), |engine| {
                scalars.map(|s| engine.msm(&[Fr::from(s)], &base))
            });
            assert_eq!(points, scalars.map(|s| G1::generator() * Fr::from(s)));
            stats.reused
        };
        assert_eq!(run([5, 6, 7]), 0);
        assert_eq!(run([5, 6, 7]), 3);
        // Again and again, not only the first time.
        for _ in 0..2 {
            let panic = catch_unwind(AssertUnwindSafe(|| run([5, 9, 7]))).unwrap_err();
            assert_eq!(panic.downcast::<Diverged>().unwrap().commitment, 1);
        }
        assert_eq!(run([5, 6, 7]), 3);
    }

    /// The cached value opens only after the same sequence of commitments.
    #[test]
    fn quotient_is_bound_to_the_commitments_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let run = |scalar: u64, part: usize, value: u64| {
            let (got, stats) = run_in(dir.path(), |engine| {
                engine.msm(&[Fr::from(scalar)], &[G1Affine::generator()]);
                let compute = &mut || vec![Fr::from(value), -Fr::from(value)];
                MsmAccel::<G1Affine>::cached(&engine, part, compute)
            });
            assert_eq!(got[1], -got[0]);
            (got[0], stats.quotient_reused)
        };
        assert_eq!(run(5, 0, 100), (Fr::from(100), 0));
        assert_eq!(run(5, 0, 200), (Fr::from(100), 1));
        // One part's file does not pass for another's.
        fs::copy(dir.path().join("part0"), dir.path().join("part1")).unwrap();
        assert_eq!(run(5, 1, 250), (Fr::from(250), 0));
        // Without its checkpoint, a run with other commitments does not stop.
        fs::remove_file(dir.path().join("job.ckpt")).unwrap();
        assert_eq!(run(6, 0, 300), (Fr::from(300), 0));
    }
}
