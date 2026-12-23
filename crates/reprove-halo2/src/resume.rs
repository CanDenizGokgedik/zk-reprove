//! Resume, as an MSM engine.
//!
//! The in-memory prover computes its commitments one after another through its MSM engine,
//! and with position-indexed blinding the n-th call has the same input in every run of a
//! job. So the engine records each result, and on resume returns it instead of computing
//! it again. The prover rebuilds everything else (witness, blinding, transcript).
//!
//! The quotient polynomial is the costliest step left, so it is kept too, encrypted because
//! it derives from the witness. It is a function of the job and of the polynomials committed
//! before it; the file is bound to both, so a value from any other state does not open.
//!
//! The streaming SRS mode bypasses the engine, so it is not covered.

use blake2b_simd::Params as Blake2b;
use halo2_middleware::zal::traits::MsmAccel;
use halo2curves::{
    ff::PrimeField,
    group::{Curve, GroupEncoding},
    CurveAffine,
};
use rayon::prelude::*;
use reprove_checkpoint::{Checkpoint, Entry, Sealed, Unsealed};
use std::{io, sync::Mutex};
use zeroize::Zeroizing;

#[derive(Default)]
pub struct Stats {
    pub reused: usize,
    pub computed: usize,
    /// First failed save. Saving stops there; proving goes on.
    pub save_error: Option<io::Error>,
    /// The quotient came from the cache.
    pub quotient_reused: bool,
    /// Failure to write the quotient cache. Costs only time on a later resume.
    pub cache_error: Option<io::Error>,
}

struct State<F> {
    checkpoint: Checkpoint,
    calls: usize,
    /// Running hash of the tags of all commitments so far.
    history: blake2b_simd::State,
    stats: Stats,
    on_save: F,
}

/// Wraps an MSM engine with a checkpoint.
pub struct ResumableMsm<M, F> {
    inner: M,
    tag_key: [u8; 32],
    quotient: Sealed,
    state: Mutex<State<F>>,
}

impl<M, F: FnMut(usize)> ResumableMsm<M, F> {
    pub fn new(
        inner: M,
        checkpoint: Checkpoint,
        quotient: Sealed,
        tag_key: [u8; 32],
        on_save: F,
    ) -> Self {
        Self {
            inner,
            tag_key,
            quotient,
            state: Mutex::new(State {
                checkpoint,
                calls: 0,
                history: Blake2b::new().hash_length(32).to_state(),
                stats: Stats::default(),
                on_save,
            }),
        }
    }

    pub fn into_stats(self) -> Stats {
        self.state.into_inner().unwrap().stats
    }

    /// Keyed, because an unblinded polynomial could otherwise be guessed from its hash.
    fn tag<S: PrimeField>(&self, call: usize, coeffs: &[S]) -> [u8; 32] {
        let mut hash = Blake2b::new().hash_length(32).key(&self.tag_key).to_state();
        hash.update(&(call as u64).to_le_bytes());
        for c in coeffs {
            hash.update(c.to_repr().as_ref());
        }
        hash.finalize().as_bytes().try_into().expect("32-byte tag")
    }
}

impl<C, M, F> MsmAccel<C> for &ResumableMsm<M, F>
where
    C: CurveAffine + GroupEncoding,
    M: MsmAccel<C>,
    F: FnMut(usize),
{
    fn msm(&self, coeffs: &[C::Scalar], base: &[C]) -> C::Curve {
        let call = {
            let mut state = self.state.lock().unwrap();
            state.calls += 1;
            state.calls - 1
        };
        let tag = self.tag(call, coeffs);
        {
            let mut state = self.state.lock().unwrap();
            state.history.update(&tag);
            if let Some(entry) = state.checkpoint.entries().get(call) {
                if entry.tag == tag {
                    let mut repr = <C as GroupEncoding>::Repr::default();
                    if repr.as_ref().len() == entry.commitment.len() {
                        repr.as_mut().copy_from_slice(&entry.commitment);
                        if let Some(point) =
                            Option::<C>::from(<C as GroupEncoding>::from_bytes(&repr))
                        {
                            state.stats.reused += 1;
                            return point.into();
                        }
                    }
                }
                // Not what this run commits to: nothing from here on can be trusted.
                state.checkpoint.truncate(call);
            }
        }

        let result = self.inner.msm(coeffs, base);

        let mut state = self.state.lock().unwrap();
        state.stats.computed += 1;
        if state.checkpoint.entries().len() == call && state.stats.save_error.is_none() {
            state.checkpoint.push(Entry {
                tag,
                commitment: result.to_affine().to_bytes().as_ref().to_vec(),
            });
            match state.checkpoint.save() {
                Ok(()) => (state.on_save)(call + 1),
                Err(e) => state.stats.save_error = Some(e),
            }
        }
        result
    }

    fn cached(&self, compute: &mut dyn FnMut() -> Vec<C::Scalar>) -> Vec<C::Scalar> {
        let history = self.state.lock().unwrap().history.finalize();
        let context = history.as_bytes().try_into().expect("32-byte hash");
        if let Unsealed::Value(bytes) = self.quotient.load(&context) {
            if let Some(values) = decode(&bytes) {
                self.state.lock().unwrap().stats.quotient_reused = true;
                return values;
            }
        }
        let values = compute();
        if let Err(e) = self.quotient.store(&context, &encode(&values)) {
            self.state.lock().unwrap().stats.cache_error = Some(e);
        }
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

    /// An authentic file whose content no longer matches what the prover commits to.
    #[test]
    fn commitment_with_a_wrong_tag_is_recomputed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.ckpt");
        let run = |scalars: [u64; 3]| {
            let keys = Keys {
                job_id: [1; 32],
                mac: [2; 32],
            };
            let (checkpoint, rejection) = Checkpoint::open(&path, keys).unwrap();
            assert!(rejection.is_none());
            let cache = Sealed::new(&dir.path().join("cache"), [4; 32]);
            let engine = ResumableMsm::new(H2cEngine::new(), checkpoint, cache, [3; 32], |_| {});
            let base = [G1Affine::generator()];
            let points = scalars.map(|s| (&engine).msm(&[Fr::from(s)], &base));
            assert_eq!(points, scalars.map(|s| G1::generator() * Fr::from(s)));
            engine.into_stats().reused
        };
        assert_eq!(run([5, 6, 7]), 0);
        assert_eq!(run([5, 6, 7]), 3);
        assert_eq!(run([5, 9, 7]), 1, "everything after a mismatch is dropped");
        assert_eq!(run([5, 9, 7]), 3);
    }

    /// The cached value opens only after the same sequence of commitments.
    #[test]
    fn quotient_is_bound_to_the_commitments_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let run = |scalar: u64, value: u64| {
            let keys = Keys {
                job_id: [1; 32],
                mac: [2; 32],
            };
            let (checkpoint, _) = Checkpoint::open(&dir.path().join("job.ckpt"), keys).unwrap();
            let cache = Sealed::new(&dir.path().join("cache"), [4; 32]);
            let engine = ResumableMsm::new(H2cEngine::new(), checkpoint, cache, [3; 32], |_| {});
            (&engine).msm(&[Fr::from(scalar)], &[G1Affine::generator()]);
            let compute = &mut || vec![Fr::from(value), -Fr::from(value)];
            let got = MsmAccel::<G1Affine>::cached(&&engine, compute);
            assert_eq!(got[1], -got[0]);
            (got[0], engine.into_stats().quotient_reused)
        };
        assert_eq!(run(5, 100), (Fr::from(100), false));
        assert_eq!(run(5, 200), (Fr::from(100), true));
        assert_eq!(run(6, 300), (Fr::from(300), false));
    }
}
