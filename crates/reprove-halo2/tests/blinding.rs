//! Every blinding value is derived by position from one key.

use rand_core::{impls, Error, RngCore};
use reprove_halo2::Job;

const K: u32 = 8;

/// Counts the bytes drawn from it.
struct CountingRng<'a>(&'a mut usize);

impl RngCore for CountingRng<'_> {
    fn next_u32(&mut self) -> u32 {
        impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        *self.0 += dest.len();
        dest.fill(9);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Any other draw would be sequential state that a resume could not rebuild.
#[test]
fn prover_draws_only_the_key() {
    let job = Job::with_circuits(K, [42; 32], 2);
    let mut drawn = 0;
    let proof = job.prove_with_rng(3, CountingRng(&mut drawn));
    assert!(job.verify(&proof));
    assert_eq!(drawn, 32);
}

/// The circuits have the same witness, so equal masks would give equal commitments.
/// The proof opens with the first-phase commitments: `a, b` of circuit 0, then of circuit 1.
#[test]
fn circuits_in_one_proof_get_different_masks() {
    let job = Job::with_circuits(K, [42; 32], 2);
    let proof = job.prove(1);
    assert!(job.verify(&proof));
    assert!(job.prove(8) == proof);
    assert_ne!(proof[..32], proof[64..96]);
    assert_ne!(proof[32..64], proof[96..128]);
}

/// Under `audit`, the source panics if any value is requested twice.
#[cfg(feature = "audit")]
#[test]
fn no_blinding_value_is_used_twice() {
    for circuits in [1, 3] {
        let job = Job::with_circuits(K, [42; 32], circuits);
        assert!(job.verify(&job.prove(4)));
    }
}
