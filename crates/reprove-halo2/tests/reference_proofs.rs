//! Reference proofs. CI runs this on x86-64 and ARM64, so passing on both means that the two
//! architectures produce the same bytes.
//!
//! A mismatch on every platform means the proof itself changed. Update a hash only if that is
//! intended; changing how blinding is derived also needs a new `reprove_rand::SCHEME_VERSION`.

use reprove_halo2::{merkle::MIN_K, proof_hash, Job, MerkleJob, ProvingJob, Workload};

const SEED: [u8; 32] = [42; 32];

fn check<C: Workload>(job: ProvingJob<C>, expected: &str) {
    let proof = job.prove(2);
    assert!(job.verify(&proof));
    assert_eq!(proof_hash(&proof), expected);
}

#[test]
fn all_arguments_circuit() {
    check(
        Job::new(8, SEED),
        "c5f4cbbf25895dd97685d277d37d40de7181ba72c70e55cfb8f15b9e70ff5ad7",
    );
}

#[test]
fn merkle_circuit() {
    check(
        MerkleJob::new(MIN_K, SEED),
        "6961d80ccea7932e919fc95edb17775476571c49680709d2a76ef3294ebce699",
    );
}
