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
        "bde9fc0fc4054f8e1fb86810df973408c11738cdb228ad02da67bd793ad8c786",
    );
}

#[test]
fn merkle_circuit() {
    check(
        MerkleJob::new(MIN_K, SEED),
        "fb40ae9d793eae60c8db46b3dc9cbf380a949283ee6f07d12b4168dbe52a9bf2",
    );
}
