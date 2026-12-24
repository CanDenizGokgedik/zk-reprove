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
        "c34891c0b7434237bdfbdf1230d991a6c8b25bf3e82b1be55858f5417807378d",
    );
}

#[test]
fn merkle_circuit() {
    check(
        MerkleJob::new(MIN_K, SEED),
        "09b8813075a732c8836777aaafe51aa4adcd15097cd8fcfd69e83775a2d66cd9",
    );
}
