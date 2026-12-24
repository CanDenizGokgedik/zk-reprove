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
        "db9d8be3c51558e872b8e979149d195258045c3ef454966995eb49267512e932",
    );
}

#[test]
fn merkle_circuit() {
    check(
        MerkleJob::new(MIN_K, SEED),
        "3f17e540582ab55b3455975fb96d13160ae472779bd43754dd2c91160cad14c2",
    );
}
