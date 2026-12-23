//! Thread independence on a realistic circuit. `resume.rs` covers interruptions.

use reprove_halo2::{merkle::MIN_K, MerkleJob};

const SEED: [u8; 32] = [42; 32];

#[test]
fn proof_is_independent_of_thread_count() {
    let job = MerkleJob::new(MIN_K, SEED);
    let reference = job.prove(1);
    assert!(job.verify(&reference));
    assert!(!job.verify_for_input(&reference, 1), "wrong root");
    for threads in [2, 3, 8] {
        assert!(job.prove(threads) == reference, "{threads} threads");
    }
}
