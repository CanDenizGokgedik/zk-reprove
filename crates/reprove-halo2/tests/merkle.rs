//! The guarantees, on a realistic circuit.

use reprove_halo2::{merkle::MIN_K, MerkleJob};
use std::fs;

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

#[test]
fn resume_after_every_commitment_gives_the_reference_proof() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let job = MerkleJob::new(MIN_K, SEED);
    let cache = job.quotient_path(&path);
    let mut files = Vec::new();
    let full = job
        .prove_resumable(1, &path, |_| {
            files.push((fs::read(&path).unwrap(), fs::read(&cache).ok()))
        })
        .unwrap();
    assert!(full.proof == job.prove(2));

    for (i, (checkpoint, quotient)) in files.iter().enumerate() {
        job.discard_checkpoint(&path).unwrap();
        fs::write(&path, checkpoint).unwrap();
        if let Some(bytes) = quotient {
            fs::write(&cache, bytes).unwrap();
        }
        let run = job
            .prove_resumable([2, 4, 8][i % 3], &path, |_| {})
            .unwrap();
        assert!(run.proof == full.proof, "after commitment {}", i + 1);
        assert_eq!(run.reused, i + 1);
        assert_eq!(run.quotient_reused, quotient.is_some());
    }
    assert!(files.iter().any(|f| f.1.is_none()) && files.iter().any(|f| f.1.is_some()));
}
