//! Thread independence and interruptions on a circuit that combines hashing with a lookup.

use reprove_halo2::{liabilities::MIN_K, LiabilitiesJob};
use std::fs;

const SEED: [u8; 32] = [42; 32];

#[test]
fn proof_is_the_same_after_every_interruption() {
    let job = LiabilitiesJob::new(MIN_K, SEED);
    let reference = job.prove(1);
    for threads in [3, 8] {
        assert!(job.prove(threads) == reference, "{threads} threads");
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let mut saves = Vec::new();
    let run = job
        .prove_resumable(2, &path, |_| saves.push(fs::read(&path).unwrap()))
        .unwrap();
    assert!(run.proof == reference);
    for (i, save) in saves.iter().enumerate() {
        // Without the quotient's files if `i` is even.
        if i % 2 == 0 {
            job.discard_checkpoint(&path).unwrap();
        }
        fs::write(&path, save).unwrap();
        let run = job
            .prove_resumable([2, 4, 8][i % 3], &path, |_| {})
            .unwrap();
        assert!(
            run.proof == reference && run.rejection.is_none(),
            "save {i}"
        );
        assert!(run.reused > 0, "save {i}");
    }
}
