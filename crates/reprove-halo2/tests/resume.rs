use reprove_checkpoint::Rejection;
use reprove_halo2::{proof_hash, Job};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

const K: u32 = 8;
const SEED: [u8; 32] = [42; 32];

/// Proves once, returning the checkpoint as it was after each commitment.
fn snapshots(job: &Job, dir: &Path) -> (Vec<u8>, Vec<Vec<u8>>) {
    let path = dir.join("full.ckpt");
    let mut files = Vec::new();
    let run = job
        .prove_resumable(1, &path, |_| files.push(fs::read(&path).unwrap()))
        .unwrap();
    assert!(run.save_error.is_none());
    assert_eq!((run.reused, run.computed), (0, files.len()));
    (run.proof, files)
}

/// E1 + E2: interrupt after any commitment, resume with another thread count.
#[test]
fn resume_after_every_commitment_gives_the_reference_proof() {
    let dir = tempfile::tempdir().unwrap();
    let job = Job::new(K, SEED);
    let reference = job.prove(3);
    assert!(job.verify(&reference));
    let (proof, files) = snapshots(&job, dir.path());
    assert!(proof == reference, "checkpointing changed the proof");

    for (i, file) in files.iter().enumerate() {
        let path = dir.path().join("resume.ckpt");
        fs::write(&path, file).unwrap();
        let run = job
            .prove_resumable([2, 4, 8][i % 3], &path, |_| {})
            .unwrap();
        assert!(run.proof == reference, "after commitment {}", i + 1);
        assert_eq!((run.reused, run.computed), (i + 1, files.len() - i - 1));
        assert!(fs::read(&path).unwrap() == files[files.len() - 1]);
    }
}

/// The quotient is reused once it exists, and damage to its file only costs time.
#[test]
fn quotient_cache_is_reused_or_recomputed() {
    let dir = tempfile::tempdir().unwrap();
    let job = Job::new(K, SEED);
    let path = dir.path().join("job.ckpt");
    let cache = job.quotient_path(&path);
    let reference = job.prove(1);
    let run = |reused| {
        let run = job.prove_resumable(4, &path, |_| {}).unwrap();
        assert!(run.proof == reference && run.cache_error.is_none());
        assert_eq!(run.quotient_reused, reused);
    };
    run(false);
    run(true);

    // Without the checkpoint the commitments are recomputed; the quotient still fits.
    fs::remove_file(&path).unwrap();
    run(true);

    let mut bytes = fs::read(&cache).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    fs::write(&cache, bytes).unwrap();
    run(false);
    run(true);

    job.discard_checkpoint(&path).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// Another job at the same path keeps its own quotient.
#[test]
fn quotient_cache_is_per_job() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let (a, b) = (Job::new(K, SEED), Job::new(K, [1; 32]));
    a.prove_resumable(2, &path, |_| {}).unwrap();
    let run = b.prove_resumable(2, &path, |_| {}).unwrap();
    assert!(!run.quotient_reused && run.proof == b.prove(1));
    assert!(a.prove_resumable(2, &path, |_| {}).unwrap().quotient_reused);
}

/// E5: two runs continue from one checkpoint file at the same time.
#[test]
fn concurrent_resumes_give_identical_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let job = Job::new(K, SEED);
    let (reference, files) = snapshots(&job, dir.path());
    let path = dir.path().join("shared.ckpt");
    fs::write(&path, &files[files.len() / 2]).unwrap();
    std::thread::scope(|s| {
        let runs = [1, 4].map(|threads| {
            let (job, path) = (&job, &path);
            s.spawn(move || job.prove_resumable(threads, path, |_| {}).unwrap())
        });
        for run in runs {
            let run = run.join().unwrap();
            assert!(run.proof == reference && run.save_error.is_none());
        }
    });
}

/// E6: unusable checkpoints are refused and the job starts over.
#[test]
fn bad_checkpoints_restart_the_job() {
    let dir = tempfile::tempdir().unwrap();
    let job = Job::new(K, SEED);
    let (reference, files) = snapshots(&job, dir.path());
    let good = files.last().unwrap();
    let (_, other_seed) = snapshots(&Job::new(K, [1; 32]), dir.path());
    let (_, other_circuit) = snapshots(&Job::new(K + 1, SEED), dir.path());
    let mut flipped = good.clone();
    flipped[60] ^= 1;
    let mut newer = good.clone();
    newer[4] = 9;

    for (file, expected) in [
        (&other_seed[3], Rejection::WrongJob),
        (&other_circuit[3], Rejection::WrongJob),
        (&flipped, Rejection::BadMac),
        (&newer, Rejection::UnsupportedVersion(9)),
        (&good[..20].to_vec(), Rejection::Malformed),
    ] {
        let path = dir.path().join("bad.ckpt");
        fs::write(&path, file).unwrap();
        let run = job.prove_resumable(2, &path, |_| {}).unwrap();
        assert_eq!(run.rejection, Some(expected));
        assert_eq!(run.reused, 0);
        assert!(run.proof == reference);
    }
}

/// A checkpoint that cannot be written must not cost the proof.
#[test]
fn proving_survives_a_failing_disk() {
    let dir = tempfile::tempdir().unwrap();
    let job = Job::new(K, SEED);
    let path = dir.path().join("missing-directory/job.ckpt");
    let run = job.prove_resumable(2, &path, |_| {}).unwrap();
    assert!(run.save_error.is_some());
    assert!(run.proof == job.prove(2));
}

/// E7: SIGKILL a real process again and again, at varying distances from a write.
#[test]
fn killed_process_resumes_to_the_reference_proof() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let reference = proof_hash(&Job::new(K, SEED).prove(1));
    let start = Instant::now();
    let mut kills = 0u64;
    loop {
        assert!(start.elapsed() < Duration::from_secs(60), "no progress");
        let threads = [1, 2, 4, 8][kills as usize % 4].to_string();
        let mut child = Command::new(env!("CARGO_BIN_EXE_resume"))
            .args([&K.to_string(), &threads])
            .arg(&path)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Let it add at least one commitment, then kill it a little later.
        let before = fs::metadata(&path).map_or(0, |m| m.len());
        while child.try_wait().unwrap().is_none()
            && fs::metadata(&path).map_or(0, |m| m.len()) == before
        {
            sleep(Duration::from_micros(200));
        }
        sleep(Duration::from_micros(kills * 700 % 5000));
        child.kill().unwrap();
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            let line = String::from_utf8(output.stdout).unwrap();
            assert!(line.starts_with(&reference), "{line}");
            assert!(line.contains("verified=true") && !line.contains("reused=0 "));
            break;
        }
        kills += 1;
    }
    assert!(kills >= 3, "only {kills} kills");
    assert!(!dir.path().join("job.ckpt.rejected").exists());
}
