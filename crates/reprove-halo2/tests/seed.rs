//! Seed files, from creation to a resume on "another machine".

use reprove_halo2::{proof_hash, Job};
use std::{fs, process::Command};

const K: u32 = 8;

#[test]
fn job_moves_to_another_machine_with_its_seed() {
    let (here, there) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let job = |seed| Job::new(K, [0; 32]).with_seed(seed);
    let passphrase = "correct horse battery";

    // Interrupted here after a few commitments.
    let first = job(reprove_seed::create(&here.path().join("seed")).unwrap());
    let path = here.path().join("job.ckpt");
    let mut saved = Vec::new();
    let reference = first
        .prove_resumable(2, &path, |_| saved.push(fs::read(&path).unwrap()))
        .unwrap()
        .proof;
    assert!(first.verify(&reference));

    // Only the checkpoint and the protected copy travel.
    let copy = there.path().join("copy");
    let seed = reprove_seed::load(&here.path().join("seed")).unwrap();
    reprove_seed::store_protected(&copy, &seed, passphrase).unwrap();
    let path = there.path().join("job.ckpt");
    fs::write(&path, &saved[3]).unwrap();
    drop(here);

    let seed_file = there.path().join("seed");
    let seed = reprove_seed::load_protected(&copy, passphrase).unwrap();
    reprove_seed::store(&seed_file, &seed).unwrap();
    let second = job(reprove_seed::load(&seed_file).unwrap());
    let run = second.prove_resumable(4, &path, |_| {}).unwrap();
    assert_eq!(run.reused, 4);
    assert!(run.proof == reference);
}

#[test]
fn resume_tool_uses_the_seed_file() {
    let dir = tempfile::tempdir().unwrap();
    let seed_file = dir.path().join("seed");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_resume"))
            .arg("--seed")
            .arg(&seed_file)
            .args([&K.to_string(), "2"])
            .arg(dir.path().join("job.ckpt"))
            .output()
            .unwrap()
    };
    assert!(!run().status.success(), "missing seed file");

    let seed = reprove_seed::create(&seed_file).unwrap();
    let expected = proof_hash(&Job::new(K, [0; 32]).with_seed(seed).prove(1));
    let output = run();
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .starts_with(&expected));
}

#[test]
fn resume_tool_stores_the_proof_and_never_replaces_another_file() {
    let dir = tempfile::tempdir().unwrap();
    let [proof, checkpoint] = ["proof", "job.ckpt"].map(|n| dir.path().join(n));
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_resume"))
            .arg("--proof")
            .arg(&proof)
            .args([&K.to_string(), "2"])
            .arg(&checkpoint)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(run());
    let job = Job::new(K, [42; 32]);
    let stored = fs::read(&proof).unwrap();
    assert!(stored == job.prove(1) && job.verify(&stored));
    assert!(!checkpoint.exists());
    assert!(run(), "the same proof is already there");

    fs::write(&proof, b"something else").unwrap();
    assert!(!run());
    assert_eq!(fs::read(&proof).unwrap(), b"something else");
    assert!(checkpoint.exists(), "progress is kept");
}
