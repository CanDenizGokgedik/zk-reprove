use reprove_checkpoint::Rejection;
use reprove_halo2::{
    merkle::MIN_K, proof_hash, prover::Error, resume::Saved, Job, MerkleJob, ProvingJob, Workload,
};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

const K: u32 = 8;
const SEED: [u8; 32] = [42; 32];

type Files = Vec<(OsString, Vec<u8>)>;

fn read_dir(dir: &Path) -> Files {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| (e.file_name(), fs::read(e.path()).unwrap()))
        .collect()
}

/// Proves once, returning everything on disk as it was after each save.
fn snapshots<C: Workload>(job: &ProvingJob<C>) -> (Vec<u8>, Vec<(Saved, Files)>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let mut all = Vec::new();
    let run = job
        .prove_resumable(1, &path, |saved| all.push((saved, read_dir(dir.path()))))
        .unwrap();
    assert!(run.save_error.is_none() && run.cache_error.is_none());
    assert_eq!((run.reused, run.quotient_reused), (0, 0));
    assert_eq!(run.quotient_computed, job.quotient_parts());
    assert_eq!(all.len(), run.computed + run.quotient_computed);
    (run.proof, all)
}

fn checkpoints(job: &Job) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (proof, all) = snapshots(job);
    let is_checkpoint = |f: &&(OsString, Vec<u8>)| f.0 == "job.ckpt";
    let files = all
        .iter()
        .filter(|(saved, _)| matches!(saved, Saved::Commitments(_)))
        .map(|(_, files)| files.iter().find(is_checkpoint).unwrap().1.clone())
        .collect();
    (proof, files)
}

/// Smaller than the SRS, and does not divide it.
const BLOCK: usize = 100;

fn streamed<C: Workload>(mut job: ProvingJob<C>) -> (ProvingJob<C>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    job.stream_srs(dir.path(), BLOCK).unwrap();
    (job, dir)
}

/// E1 + E2: interrupt `first` after any save, and let `job` resume with another thread count.
fn resume_after_every_save<C: Workload>(first: &ProvingJob<C>, job: &ProvingJob<C>) {
    let (proof, all) = snapshots(first);
    assert!(proof == job.prove(3), "checkpointing changed the proof");
    resume_from_each(job, &all);
}

fn resume_from_each<C: Workload>(job: &ProvingJob<C>, all: &[(Saved, Files)]) {
    let reference = job.prove(3);
    assert!(job.verify(&reference));
    let (mut commitments, mut parts) = (0, 0);
    let total = all.len() - job.quotient_parts();
    for (i, (saved, files)) in all.iter().enumerate() {
        match saved {
            Saved::Commitments(n) => commitments = *n,
            Saved::QuotientPart(part) => {
                assert_eq!(*part, parts);
                parts += 1;
            }
        }
        let dir = tempfile::tempdir().unwrap();
        for (name, bytes) in files {
            fs::write(dir.path().join(name), bytes).unwrap();
        }
        let run = job
            .prove_resumable([2, 4, 8][i % 3], &dir.path().join("job.ckpt"), |_| {})
            .unwrap();
        assert!(run.proof == reference, "after {saved:?}");
        assert_eq!(
            (run.reused, run.computed),
            (commitments, total - commitments)
        );
        assert_eq!(run.quotient_reused, parts, "after {saved:?}");
        assert_eq!(run.quotient_computed, job.quotient_parts() - parts);
    }
    assert_eq!((commitments, parts), (total, job.quotient_parts()));
}

#[test]
fn resume_after_every_save_gives_the_reference_proof() {
    let job = Job::new(K, SEED);
    resume_after_every_save(&job, &job);
}

#[test]
fn resume_after_every_save_gives_the_reference_proof_for_merkle() {
    let job = MerkleJob::new(MIN_K, SEED);
    resume_after_every_save(&job, &job);
}

/// E3: the SRS may be streamed before the interruption, after it, or both.
#[test]
fn resume_works_across_memory_and_streaming_modes() {
    let in_memory = Job::new(K, SEED);
    let (streaming, _srs) = streamed(Job::new(K, SEED));
    assert!(in_memory.prove(2) == streaming.prove(2));
    resume_after_every_save(&in_memory, &streaming);
    resume_after_every_save(&streaming, &in_memory);
    resume_after_every_save(&streaming, &streaming);
}

#[test]
fn resume_works_across_memory_and_streaming_modes_for_merkle() {
    let in_memory = MerkleJob::new(MIN_K, SEED);
    let (streaming, _srs) = streamed(MerkleJob::new(MIN_K, SEED));
    resume_after_every_save(&in_memory, &streaming);
    resume_after_every_save(&streaming, &in_memory);
}

/// A damaged SRS file stops the job before a wrong commitment is made. The checkpoint stays good.
#[test]
fn damaged_srs_stops_the_job_and_spoils_nothing() {
    let (job, srs) = streamed(Job::new(K, SEED));
    let reference = job.prove(2);
    // `g` is first needed for the random polynomial, `g_lagrange` for the first commitment.
    for (name, some_saved) in [("g.srs", true), ("g_lagrange.srs", false)] {
        let file = srs.path().join(name);
        let good = fs::read(&file).unwrap();
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        fs::write(&file, bad).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.ckpt");
        let mut saves = 0;
        let error = job.prove_resumable(3, &path, |_| saves += 1).err();
        assert!(matches!(error, Some(Error::Srs(_))), "{name}: {error:?}");
        assert_eq!(saves > 0, some_saved, "{name}");

        fs::write(&file, good).unwrap();
        let run = job.prove_resumable(4, &path, |_| {}).unwrap();
        assert!(run.proof == reference && !run.diverged);
        assert_eq!(run.reused, saves);
    }
}

/// Saved commitments are not recomputed in streaming mode: the SRS is not even read.
#[test]
fn complete_checkpoint_needs_no_srs() {
    let (job, srs) = streamed(Job::new(K, SEED));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let first = job.prove_resumable(2, &path, |_| {}).unwrap();
    srs.close().unwrap();
    let run = job.prove_resumable(2, &path, |_| {}).unwrap();
    assert!(run.proof == first.proof);
    assert_eq!((run.reused, run.computed), (first.computed, 0));
}

/// Where `handoff_write` leaves its snapshots for `handoff_resume`, usually on another machine.
fn handoff_dir(circuit: &str) -> PathBuf {
    let dir = std::env::var_os("HANDOFF_DIR").expect("HANDOFF_DIR is not set");
    Path::new(&dir).join(circuit)
}

fn write_handoff<C: Workload>(circuit: &str, job: &ProvingJob<C>) {
    write_files(circuit, &snapshots(job).1);
}

fn write_files(circuit: &str, all: &[(Saved, Files)]) {
    for (i, (saved, files)) in all.iter().enumerate() {
        let name = match saved {
            Saved::Commitments(n) => format!("{i:02}-commitments-{n}"),
            Saved::QuotientPart(n) => format!("{i:02}-part-{n}"),
        };
        let dir = handoff_dir(circuit).join(name);
        fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in files {
            fs::write(dir.join(name), bytes).unwrap();
        }
    }
}

fn read_handoff(circuit: &str) -> Vec<(Saved, Files)> {
    let mut dirs: Vec<_> = fs::read_dir(handoff_dir(circuit))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    dirs.sort();
    let saved = |dir: &PathBuf| {
        let name = dir.file_name().unwrap().to_str().unwrap();
        let [_, kind, n] = name.split('-').collect::<Vec<_>>()[..] else {
            panic!("unexpected {name}")
        };
        let n = n.parse().unwrap();
        match kind {
            "commitments" => Saved::Commitments(n),
            _ => Saved::QuotientPart(n),
        }
    };
    dirs.iter().map(|d| (saved(d), read_dir(d))).collect()
}

/// Size of the job that is handed over only once, halfway through the quotient.
const LARGE_K: u32 = 16;
/// Its proof, as made on an Apple M1. Changes with `SCHEME_VERSION`.
const LARGE_PROOF: &str = "7a37a1925df8c3d4a479d2fefcd9de1961674a199d2bdc96221fa0b142d6db32";

/// E4, first half. CI runs the second half on the other architecture.
#[test]
#[ignore = "needs HANDOFF_DIR"]
fn handoff_write() {
    write_handoff("all-arguments", &Job::new(K, SEED));
    write_handoff("merkle", &MerkleJob::new(MIN_K, SEED));
    let (_, mut all) = snapshots(&MerkleJob::new(LARGE_K, SEED));
    all.retain(|(saved, _)| *saved == Saved::QuotientPart(2));
    write_files("merkle-large", &all);
    let arch = handoff_dir("arch");
    fs::write(arch, std::env::consts::ARCH).unwrap();
}

/// E4, second half: continue from every save of the other machine.
#[test]
#[ignore = "needs HANDOFF_DIR"]
fn handoff_resume() {
    let from = fs::read_to_string(handoff_dir("arch")).unwrap();
    println!("from {from} to {}", std::env::consts::ARCH);
    if std::env::var_os("HANDOFF_SAME_ARCH").is_none() {
        assert_ne!(from, std::env::consts::ARCH);
    }
    resume_from_each(&Job::new(K, SEED), &read_handoff("all-arguments"));
    resume_from_each(&MerkleJob::new(MIN_K, SEED), &read_handoff("merkle"));

    let job = MerkleJob::new(LARGE_K, SEED);
    let dir = tempfile::tempdir().unwrap();
    let [(_, files)] = &read_handoff("merkle-large")[..] else {
        panic!("one snapshot expected")
    };
    for (name, bytes) in files {
        fs::write(dir.path().join(name), bytes).unwrap();
    }
    let run = job
        .prove_resumable(3, &dir.path().join("job.ckpt"), |_| {})
        .unwrap();
    assert!(run.reused > 0 && run.computed > 0);
    assert_eq!(run.quotient_reused, 3);
    assert!(job.verify(&run.proof));
    assert_eq!(proof_hash(&run.proof), LARGE_PROOF);
}

/// The quotient is reused once it exists, and damage to its file only costs time.
#[test]
fn quotient_cache_is_reused_or_recomputed() {
    let dir = tempfile::tempdir().unwrap();
    let job = Job::new(K, SEED);
    let path = dir.path().join("job.ckpt");
    let parts = job.quotient_parts();
    let damaged = job.quotient_path(&path, 1);
    let reference = job.prove(1);
    let run = |reused| {
        let run = job.prove_resumable(4, &path, |_| {}).unwrap();
        assert!(run.proof == reference && run.cache_error.is_none());
        assert_eq!(run.quotient_reused, reused);
    };
    run(0);
    run(parts);

    // Without the checkpoint the commitments are recomputed; the quotient still fits.
    fs::remove_file(&path).unwrap();
    run(parts);

    let mut bytes = fs::read(&damaged).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    fs::write(&damaged, bytes).unwrap();
    run(parts - 1);
    run(parts);

    // Only the missing part is recomputed.
    fs::remove_file(&damaged).unwrap();
    run(parts - 1);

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
    assert!(run.quotient_reused == 0 && run.proof == b.prove(1));
    let run = a.prove_resumable(2, &path, |_| {}).unwrap();
    assert_eq!(run.quotient_reused, a.quotient_parts());

    // Finishing one job leaves the other's files alone.
    b.discard_checkpoint(&path).unwrap();
    let run = a.prove_resumable(2, &path, |_| {}).unwrap();
    assert_eq!((run.computed, run.quotient_computed), (0, 0));
}

/// E5: two runs continue from one checkpoint file at the same time.
#[test]
fn concurrent_resumes_give_identical_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let job = Job::new(K, SEED);
    let (reference, files) = checkpoints(&job);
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
    let (reference, files) = checkpoints(&job);
    let good = files.last().unwrap();
    let (_, other_seed) = checkpoints(&Job::new(K, [1; 32]));
    let (_, other_circuit) = checkpoints(&Job::new(K + 1, SEED));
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

/// E7: SIGKILL a real process again and again, at varying distances from a write. Every other
/// process streams the SRS.
#[test]
fn killed_process_resumes_to_the_reference_proof() {
    let dir = tempfile::tempdir().unwrap();
    let srs = tempfile::tempdir().unwrap();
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
            .args((kills % 2 == 1).then_some(srs.path()))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Let it save something new, then kill it a little later.
        let progress = || {
            let files = fs::read_dir(dir.path()).unwrap().flatten();
            files
                .filter(|f| !f.file_name().to_string_lossy().contains(".tmp."))
                .filter_map(|f| f.metadata().ok())
                .map(|m| m.len())
                .sum::<u64>()
        };
        let before = progress();
        while child.try_wait().unwrap().is_none() && progress() == before {
            sleep(Duration::from_micros(200));
        }
        sleep(Duration::from_micros(kills * 700 % 5000));
        child.kill().unwrap();
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            let line = String::from_utf8(output.stdout).unwrap();
            assert!(line.starts_with(&reference), "{line}");
            assert!(line.contains("verified=true") && !line.contains("=0 computed"));
            break;
        }
        kills += 1;
    }
    assert!(kills >= 3, "only {kills} kills");
    // The last run deleted everything, including the temporary files of the killed ones.
    assert_eq!(read_dir(dir.path()).len(), 0);
}
