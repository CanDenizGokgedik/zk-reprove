//! Random scenarios: two jobs share a checkpoint path, and between interruptions the thread
//! count and the place of the SRS change, and files are damaged, deleted or rolled back.
//! Whatever happens, a finished job gives its reference proof.
//!
//! Every scenario follows from its number. To look for more, set `SCENARIOS`, for example to
//! `1000..2000`.

use rand_core::RngCore;
use reprove_halo2::{resume::Saved, Job};
use reprove_rand::RandomnessSource;
use std::{
    collections::BTreeMap,
    fs,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
};

const K: u32 = 6;

/// Thrown from the save callback to stop the prover at that point.
struct Interrupted;

struct Random(Box<dyn RngCore>);

impl Random {
    fn new(scenario: u64) -> Self {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&scenario.to_le_bytes());
        Self(Box::new(RandomnessSource::from_key(key).sequential_rng()))
    }

    fn below(&mut self, n: usize) -> usize {
        (self.0.next_u64() % n as u64) as usize
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    files.sort();
    files
}

/// Changes one file, or puts back what some file held earlier. Returns what it did.
fn tamper(dir: &Path, history: &[BTreeMap<PathBuf, Vec<u8>>], random: &mut Random) -> String {
    let files = files(dir);
    if files.is_empty() {
        return "nothing to tamper with".into();
    }
    // The checkpoint, which sorts first, half of the time: the other files outnumber it.
    let pick = random.below(2 * files.len());
    let file = files.get(pick).unwrap_or(&files[0]);
    let mut bytes = fs::read(file).unwrap();
    let what = match random.below(5) {
        0 => {
            fs::remove_file(file).unwrap();
            return format!("deleted {}", file.display());
        }
        1 if !bytes.is_empty() => {
            let i = random.below(bytes.len());
            bytes[i] ^= 1 << random.below(8);
            "flipped a bit in"
        }
        2 => {
            bytes.truncate(random.below(bytes.len() + 1));
            "truncated"
        }
        // One file's content under another's name.
        3 => {
            bytes = fs::read(&files[random.below(files.len())]).unwrap();
            "replaced"
        }
        _ => {
            let old = &history[random.below(history.len())];
            match old.get(file) {
                Some(old) => bytes = old.clone(),
                None => return "nothing older".into(),
            }
            "rolled back"
        }
    };
    fs::write(file, bytes).unwrap();
    format!("{what} {}", file.display())
}

fn run(scenario: u64, jobs: &[[Job; 2]; 2], references: &[Vec<u8>; 2]) {
    let mut random = Random::new(scenario);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let mut history = Vec::new();
    let mut log = Vec::new();
    let mut unfinished = vec![0, 1];
    let mut interruptions = 0;

    while !unfinished.is_empty() {
        let turn = random.below(unfinished.len());
        let which = unfinished[turn];
        let job = &jobs[which][random.below(2)];
        let threads = 1 + random.below(8);
        // Few enough saves that a job usually stops several times, but not forever.
        let stop_after = (interruptions < 12).then(|| 1 + random.below(12));
        let mut saves = 0;
        let result = catch_unwind(AssertUnwindSafe(|| {
            job.prove_resumable(threads, &path, |_: Saved| {
                saves += 1;
                if Some(saves) == stop_after {
                    // Unlike `panic!`, prints nothing.
                    resume_unwind(Box::new(Interrupted));
                }
            })
        }));
        log.push(format!("job {which}, {threads} threads, {saves} saves"));
        match result {
            Ok(run) => {
                let run = run.unwrap();
                let context = || format!("scenario {scenario}:\n{}", log.join("\n"));
                assert!(run.proof == references[which], "{}", context());
                assert!(!run.diverged, "false alarm in {}", context());
                assert!(run.save_error.is_none() && run.cache_error.is_none());
                unfinished.remove(turn);
                job.discard_checkpoint(&path).unwrap();
            }
            Err(e) if e.is::<Interrupted>() => interruptions += 1,
            Err(e) => {
                eprintln!("scenario {scenario}:\n{}", log.join("\n"));
                resume_unwind(e);
            }
        }
        history.push(
            files(dir.path())
                .into_iter()
                .map(|f| (f.clone(), fs::read(f).unwrap()))
                .collect(),
        );
        for _ in 0..random.below(4) {
            log.push(tamper(dir.path(), &history, &mut random));
        }
    }
}

#[test]
fn random_interruptions_never_change_the_proof() {
    let scenarios = std::env::var("SCENARIOS").unwrap_or("0..40".into());
    let (from, to) = scenarios.split_once("..").expect("from..to");
    let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());

    let srs = [(); 2].map(|()| tempfile::tempdir().unwrap());
    // For each seed, one job with the SRS in memory and one that streams it.
    let jobs = [0, 1].map(|i| {
        let new = || Job::new(K, [i as u8 + 1; 32]);
        let mut streamed = new();
        streamed.stream_srs(srs[i].path(), 17).unwrap();
        [new(), streamed]
    });
    let references = [0, 1].map(|i| jobs[i][0].prove(1));
    for scenario in from..to {
        run(scenario, &jobs, &references);
    }
}
