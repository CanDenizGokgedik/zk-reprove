//! E1: same job, different thread counts.
//! Usage: `determinism [merkle] [k ...]` (default 8 10 12, or 11 12 for `merkle`).

use reprove_halo2::{proof_hash, Job, MerkleJob, ProvingJob, Workload};
use std::{collections::HashSet, process::ExitCode, time::Instant};

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let merkle = args.first().is_some_and(|a| a == "merkle");
    if merkle {
        args.remove(0);
    }
    let mut ks: Vec<u32> = args
        .iter()
        .map(|a| a.parse().expect("k must be an integer"))
        .collect();
    if ks.is_empty() {
        ks = if merkle {
            vec![11, 12]
        } else {
            vec![8, 10, 12]
        };
    }

    let mut ok = true;
    for k in ks {
        ok &= if merkle {
            compare(k, MerkleJob::new(k, [42; 32]))
        } else {
            compare(k, Job::new(k, [42; 32]))
        };
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// True if every proof verifies and all are the same.
fn compare<C: Workload>(k: u32, job: ProvingJob<C>) -> bool {
    let mut ok = true;
    let mut hashes = HashSet::new();
    println!("k={k}\nthreads  run  verified  ms      proof hash");
    for threads in [1, 2, 3, 4, 8] {
        for run in 1..=2 {
            let start = Instant::now();
            let proof = job.prove(threads);
            let ms = start.elapsed().as_millis();
            let verified = job.verify(&proof);
            let hash = proof_hash(&proof);
            println!("{threads:<7}  {run:<3}  {verified:<8}  {ms:<6}  {hash}");
            ok &= verified;
            hashes.insert(hash);
        }
    }
    println!("distinct proofs: {}\n", hashes.len());
    ok && hashes.len() == 1
}
