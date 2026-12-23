//! E1: same job, different thread counts. Usage: `determinism [k ...]` (default 8 10 12).

use reprove_halo2::{proof_hash, Job};
use std::{collections::HashSet, process::ExitCode, time::Instant};

fn main() -> ExitCode {
    let mut ks: Vec<u32> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("k must be an integer"))
        .collect();
    if ks.is_empty() {
        ks = vec![8, 10, 12];
    }

    let mut ok = true;
    for k in ks {
        let job = Job::new(k, [42; 32]);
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
        ok &= hashes.len() == 1;
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
