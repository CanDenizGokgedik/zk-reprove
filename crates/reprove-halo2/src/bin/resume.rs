//! Proves the test circuit with a checkpoint. Kill it and run it again to resume.
//! The checkpoint files are deleted once the proof is done.
//! Usage: `resume <k> <threads> <checkpoint path> [directory to stream the SRS from]`

use reprove_halo2::{proof_hash, Job};

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (k, threads, path, srs_dir) = match &args[..] {
        [k, threads, path] => (k, threads, path, None),
        [k, threads, path, dir] => (k, threads, path, Some(dir)),
        _ => {
            eprintln!("usage: resume <k> <threads> <checkpoint path> [SRS directory]");
            std::process::exit(2);
        }
    };
    let mut job = Job::new(k.parse().expect("k"), [42; 32]);
    if let Some(dir) = srs_dir {
        job.stream_srs(dir.as_ref(), 1 << 12)?;
    }
    let threads = threads.parse().expect("threads");
    let run = job.prove_resumable(threads, path.as_ref(), |saved| eprintln!("saved {saved:?}"))?;
    if let Some(why) = run.rejection {
        eprintln!("checkpoint not used: {why}");
    }
    if let Some(e) = run.save_error {
        eprintln!("checkpoint could not be written: {e}");
    }
    if let Some(e) = run.cache_error {
        eprintln!("quotient could not be cached: {e}");
    }
    println!(
        "{} reused={} computed={} quotient_reused={} verified={}",
        proof_hash(&run.proof),
        run.reused,
        run.computed,
        run.quotient_reused,
        job.verify(&run.proof)
    );
    job.discard_checkpoint(path.as_ref())
}
