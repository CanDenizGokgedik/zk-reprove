//! Proves the test circuit with a checkpoint. Kill it and run it again to resume.
//! Usage: `resume <k> <threads> <checkpoint path>`

use reprove_halo2::{proof_hash, Job};

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [k, threads, path] = &args[..] else {
        eprintln!("usage: resume <k> <threads> <checkpoint path>");
        std::process::exit(2);
    };
    let job = Job::new(k.parse().expect("k"), [42; 32]);
    let threads = threads.parse().expect("threads");
    let run = job.prove_resumable(threads, path.as_ref(), |n| eprintln!("saved {n}"))?;
    if let Some(why) = run.rejection {
        eprintln!("checkpoint not used: {why}");
    }
    if let Some(e) = run.save_error {
        eprintln!("checkpoint could not be written: {e}");
    }
    println!(
        "{} reused={} computed={} verified={}",
        proof_hash(&run.proof),
        run.reused,
        run.computed,
        job.verify(&run.proof)
    );
    Ok(())
}
