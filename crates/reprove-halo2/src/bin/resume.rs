//! Proves the test circuit with a checkpoint. Kill it and run it again to resume.
//! The checkpoint files are deleted once the proof is done and, with `--proof`, stored.
//! Usage: `resume [--seed <seed file>] [--proof <output file>] <k> <threads> <checkpoint path>
//! [SRS directory]`
//!
//! Without `--seed` it uses a fixed public seed: test use only. With an SRS directory, the SRS
//! is written there and streamed.

use reprove_halo2::{proof_hash, Job};
use std::{fs, io, path::Path};

const USAGE: &str = "usage: resume [--seed <seed file>] [--proof <output file>] \
                     <k> <threads> <checkpoint path> [SRS directory]";

/// Removes `name` and its value from the front of the arguments.
fn option(args: &mut Vec<String>, name: &str) -> Option<String> {
    (args.len() > 1 && args[0] == name)
        .then(|| args.drain(..2).nth(1))
        .flatten()
}

/// Never replaces a different file. The same proof may already be there, from a run that was
/// killed before it could delete its checkpoint.
fn store(path: &Path, proof: &[u8]) -> io::Result<()> {
    match fs::read(path) {
        Ok(existing) if existing == proof => Ok(()),
        Ok(_) => Err(io::Error::other(
            "exists and is not this proof; the checkpoint is kept, choose another file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            reprove_checkpoint::write_file(path, proof)
        }
        Err(e) => Err(e),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let seed_file = option(&mut args, "--seed");
    let proof_file = option(&mut args, "--proof");
    let (k, threads, path, srs_dir) = match &args[..] {
        [k, threads, path] => (k, threads, path, None),
        [k, threads, path, dir] => (k, threads, path, Some(dir)),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    // Before the slow part, so that a wrong file is reported at once.
    let seed = seed_file
        .map(|file| reprove_seed::load(file.as_ref()).map_err(|e| format!("{file}: {e}")))
        .transpose()?;
    let mut job = Job::new(k.parse()?, [42; 32]);
    if let Some(seed) = seed {
        job = job.with_seed(seed);
    }
    if let Some(dir) = srs_dir {
        job.stream_srs(dir.as_ref(), 1 << 12)?;
    }
    let threads = threads.parse()?;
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
    if run.diverged {
        return Err("an earlier run of this job computed something else: use a new seed".into());
    }
    let verified = job.verify(&run.proof);
    if let (Some(file), true) = (&proof_file, verified) {
        store(file.as_ref(), &run.proof).map_err(|e| format!("{file}: {e}"))?;
    }
    println!(
        "{} reused={} computed={} quotient_reused={} verified={}",
        proof_hash(&run.proof),
        run.reused,
        run.computed,
        run.quotient_reused,
        verified
    );
    // Also after a bad proof: a damaged SRS file leaves wrong commitments in the checkpoint.
    job.discard_checkpoint(path.as_ref())?;
    if !verified {
        return Err("the proof does not verify; the checkpoint was deleted".into());
    }
    Ok(())
}
