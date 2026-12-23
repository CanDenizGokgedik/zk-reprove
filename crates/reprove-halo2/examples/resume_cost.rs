//! What checkpointing costs and what a resume saves. Usage: `resume_cost [k ...]` (default 14 16).
//! Reports medians of three runs on all cores.

use reprove_halo2::Job;
use std::{fs, time::Instant};

fn median_ms(mut run: impl FnMut()) -> f64 {
    let mut times = [0; 3].map(|_| {
        let start = Instant::now();
        run();
        start.elapsed().as_secs_f64() * 1e3
    });
    times.sort_by(f64::total_cmp);
    times[1]
}

fn main() -> std::io::Result<()> {
    let mut ks: Vec<u32> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("k must be an integer"))
        .collect();
    if ks.is_empty() {
        ks = vec![14, 16];
    }
    let threads = std::thread::available_parallelism()?.get();
    let dir = std::env::temp_dir().join(format!("reprove-cost-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let path = dir.join("job.ckpt");

    for k in ks {
        let job = Job::new(k, [42; 32]);
        let cache = job.quotient_path(&path);
        // The checkpoint after each commitment, and whether the quotient was saved by then.
        let mut files: Vec<(Vec<u8>, bool)> = Vec::new();
        job.prove_resumable(threads, &path, |_| {
            files.push((fs::read(&path).unwrap(), cache.exists()))
        })?;
        let total = files.len();
        let quotient = fs::read(&cache)?;

        let plain = median_ms(|| drop(job.prove(threads)));
        let saving = median_ms(|| {
            job.discard_checkpoint(&path).unwrap();
            job.prove_resumable(threads, &path, |_| {}).unwrap();
        });
        println!(
            "k={k}, {threads} threads, {total} commitments, checkpoint {} bytes, quotient {:.1} MB",
            files[total - 1].0.len(),
            quotient.len() as f64 / 1e6
        );
        println!("  no checkpoint          {plain:8.0} ms");
        println!(
            "  writing checkpoints    {saving:8.0} ms  ({:+.1}%)",
            (saving / plain - 1.0) * 100.0
        );
        for done in [total / 4, total / 2, total * 3 / 4, total] {
            let (checkpoint, has_quotient) = &files[done - 1];
            let ms = median_ms(|| {
                job.discard_checkpoint(&path).unwrap();
                fs::write(&path, checkpoint).unwrap();
                if *has_quotient {
                    fs::write(&cache, &quotient).unwrap();
                }
                let run = job.prove_resumable(threads, &path, |_| {}).unwrap();
                assert_eq!((run.reused, run.quotient_reused), (done, *has_quotient));
            });
            println!(
                "  resume from {done:2}/{total}      {ms:8.0} ms  ({:.0}% of a restart){}",
                ms / plain * 100.0,
                if *has_quotient { "  with quotient" } else { "" }
            );
        }
    }
    fs::remove_dir_all(&dir)
}
