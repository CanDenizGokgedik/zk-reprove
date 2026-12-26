//! What checkpointing costs and what a resume saves.
//! Usage: `resume_cost [merkle | liabilities] [stream] [k ...]` (default 14 16). `stream` reads the SRS from disk.
//! Reports medians of three runs on all cores.

use reprove_halo2::{resume::Saved, Job, LiabilitiesJob, MerkleJob, ProvingJob, Workload};
use std::{error::Error, fs, time::Instant};

fn median_ms(mut run: impl FnMut()) -> f64 {
    let mut times = [0; 3].map(|_| {
        let start = Instant::now();
        run();
        start.elapsed().as_secs_f64() * 1e3
    });
    times.sort_by(f64::total_cmp);
    times[1]
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |name: &str| {
        let before = args.len();
        args.retain(|a| a != name);
        args.len() < before
    };
    let (merkle, liabilities, stream) = (flag("merkle"), flag("liabilities"), flag("stream"));
    let mut ks: Vec<u32> = args
        .iter()
        .map(|a| a.parse().expect("k must be an integer"))
        .collect();
    if ks.is_empty() {
        ks = vec![14, 16];
    }
    for k in ks {
        if merkle {
            measure(k, stream, MerkleJob::new(k, [42; 32]))?;
        } else if liabilities {
            measure(k, stream, LiabilitiesJob::new(k, [42; 32]))?;
        } else {
            measure(k, stream, Job::new(k, [42; 32]))?;
        }
    }
    Ok(())
}

/// What was on disk after one save, and when it got there.
struct Point {
    checkpoint: Vec<u8>,
    commitments: usize,
    parts: usize,
    seconds: f64,
}

fn measure<C: Workload>(
    k: u32,
    stream: bool,
    mut job: ProvingJob<C>,
) -> Result<(), Box<dyn Error>> {
    let threads = std::thread::available_parallelism()?.get();
    let dir = std::env::temp_dir().join(format!("reprove-cost-{}", std::process::id()));
    fs::create_dir(&dir)?;
    if stream {
        job.stream_srs(&dir, 1 << 16)?;
    }
    let path = dir.join("job.ckpt");

    let (mut points, mut commitments, mut parts) = (Vec::<Point>::new(), 0, 0);
    let start = Instant::now();
    job.prove_resumable(threads, &path, |saved| {
        match saved {
            Saved::Commitments(n) => commitments = n,
            Saved::QuotientPart(_) => parts += 1,
        }
        points.push(Point {
            checkpoint: fs::read(&path).unwrap(),
            commitments,
            parts,
            seconds: start.elapsed().as_secs_f64(),
        });
    })?;
    let full = start.elapsed().as_secs_f64();
    let total = job.quotient_parts();
    let files: Vec<_> = (0..total)
        .map(|part| job.quotient_path(&path, part))
        .map(|file| fs::read(&file).map(|bytes| (file, bytes)))
        .collect::<Result<_, _>>()?;
    let quotient_mb = files.iter().map(|f| f.1.len()).sum::<usize>() as f64 / 1e6;

    let plain = median_ms(|| drop(job.prove(threads)));
    let saving = median_ms(|| {
        job.discard_checkpoint(&path).unwrap();
        job.prove_resumable(threads, &path, |_| {}).unwrap();
    });
    let srs = if stream { "streamed" } else { "in-memory" };
    println!("k={k}, {srs} SRS, {threads} threads, {commitments} commitments, quotient {total} parts, {quotient_mb:.1} MB");
    println!("  no checkpoint        {plain:6.0} ms");
    println!(
        "  writing checkpoints  {saving:6.0} ms  ({:+.1}%)",
        (saving / plain - 1.0) * 100.0
    );
    println!("  interrupted at  commitments  parts  resume    vs restart");

    let first_part = points.iter().position(|p| p.parts == 1).unwrap();
    for i in [
        first_part - 1,
        first_part + total / 4 - 1,
        first_part + total / 2 - 1,
        first_part + total - 1,
        points.len() - 1,
    ] {
        let point = &points[i];
        let ms = median_ms(|| {
            job.discard_checkpoint(&path).unwrap();
            fs::write(&path, &point.checkpoint).unwrap();
            for (file, bytes) in &files[..point.parts] {
                fs::write(file, bytes).unwrap();
            }
            let run = job.prove_resumable(threads, &path, |_| {}).unwrap();
            assert_eq!(run.reused, point.commitments);
            assert_eq!(run.quotient_reused, point.parts);
        });
        println!(
            "  {:3.0}% of the run  {:2}/{commitments}        {}/{total}    {ms:5.0} ms  {:3.0}%",
            point.seconds / full * 100.0,
            point.commitments,
            point.parts,
            ms / plain * 100.0,
        );
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}
