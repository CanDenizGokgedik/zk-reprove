//! Heap used by the job (SRS and proving key) and at the peak of a proof, with the SRS in
//! memory and streamed from disk.
//! Usage: `memory [merkle | liabilities] [k ...]` (default 14 16).
//!
//! Counts live allocations, so it is not affected by key generation, freed pages or the file
//! cache. Allocations under 1 KiB are left out: the prover makes very many short-lived ones,
//! and counting them doubles its CPU time.

use reprove_halo2::{Job, LiabilitiesJob, MerkleJob, ProvingJob, Workload};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(size: usize) {
    if size >= 1024 {
        PEAK.fetch_max(LIVE.fetch_add(size, Relaxed) + size, Relaxed);
    }
}

fn shrink(size: usize) {
    if size >= 1024 {
        LIVE.fetch_sub(size, Relaxed);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grow(layout.size());
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grow(layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        shrink(layout.size());
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Both blocks may exist while the contents are copied.
        grow(new_size);
        let new = System.realloc(ptr, layout, new_size);
        shrink(layout.size());
        new
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn main() -> std::io::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |name: &str| {
        let found = args.first().is_some_and(|a| a == name);
        if found {
            args.remove(0);
        }
        found
    };
    let (merkle, liabilities) = (flag("merkle"), flag("liabilities"));
    let mut ks: Vec<u32> = args
        .iter()
        .map(|a| a.parse().expect("k must be an integer"))
        .collect();
    if ks.is_empty() {
        ks = vec![14, 16];
    }
    println!(" k  SRS        job at rest  peak while proving");
    for k in ks {
        if merkle {
            measure(k, MerkleJob::new(k, [42; 32]))?;
        } else if liabilities {
            measure(k, LiabilitiesJob::new(k, [42; 32]))?;
        } else {
            measure(k, Job::new(k, [42; 32]))?;
        }
    }
    Ok(())
}

fn measure<C: Workload>(k: u32, mut job: ProvingJob<C>) -> std::io::Result<()> {
    let threads = std::thread::available_parallelism()?.get();
    let dir = std::env::temp_dir().join(format!("reprove-memory-{}", std::process::id()));
    let report = |job: &ProvingJob<C>, srs| {
        let rest = LIVE.load(Relaxed);
        PEAK.store(rest, Relaxed);
        let proof = job.prove(threads);
        let peak = PEAK.load(Relaxed);
        assert!(job.verify(&proof));
        let mb = |bytes: usize| bytes as f64 / 1e6;
        println!("{k:2}  {srs:9}  {:8.1} MB  {:8.1} MB", mb(rest), mb(peak));
        proof
    };
    let in_memory = report(&job, "in memory");
    std::fs::create_dir(&dir)?;
    job.stream_srs(&dir, 1 << 16)?;
    assert!(report(&job, "streamed") == in_memory);
    std::fs::remove_dir_all(&dir)
}
