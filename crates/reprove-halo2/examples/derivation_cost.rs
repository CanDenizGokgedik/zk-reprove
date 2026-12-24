//! What position-indexed randomness costs compared with stock halo2.
//! Usage: `derivation_cost [k ...]` (default 14 16 18 20).
//!
//! Compares the ways of filling the vanishing argument's random polynomial, the only place that
//! draws more than a few rows of values. Stock halo2 runs one ChaCha20 generator per thread,
//! seeded in turn. The last column is the time to bind the masks to one advice column of the
//! witness. Reports medians of 21 alternating runs.

use halo2curves::{bn256::Fr, ff::Field};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use rayon::prelude::*;
use reprove_rand::{BlindKind, Label, RandomnessSource};
use std::{hint::black_box, time::Instant};

const RUNS: usize = 21;

fn stock(out: &mut [Fr], chunk: usize) {
    out.par_chunks_mut(chunk).enumerate().for_each(|(i, out)| {
        let mut key = [7; 32];
        key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let mut rng = ChaCha20Rng::from_seed(key);
        out.iter_mut().for_each(|v| *v = Fr::random(&mut rng));
    });
}

fn indexed(out: &mut [Fr], chunk: usize) {
    let source = RandomnessSource::from_key([7; 32]);
    let label = Label::new(BlindKind::VanishingRandomPoly, 0, 0);
    out.par_chunks_mut(chunk)
        .enumerate()
        .for_each(|(i, out)| source.fill(label, (i * chunk) as u64, out));
}

fn bind(values: &mut [Fr], _: usize) {
    let mut source = RandomnessSource::from_key([7; 32]);
    source.bind(&[&*values]);
    black_box(&source);
}

fn main() {
    let mut ks: Vec<u32> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("k must be an integer"))
        .collect();
    if ks.is_empty() {
        ks = vec![14, 16, 18, 20];
    }
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    println!(" k  threads      stock    indexed  difference  bind a column");
    for k in ks {
        for threads in [1, cores] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .expect("thread pool");
            let mut values = vec![Fr::ZERO; 1 << k];
            let chunk = values.len().div_ceil(threads);
            let mut times = [(); 3].map(|()| Vec::new());
            for _ in 0..RUNS {
                for (fill, times) in [stock as fn(&mut [Fr], usize), indexed, bind]
                    .iter()
                    .zip(&mut times)
                {
                    let start = Instant::now();
                    pool.install(|| fill(&mut values, chunk));
                    times.push(start.elapsed().as_secs_f64() * 1e3);
                    black_box(&values);
                }
            }
            let [stock, indexed, bind] = times.map(|mut t| {
                t.sort_by(f64::total_cmp);
                t[RUNS / 2]
            });
            println!(
                "{k:2}  {threads:7}  {stock:6.2} ms  {indexed:6.2} ms  {:+9.1}%  {bind:10.2} ms",
                (indexed / stock - 1.0) * 100.0
            );
        }
    }
}
