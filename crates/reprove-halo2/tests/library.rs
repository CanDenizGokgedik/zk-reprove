//! The library interface, with a circuit from outside the crate.

#[allow(dead_code)]
#[path = "../examples/own_circuit.rs"]
mod own_circuit;

use halo2curves::bn256::Fr;
use own_circuit::{public_inputs, setup, witness, Factors};
use reprove_halo2::prover::{params_digest, Error, Job, Multiopen};
use reprove_rand::Seed;
use std::fs;

const FACTORS: [u64; 2] = [641, 6_700_417];

#[test]
fn own_circuit_resumes_from_every_save() {
    let (params, pk) = setup();
    let digest = params_digest(&params);
    let factors = FACTORS.map(Fr::from);
    let (circuits, instances) = ([Factors(Some(factors))], [public_inputs(factors)]);
    let (secret, seed) = (witness(factors), Seed::new([5; 32]));
    let [shplonk, gwc] = [Multiopen::Shplonk, Multiopen::Gwc].map(|multiopen| {
        Job::with_multiopen(
            &params, &digest, &pk, &circuits, &instances, &secret, &seed, multiopen,
        )
    });
    for (job, other) in [(&shplonk, &gwc), (&gwc, &shplonk)] {
        let reference = job.prove().unwrap();
        assert!(job.verify(&reference) && !other.verify(&reference));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.ckpt");
        // The two do not share masks, so neither may continue from the other's files.
        assert_ne!(job.quotient_path(&path, 0), other.quotient_path(&path, 0));
        let mut saves = Vec::new();
        let run = job
            .prove_resumable(&path, |_| saves.push(fs::read(&path).unwrap()))
            .unwrap();
        assert_eq!(saves.len(), run.computed + run.quotient_computed);
        for (i, save) in saves.iter().enumerate() {
            job.discard_checkpoint(&path).unwrap();
            fs::write(&path, save).unwrap();
            let run = job.prove_resumable(&path, |_| {}).unwrap();
            assert!(run.proof == reference && !run.diverged, "save {i}");
            assert!(run.reused > 0 && run.rejection.is_none(), "save {i}");
        }
        job.discard_checkpoint(&path).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

/// Every public input is part of the job, not only the first column. Otherwise two jobs that
/// differ in the second one would share their masks.
#[test]
fn every_instance_column_belongs_to_the_job() {
    let (params, pk) = setup();
    let digest = params_digest(&params);
    let factors = FACTORS.map(Fr::from);
    let circuits = [Factors(Some(factors))];
    let (secret, seed) = (witness(factors), Seed::new([5; 32]));
    let file = |instances| {
        let job = Job::new(&params, &digest, &pk, &circuits, instances, &secret, &seed);
        job.quotient_path("job".as_ref(), 0)
    };
    let mut other = public_inputs(factors);
    other[1][0] += Fr::from(1);
    assert_ne!(file(&[public_inputs(factors)]), file(&[other]));
}

#[test]
fn unusable_inputs_are_errors() {
    let (params, pk) = setup();
    let digest = params_digest(&params);
    let factors = FACTORS.map(Fr::from);
    let circuits = [Factors(Some(factors))];
    let (secret, seed) = (witness(factors), Seed::new([5; 32]));
    let mut columns = public_inputs(factors);
    columns.pop();
    for instances in [vec![], vec![columns]] {
        let job = Job::new(&params, &digest, &pk, &circuits, &instances, &secret, &seed);
        assert!(matches!(job.prove(), Err(Error::Proof(_))));
    }
}
