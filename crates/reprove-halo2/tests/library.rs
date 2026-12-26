//! The library interface, with a circuit from outside the crate.

#[allow(dead_code)]
#[path = "../examples/own_circuit.rs"]
mod own_circuit;

use halo2curves::{
    bn256::{Fr, G1Affine, G1},
    group::GroupEncoding,
};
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
            assert!(run.proof == reference, "save {i}");
            assert!(run.reused > 0 && run.rejection.is_none(), "save {i}");
        }
        job.discard_checkpoint(&path).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

/// A proof of something false never leaves the prover, and its checkpoint can be cleaned up.
#[test]
fn proof_that_does_not_verify_is_withheld() {
    let (params, pk) = setup();
    let digest = params_digest(&params);
    let factors = FACTORS.map(Fr::from);
    let circuits = [Factors(Some(factors))];
    let (secret, seed) = (witness(factors), Seed::new([5; 32]));
    let mut wrong = public_inputs(factors);
    wrong[1][0] += Fr::from(1);
    let instances = [wrong];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    for multiopen in [Multiopen::Shplonk, Multiopen::Gwc] {
        let job = Job::with_multiopen(
            &params, &digest, &pk, &circuits, &instances, &secret, &seed, multiopen,
        );
        assert!(matches!(job.prove(), Err(Error::Invalid)));
        for _ in 0..2 {
            let run = job.prove_resumable(&path, |_| {});
            assert!(matches!(run, Err(Error::Invalid)));
            assert!(path.exists());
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

/// Two provers assign different values, but give the same `witness`. The first proof may already
/// be public, so no later run may finish, however often it is tried.
#[test]
fn job_that_computes_something_else_never_finishes() {
    let (params, pk) = setup();
    let digest = params_digest(&params);
    let [a, b] = FACTORS.map(Fr::from);
    // Swapped factors have the same product and sum.
    let instances = [public_inputs([a, b])];
    assert_eq!(instances, [public_inputs([b, a])]);
    let (secret, seed) = (witness([a, b]), Seed::new([5; 32]));
    let circuits = [[a, b], [b, a]].map(|factors| [Factors(Some(factors))]);
    let [first, second] = [&circuits[0], &circuits[1]]
        .map(|circuits| Job::new(&params, &digest, &pk, circuits, &instances, &secret, &seed));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("job.ckpt");
    let reference = first.prove_resumable(&path, |_| {}).unwrap().proof;
    let checkpoint = fs::read(&path).unwrap();
    for _ in 0..3 {
        let error = second.prove_resumable(&path, |_| {}).err();
        assert!(matches!(error, Some(Error::Diverged { commitment: 0 })));
        assert!(fs::read(&path).unwrap() == checkpoint);
    }
    // The first prover is not disturbed.
    let run = first.prove_resumable(&path, |_| {}).unwrap();
    assert!(run.proof == reference && run.computed == 0);
}

/// Without a checkpoint nothing notices that the two provers differ, and both proofs may become
/// public. The masks must differ then: equal ones would cancel out between the proofs.
#[test]
fn different_values_get_different_masks() {
    let (params, pk) = setup();
    let digest = params_digest(&params);
    let [a, b] = FACTORS.map(Fr::from);
    let instances = [public_inputs([a, b])];
    let (secret, seed) = (witness([a, b]), Seed::new([5; 32]));
    // The first two columns hold the factors, so their sum is the same in both proofs, except
    // for the masks. The proofs open with the commitments to these columns.
    let [first, second] = [[a, b], [b, a]].map(|factors| {
        let circuits = [Factors(Some(factors))];
        let job = Job::new(&params, &digest, &pk, &circuits, &instances, &secret, &seed);
        let proof = job.prove().unwrap();
        assert!(job.verify(&proof));
        let [a, b] = [0, 32].map(|at| {
            let bytes: [u8; 32] = proof[at..at + 32].try_into().unwrap();
            G1Affine::from_bytes(&bytes.into()).unwrap()
        });
        G1::from(a) + b
    });
    assert_ne!(first, second);
}

/// The same two provers side by side: whoever comes second to a commitment stops, so there is
/// never more than one proof.
#[test]
fn of_two_contradicting_runs_only_one_finishes() {
    let (params, pk) = setup();
    let digest = params_digest(&params);
    let [a, b] = FACTORS.map(Fr::from);
    // Swapped factors have the same product and sum.
    let instances = [public_inputs([a, b])];
    assert_eq!(instances, [public_inputs([b, a])]);
    let (secret, seed) = (witness([a, b]), Seed::new([5; 32]));
    let circuits = [[a, b], [b, a]].map(|factors| [Factors(Some(factors))]);
    let [first, second] = [&circuits[0], &circuits[1]]
        .map(|circuits| Job::new(&params, &digest, &pk, circuits, &instances, &secret, &seed));

    for _ in 0..10 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.ckpt");
        let start = std::sync::Barrier::new(2);
        let run = |job: &Job<Factors>| {
            start.wait();
            job.prove_resumable(&path, |_| {})
        };
        let (a, b) = std::thread::scope(|scope| {
            let other = scope.spawn(|| run(&second));
            (run(&first), other.join().unwrap())
        });
        assert_eq!(a.is_ok() as u8 + b.is_ok() as u8, 1);
        let error = a.err().or(b.err()).unwrap();
        assert!(matches!(error, Error::Diverged { .. }), "{error}");
    }
}
