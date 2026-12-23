use reprove_halo2::Job;

const K: u32 = 8;

/// E1. 3 does not divide 2^k, and 300 > 2^k leaves some threads without work.
#[test]
fn proof_is_independent_of_thread_count() {
    let job = Job::new(K, [42; 32]);
    let reference = job.prove(1);
    assert!(job.verify(&reference));
    for threads in [1, 2, 3, 4, 8, 300] {
        assert!(job.prove(threads) == reference, "{threads} threads");
    }
}

#[test]
fn proof_still_depends_on_the_seed() {
    let (a, b) = (Job::new(K, [1; 32]), Job::new(K, [2; 32]));
    let (pa, pb) = (a.prove(2), b.prove(2));
    assert!(pa != pb);
    assert!(a.verify(&pa) && b.verify(&pb));
}

#[test]
fn verifier_rejects_bad_proofs() {
    let job = Job::new(K, [42; 32]);
    let mut proof = job.prove(2);
    assert!(!job.verify_for_input(&proof, 4));
    let mid = proof.len() / 2;
    proof[mid] ^= 1;
    assert!(!job.verify(&proof));
}
