//! Position-indexed blinding randomness.
//!
//! Every blinding value is a function of `(job key, label, index)` only, so the
//! order, chunking and thread on which values are produced cannot affect them.
//!
//! * Job key: `K = PRF(seed; scheme, pp, vk, H(w), x)`, with keyed BLAKE2b as the PRF.
//! * Blinding key: the prover draws it from `ChaCha20(key = PRF(K; "prover-rng"))`.
//! * Value: `r = ChaCha20(key = blinding key, stream = label)`, 64-byte block number
//!   `index`, reduced modulo the field order.
//!
//! No key is used with both algorithms: [`JobKey`] keys only BLAKE2b and
//! [`RandomnessSource`] only ChaCha20.

use ff::FromUniformBytes;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use zeroize::Zeroizing;

/// Version of the derivation *and* of the label assignment. It is bound into the job
/// key, so changing where a value is used can never reuse an old value elsewhere.
/// Bump it whenever a label's meaning changes.
pub const SCHEME_VERSION: u32 = 4;

const PERSONAL: &[u8; 16] = b"ReProve-job-key\0";
const SUBKEY_PERSONAL: &[u8; 16] = b"ReProve-subkey\0\0";

/// 32-bit ChaCha words per field element (64 bytes, exactly one ChaCha block).
const WORDS_PER_ELEMENT: u128 = 16;

/// Secret seed of a proving job. Must never be written to a checkpoint in the clear.
pub struct Seed(Zeroizing<[u8; 32]>);

impl Seed {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw seed, for storing it.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// What a value blinds. Discriminants are part of the derivation: never renumber
/// them without bumping [`SCHEME_VERSION`].
///
/// `*Rows` kinds are indexed by absolute row (or coefficient) number, `*Blind` kinds
/// always by 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BlindKind {
    VanishingRandomPoly = 1,
    VanishingBlind = 2,
    AdviceRows = 3,
    AdviceBlind = 4,
    LookupInputRows = 5,
    LookupInputBlind = 6,
    LookupTableRows = 7,
    LookupTableBlind = 8,
    PermutationProductRows = 9,
    PermutationProductBlind = 10,
    LookupProductRows = 11,
    LookupProductBlind = 12,
    ShuffleProductRows = 13,
    ShuffleProductBlind = 14,
    QuotientBlind = 15,
}

impl BlindKind {
    /// Prover phase that consumes this kind, numbered as in the randomness audit.
    fn phase(self) -> u8 {
        use BlindKind::*;
        match self {
            AdviceRows | AdviceBlind => 1,
            LookupInputRows | LookupInputBlind | LookupTableRows | LookupTableBlind => 2,
            PermutationProductRows
            | PermutationProductBlind
            | LookupProductRows
            | LookupProductBlind
            | ShuffleProductRows
            | ShuffleProductBlind => 3,
            VanishingRandomPoly | VanishingBlind => 4,
            QuotientBlind => 5,
        }
    }
}

/// Names one independent sequence of values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Label {
    kind: BlindKind,
    circuit: u16,
    column: u32,
}

impl Label {
    /// `circuit` is the circuit's index within a multi-circuit proof. `column` is the
    /// column, lookup, shuffle, permutation-set or quotient-piece index.
    ///
    /// # Panics
    /// If an index does not fit: truncating it would reuse another label's values.
    pub fn new(kind: BlindKind, circuit: usize, column: usize) -> Self {
        Self {
            kind,
            circuit: circuit.try_into().expect("circuit index fits in 16 bits"),
            column: column.try_into().expect("column index fits in 32 bits"),
        }
    }

    /// Injective packing into the 64-bit ChaCha stream id.
    fn stream_id(self) -> u64 {
        (self.kind.phase() as u64) << 56
            | (self.kind as u64) << 48
            | (self.circuit as u64) << 32
            | self.column as u64
    }
}

/// The secret key `K` of one job. It only ever keys BLAKE2b: whatever the job needs, including the
/// blinding, gets a key of its own from [`Self::subkey`].
pub struct JobKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for JobKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JobKey(<secret>)")
    }
}

impl JobKey {
    /// `x` is the canonical encoding of the public inputs.
    pub fn derive(
        seed: &Seed,
        pp_digest: &[u8; 32],
        vk_digest: &[u8; 32],
        x: &[u8],
        w_digest: &[u8; 32],
    ) -> Self {
        // `x` is the only variable-length field and comes last, so the encoding is injective.
        let hash = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(PERSONAL)
            .key(&seed.0[..])
            .to_state()
            .update(&SCHEME_VERSION.to_le_bytes())
            .update(pp_digest)
            .update(vk_digest)
            .update(w_digest)
            .update(x)
            .finalize();
        Self(Zeroizing::new(
            hash.as_bytes().try_into().expect("32-byte hash"),
        ))
    }

    /// An independent key for one purpose, such as authenticating checkpoints.
    pub fn subkey(&self, purpose: &str) -> [u8; 32] {
        let hash = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(SUBKEY_PERSONAL)
            .key(&self.0[..])
            .hash(purpose.as_bytes());
        hash.as_bytes().try_into().expect("32-byte hash")
    }

    /// The generator to hand to the prover, which draws only the key of its
    /// [`RandomnessSource`] from it.
    pub fn prover_rng(&self) -> ChaCha20Rng {
        ChaCha20Rng::from_seed(self.subkey("prover-rng"))
    }
}

/// Position-indexed source of randomness. Its key is used for nothing else.
///
/// The key is wiped on drop. `ChaCha20Rng` does not wipe its own state, so short-lived
/// copies remain in memory; reading process memory is outside the threat model.
///
/// With the `audit` feature, asking one source twice for the same value panics: within
/// one proving run that would mean two polynomials share a mask.
pub struct RandomnessSource {
    key: Zeroizing<[u8; 32]>,
    #[cfg(feature = "audit")]
    used: std::sync::Mutex<std::collections::HashSet<(Label, u64)>>,
}

impl std::fmt::Debug for RandomnessSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RandomnessSource(<secret>)")
    }
}

impl RandomnessSource {
    /// `key` must be uniform and secret.
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
            #[cfg(feature = "audit")]
            used: Default::default(),
        }
    }

    /// The value at `index` of the sequence named by `label`.
    pub fn field_at<F: FromUniformBytes<64>>(&self, label: Label, index: u64) -> F {
        let mut out = [F::ZERO];
        self.fill(label, index, &mut out);
        out[0]
    }

    /// Writes the values at `start, start + 1, ...` into `out`. Same values as repeated
    /// [`Self::field_at`], without the cost of a seek per element.
    pub fn fill<F: FromUniformBytes<64>>(&self, label: Label, start: u64, out: &mut [F]) {
        #[cfg(feature = "audit")]
        {
            let mut used = self.used.lock().unwrap();
            for index in (start..).take(out.len()) {
                assert!(used.insert((label, index)), "{label:?}[{index}] reused");
            }
        }
        let mut rng = self.rng_at(label, start);
        out.iter_mut().for_each(|v| *v = next(&mut rng));
    }

    fn rng_at(&self, label: Label, index: u64) -> ChaCha20Rng {
        let mut rng = ChaCha20Rng::from_seed(*self.key);
        rng.set_stream(label.stream_id());
        rng.set_word_pos(index as u128 * WORDS_PER_ELEMENT);
        rng
    }
}

fn next<F: FromUniformBytes<64>>(rng: &mut ChaCha20Rng) -> F {
    let mut bytes = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut bytes[..]);
    F::from_uniform_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff::PrimeField;
    use halo2curves::bn256::Fr;
    use rayon::prelude::*;
    use std::collections::HashSet;

    const L: Label = Label {
        kind: BlindKind::VanishingRandomPoly,
        circuit: 0,
        column: 0,
    };

    fn job_key() -> JobKey {
        JobKey::derive(&Seed::new([7; 32]), &[1; 32], &[2; 32], b"x", &[3; 32])
    }

    /// Keyed as in the prover.
    fn source() -> RandomnessSource {
        let mut key = [0; 32];
        job_key().prover_rng().fill_bytes(&mut key);
        RandomnessSource::from_key(key)
    }

    #[test]
    fn same_input_same_output() {
        for i in [0, 1, 3, 4, 1000, u32::MAX as u64 + 5, u64::MAX] {
            assert_eq!(source().field_at::<Fr>(L, i), source().field_at::<Fr>(L, i));
        }
    }

    #[test]
    fn labels_and_indices_are_separated() {
        let s = source();
        let labels = [
            L,
            Label {
                kind: BlindKind::VanishingBlind,
                ..L
            },
            Label { circuit: 1, ..L },
            Label { column: 1, ..L },
        ];
        let seen: HashSet<_> = labels
            .iter()
            .flat_map(|&l| (0..256).map(move |i| (l, i)))
            .map(|(l, i)| s.field_at::<Fr>(l, i).to_repr().as_ref().to_vec())
            .collect();
        assert_eq!(seen.len(), labels.len() * 256);
    }

    #[test]
    fn every_job_input_changes_the_key() {
        let d = |s, pp, vk, x: &[u8], w| {
            *JobKey::derive(&Seed::new([s; 32]), &[pp; 32], &[vk; 32], x, &[w; 32]).0
        };
        let keys = HashSet::from([
            d(0, 0, 0, b"", 0),
            d(1, 0, 0, b"", 0),
            d(0, 1, 0, b"", 0),
            d(0, 0, 1, b"", 0),
            d(0, 0, 0, b"\0", 0),
            d(0, 0, 0, b"", 1),
        ]);
        assert_eq!(keys.len(), 6);
    }

    #[test]
    fn access_order_and_chunking_do_not_matter() {
        let n = 1000;
        let mut sequential = vec![Fr::default(); n];
        source().fill(L, 0, &mut sequential);

        for i in (0..n).rev() {
            assert_eq!(source().field_at::<Fr>(L, i as u64), sequential[i]);
        }
        for chunk in [1, 3, 7, 64, 333, 1000] {
            let mut parallel = vec![Fr::default(); n];
            parallel
                .par_chunks_mut(chunk)
                .enumerate()
                .for_each(|(c, out)| source().fill(L, (c * chunk) as u64, out));
            assert_eq!(parallel, sequential, "chunk size {chunk}");
        }
    }

    #[cfg(feature = "audit")]
    #[test]
    #[should_panic(expected = "reused")]
    fn audit_catches_reuse() {
        let s = source();
        s.fill(L, 0, &mut [Fr::default(); 4]);
        s.field_at::<Fr>(L, 3);
    }

    /// Pins the derivation across versions and architectures. The expected values were
    /// computed independently with Python's `hashlib.blake2b` and OpenSSL's `chacha20`.
    #[test]
    fn golden_vector() {
        let hex = |i| -> String {
            let repr = source().field_at::<Fr>(L, i).to_repr();
            repr.as_ref().iter().map(|b| format!("{b:02x}")).collect()
        };
        assert_eq!(
            [hex(0), hex(12345)],
            [
                "ba616c294b10e252505226317c546d9deb74a2757ebded74f5a995ee16e2ae06",
                "6164c4dbf9ed88b4240ea93d5d78fc4beb1660b381ca7b5c7b4da82e07ecc30e",
            ]
        );
    }
}
