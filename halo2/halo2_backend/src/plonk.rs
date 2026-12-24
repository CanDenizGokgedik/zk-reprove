//! This module provides an implementation of a variant of (Turbo)[PLONK][plonk]
//! that is designed specifically for the polynomial commitment scheme described
//! in the [Halo][halo] paper.
//!
//! [halo]: https://eprint.iacr.org/2019/1021
//! [plonk]: https://eprint.iacr.org/2019/953

use blake2b_simd::Params as Blake2bParams;
use group::ff::{Field, FromUniformBytes, PrimeField, WithSmallOrderMulGroup};

use crate::arithmetic::{parallelize, CurveAffine};
use crate::helpers::{
    polynomial_slice_byte_length, read_polynomial_vec, skip_polynomial_vec, write_extended_slice,
    write_polynomial_slice, SerdeCurveAffine, SerdeFormat, SerdePrimeField,
};
use crate::multicore::{IntoParallelRefIterator, ParallelIterator};
use crate::plonk::circuit::PinnedConstraintSystem;
use crate::poly::{
    Coeff, EvaluationDomain, ExtendedLagrangeCoeff, LagrangeCoeff, PinnedEvaluationDomain,
    Polynomial,
};
use crate::transcript::{ChallengeScalar, EncodedChallenge, Transcript};
pub use circuit::{ConstraintSystemBack, QueryBack, VarBack};
pub(crate) use evaluation::Evaluator;
use std::io;

mod circuit;
mod error;
mod evaluation;
pub mod keygen;
mod lookup;
mod permutation;
pub mod prover;
mod shuffle;
mod vanishing;
pub mod verifier;

pub use error::*;

/// snark-stream: isolated out-of-core quotient benchmark (see [`evaluation::ss_bench_quotient`]).
pub use evaluation::ss_bench_quotient;

/// This is a verifying key which allows for the verification of proofs for a
/// particular circuit.
#[derive(Clone, Debug)]
pub struct VerifyingKey<C: CurveAffine> {
    /// Evaluation domain
    domain: EvaluationDomain<C::Scalar>,
    /// Commitments to fixed columns
    fixed_commitments: Vec<C>,
    /// Permutation verifying key
    permutation: permutation::VerifyingKey<C>,
    /// Constraint system
    cs: ConstraintSystemBack<C::Scalar>,
    /// Cached maximum degree of `cs` (which doesn't change after construction).
    cs_degree: usize,
    /// The representative of this `VerifyingKey` in transcripts.
    transcript_repr: C::Scalar,
}

// Current version of the VK
const VERSION: u8 = 0x04;

impl<C: SerdeCurveAffine> VerifyingKey<C>
where
    C::Scalar: SerdePrimeField + FromUniformBytes<64>,
{
    /// Writes a verifying key to a buffer.
    ///
    /// Writes a curve element according to `format`:
    /// - `Processed`: Writes a compressed curve element with coordinates in standard form.
    /// Writes a field element in standard form, with endianness specified by the
    /// `PrimeField` implementation.
    /// - Otherwise: Writes an uncompressed curve element with coordinates in Montgomery form
    /// Writes a field element into raw bytes in its internal Montgomery representation,
    /// WITHOUT performing the expensive Montgomery reduction.
    pub fn write<W: io::Write>(&self, writer: &mut W, format: SerdeFormat) -> io::Result<()> {
        // Version byte that will be checked on read.
        writer.write_all(&[VERSION])?;
        let k = &self.domain.k();
        assert!(*k <= C::Scalar::S);
        // k value fits in 1 byte
        writer.write_all(&[*k as u8])?;
        writer.write_all(&(self.fixed_commitments.len() as u32).to_le_bytes())?;
        for commitment in &self.fixed_commitments {
            commitment.write(writer, format)?;
        }
        self.permutation.write(writer, format)?;

        Ok(())
    }

    /// Reads a verification key from a buffer.
    ///
    /// Reads a curve element from the buffer and parses it according to the `format`:
    /// - `Processed`: Reads a compressed curve element and decompresses it.
    /// Reads a field element in standard form, with endianness specified by the
    /// `PrimeField` implementation, and checks that the element is less than the modulus.
    /// - `RawBytes`: Reads an uncompressed curve element with coordinates in Montgomery form.
    /// Checks that field elements are less than modulus, and then checks that the point is on the curve.
    /// - `RawBytesUnchecked`: Reads an uncompressed curve element with coordinates in Montgomery form;
    /// does not perform any checks
    pub fn read<R: io::Read>(
        reader: &mut R,
        format: SerdeFormat,
        cs: ConstraintSystemBack<C::Scalar>,
    ) -> io::Result<Self> {
        let mut version_byte = [0u8; 1];
        reader.read_exact(&mut version_byte)?;
        if VERSION != version_byte[0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected version byte",
            ));
        }

        let mut k = [0u8; 1];
        reader.read_exact(&mut k)?;
        let k = u8::from_le_bytes(k);
        if k as u32 > C::Scalar::S {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "circuit size value (k): {} exceeds maximum: {}",
                    k,
                    C::Scalar::S
                ),
            ));
        }
        let domain = keygen::create_domain::<C>(&cs, k as u32);
        let mut num_fixed_columns = [0u8; 4];
        reader.read_exact(&mut num_fixed_columns)?;
        let num_fixed_columns = u32::from_le_bytes(num_fixed_columns);

        let fixed_commitments: Vec<_> = (0..num_fixed_columns)
            .map(|_| C::read(reader, format))
            .collect::<Result<_, _>>()?;

        let permutation = permutation::VerifyingKey::read(reader, &cs.permutation, format)?;

        Ok(Self::from_parts(domain, fixed_commitments, permutation, cs))
    }

    /// Writes a verifying key to a vector of bytes using [`Self::write`].
    pub fn to_bytes(&self, format: SerdeFormat) -> Vec<u8> {
        let mut bytes = Vec::<u8>::with_capacity(self.bytes_length(format));
        Self::write(self, &mut bytes, format).expect("Writing to vector should not fail");
        bytes
    }

    /// Reads a verification key from a slice of bytes using [`Self::read`].
    pub fn from_bytes(
        mut bytes: &[u8],
        format: SerdeFormat,
        cs: ConstraintSystemBack<C::Scalar>,
    ) -> io::Result<Self> {
        Self::read(&mut bytes, format, cs)
    }
}

impl<C: CurveAffine> VerifyingKey<C> {
    fn bytes_length(&self, format: SerdeFormat) -> usize
    where
        C: SerdeCurveAffine,
    {
        6 // bytes used for encoding VERSION(u8), "domain.k"(u8) & num_fixed_columns(u32)
        + (self.fixed_commitments.len() * C::byte_length(format))
        + self.permutation.bytes_length(format)
    }

    fn from_parts(
        domain: EvaluationDomain<C::Scalar>,
        fixed_commitments: Vec<C>,
        permutation: permutation::VerifyingKey<C>,
        cs: ConstraintSystemBack<C::Scalar>,
    ) -> Self
    where
        C::ScalarExt: FromUniformBytes<64>,
    {
        // Compute cached values.
        let cs_degree = cs.degree();

        let mut vk = Self {
            domain,
            fixed_commitments,
            permutation,
            cs,
            cs_degree,
            // Temporary, this is not pinned.
            transcript_repr: C::Scalar::ZERO,
        };

        let mut hasher = Blake2bParams::new()
            .hash_length(64)
            .personal(b"Halo2-Verify-Key")
            .to_state();

        let s = format!("{:?}", vk.pinned());

        hasher.update(&(s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());

        // Hash in final Blake2bState
        vk.transcript_repr = C::Scalar::from_uniform_bytes(hasher.finalize().as_array());

        vk
    }

    /// Hashes a verification key into a transcript.
    pub fn hash_into<E: EncodedChallenge<C>, T: Transcript<C, E>>(
        &self,
        transcript: &mut T,
    ) -> io::Result<()> {
        transcript.common_scalar(self.transcript_repr)?;

        Ok(())
    }

    /// Obtains a pinned representation of this verification key that contains
    /// the minimal information necessary to reconstruct the verification key.
    pub fn pinned(&self) -> PinnedVerificationKey<'_, C> {
        PinnedVerificationKey {
            base_modulus: C::Base::MODULUS,
            scalar_modulus: C::Scalar::MODULUS,
            domain: self.domain.pinned(),
            fixed_commitments: &self.fixed_commitments,
            permutation: &self.permutation,
            cs: self.cs.pinned(),
        }
    }

    /// Returns commitments of fixed polynomials
    pub fn fixed_commitments(&self) -> &Vec<C> {
        &self.fixed_commitments
    }

    /// Returns commitments of permutation polynomials
    pub fn permutation_commitments(&self) -> &[C] {
        self.permutation.commitments()
    }

    /// Returns `ConstraintSystem`
    pub fn cs(&self) -> &ConstraintSystemBack<C::Scalar> {
        &self.cs
    }

    /// Returns representative of this `VerifyingKey` in transcripts
    pub fn transcript_repr(&self) -> C::Scalar {
        self.transcript_repr
    }
}

/// Minimal representation of a verification key that can be used to identify
/// its active contents.
#[allow(dead_code)]
#[derive(Debug)]
pub struct PinnedVerificationKey<'a, C: CurveAffine> {
    base_modulus: &'static str,
    scalar_modulus: &'static str,
    domain: PinnedEvaluationDomain<'a, C::Scalar>,
    cs: PinnedConstraintSystem<'a, C::Scalar>,
    fixed_commitments: &'a Vec<C>,
    permutation: &'a permutation::VerifyingKey<C>,
}

/// This is a proving key which allows for the creation of proofs for a
/// particular circuit.
#[derive(Clone, Debug)]
pub struct ProvingKey<C: CurveAffine> {
    vk: VerifyingKey<C>,
    fixed_values: Vec<Polynomial<C::Scalar, LagrangeCoeff>>,
    fixed_polys: Vec<Polynomial<C::Scalar, Coeff>>,
    permutation: permutation::ProvingKey<C>,
    ev: Evaluator<C>,
}

/// The polynomials of a [`ProvingKey`] that the quotient needs, evaluated at a set of points.
///
/// Over the whole extended domain these would dominate the size of the key, so they are
/// computed from the coefficients when needed instead of being kept.
pub(crate) struct KeyValues<F: Field> {
    pub(crate) fixed: Vec<Polynomial<F, ExtendedLagrangeCoeff>>,
    pub(crate) permutation: Vec<Polynomial<F, ExtendedLagrangeCoeff>>,
    /// 1 on the first row, 0 on the others.
    pub(crate) l0: Polynomial<F, ExtendedLagrangeCoeff>,
    /// 1 on the last row before the blinding rows, 0 on the others.
    pub(crate) l_last: Polynomial<F, ExtendedLagrangeCoeff>,
    /// 1 on every row before that one, 0 on the others.
    pub(crate) l_active_row: Polynomial<F, ExtendedLagrangeCoeff>,
}

impl<C: CurveAffine> ProvingKey<C> {
    /// Evaluates the key's polynomials in one coset of the extended domain (see
    /// [`EvaluationDomain::num_parts`]), or over all of it.
    pub(crate) fn values_on(&self, part: Option<usize>) -> KeyValues<C::Scalar> {
        let evaluate = |poly| evaluate_on(&self.vk.domain, part, poly);
        let [l0, l_last, l_active_row] = self.row_values_on(part);
        KeyValues {
            fixed: self.fixed_polys.par_iter().map(evaluate).collect(),
            permutation: self.permutation.polys.par_iter().map(evaluate).collect(),
            l0,
            l_last,
            l_active_row,
        }
    }

    /// `l0`, `l_last` and `l_active_row` of [`KeyValues`].
    fn row_values_on(
        &self,
        part: Option<usize>,
    ) -> [Polynomial<C::Scalar, ExtendedLagrangeCoeff>; 3] {
        let domain = &self.vk.domain;
        let one = C::Scalar::ONE;
        let n = 1 << domain.k();
        let last = n - self.vk.cs.blinding_factors() - 1;

        // All coefficients of the first Lagrange polynomial are 1/n.
        let n_inv = C::Scalar::from(n as u64).invert().unwrap();
        let l0 = evaluate_on(domain, part, &domain.coeff_from_vec(vec![n_inv; n]));

        // The others are rotations of it: l_i(X) = l_0(omega^-i X).
        let size = l0.len();
        let l = |i: usize, idx: usize| l0[(idx + size - i * (size / n)) % size];
        let values_of = |f: &(dyn Fn(usize) -> C::Scalar + Sync)| {
            let mut values = l0.clone();
            parallelize(&mut values, |values, start| {
                for (i, value) in values.iter_mut().enumerate() {
                    *value = f(start + i);
                }
            });
            values
        };
        let l_last = values_of(&|idx| l(last, idx));
        let l_active_row = values_of(&|idx| (last..n).fold(one, |acc, i| acc - l(i, idx)));
        [l0, l_last, l_active_row]
    }
}

/// Values of a polynomial in one coset of the extended domain, or over all of it.
fn evaluate_on<F: WithSmallOrderMulGroup<3>>(
    domain: &EvaluationDomain<F>,
    part: Option<usize>,
    poly: &Polynomial<F, Coeff>,
) -> Polynomial<F, ExtendedLagrangeCoeff> {
    match part {
        None => domain.coeff_to_extended(poly.clone()),
        Some(part) => domain.coeff_to_part(poly.clone(), part),
    }
}

impl<C: CurveAffine> ProvingKey<C>
where
    C::Scalar: FromUniformBytes<64>,
{
    /// Get the underlying [`VerifyingKey`].
    pub fn get_vk(&self) -> &VerifyingKey<C> {
        &self.vk
    }

    /// Gets the total number of bytes in the serialization of `self`
    fn bytes_length(&self, format: SerdeFormat) -> usize
    where
        C: SerdeCurveAffine,
    {
        let scalar_len = C::Scalar::default().to_repr().as_ref().len();
        let extended_len = scalar_len * self.vk.domain.extended_len();
        self.vk.bytes_length(format)
            + 12 // bytes used for encoding the length(u32) of "l0", "l_last" & "l_active_row" polys
            + 3 * extended_len
            + polynomial_slice_byte_length(&self.fixed_values)
            + polynomial_slice_byte_length(&self.fixed_polys)
            + 4
            + self.fixed_polys.len() * (4 + extended_len)
            + self.permutation.bytes_length(extended_len)
    }
}

impl<C: SerdeCurveAffine> ProvingKey<C>
where
    C::Scalar: SerdePrimeField + FromUniformBytes<64>,
{
    /// Writes a proving key to a buffer.
    ///
    /// Writes a curve element according to `format`:
    /// - `Processed`: Writes a compressed curve element with coordinates in standard form.
    /// Writes a field element in standard form, with endianness specified by the
    /// `PrimeField` implementation.
    /// - Otherwise: Writes an uncompressed curve element with coordinates in Montgomery form
    /// Writes a field element into raw bytes in its internal Montgomery representation,
    /// WITHOUT performing the expensive Montgomery reduction.
    /// Does so by first writing the verifying key and then serializing the rest of the data (in the form of field polynomials)
    ///
    /// The format is that of upstream halo2, which includes values over the extended domain.
    /// They are not kept in memory, so they are computed here.
    pub fn write<W: io::Write>(&self, writer: &mut W, format: SerdeFormat) -> io::Result<()> {
        self.vk.write(writer, format)?;
        let domain = &self.vk.domain;
        for values in self.row_values_on(None) {
            values.write(writer, format)?;
        }
        write_polynomial_slice(&self.fixed_values, writer, format)?;
        write_polynomial_slice(&self.fixed_polys, writer, format)?;
        write_extended_slice(&self.fixed_polys, domain, writer, format)?;
        self.permutation.write(domain, writer, format)?;
        Ok(())
    }

    /// Reads a proving key from a buffer.
    /// Does so by reading verification key first, and then deserializing the rest of the file into the remaining proving key data.
    ///
    /// Reads a curve element from the buffer and parses it according to the `format`:
    /// - `Processed`: Reads a compressed curve element and decompresses it.
    /// Reads a field element in standard form, with endianness specified by the
    /// `PrimeField` implementation, and checks that the element is less than the modulus.
    /// - `RawBytes`: Reads an uncompressed curve element with coordinates in Montgomery form.
    /// Checks that field elements are less than modulus, and then checks that the point is on the curve.
    /// - `RawBytesUnchecked`: Reads an uncompressed curve element with coordinates in Montgomery form;
    /// does not perform any checks
    pub fn read<R: io::Read>(
        reader: &mut R,
        format: SerdeFormat,
        cs: ConstraintSystemBack<C::Scalar>,
    ) -> io::Result<Self> {
        let vk = VerifyingKey::<C>::read::<R>(reader, format, cs)?;
        // Values over the extended domain follow from the rest of the key: skip them.
        for _ in 0..3 {
            Polynomial::<C::Scalar, ExtendedLagrangeCoeff>::read(reader, format)?;
        }
        let fixed_values = read_polynomial_vec(reader, format)?;
        let fixed_polys = read_polynomial_vec(reader, format)?;
        skip_polynomial_vec::<_, C::Scalar>(reader, format)?;
        let permutation = permutation::ProvingKey::read(reader, format)?;
        let ev = Evaluator::new(vk.cs());
        Ok(Self {
            vk,
            fixed_values,
            fixed_polys,
            permutation,
            ev,
        })
    }

    /// Writes a proving key to a vector of bytes using [`Self::write`].
    pub fn to_bytes(&self, format: SerdeFormat) -> Vec<u8> {
        let mut bytes = Vec::<u8>::with_capacity(self.bytes_length(format));
        Self::write(self, &mut bytes, format).expect("Writing to vector should not fail");
        bytes
    }

    /// Reads a proving key from a slice of bytes using [`Self::read`].
    pub fn from_bytes(
        mut bytes: &[u8],
        format: SerdeFormat,
        cs: ConstraintSystemBack<C::Scalar>,
    ) -> io::Result<Self> {
        Self::read(&mut bytes, format, cs)
    }
}

impl<C: CurveAffine> VerifyingKey<C> {
    /// Get the underlying [`EvaluationDomain`].
    pub fn get_domain(&self) -> &EvaluationDomain<C::Scalar> {
        &self.domain
    }
}

/// Verifier challenge value, used to keep lookup columns linearly independent
///
/// Ref: https://zcash.github.io/halo2/design/proving-system/circuit-commitments.html
#[derive(Clone, Copy, Debug)]
pub(crate) struct Theta;
pub(crate) type ChallengeTheta<F> = ChallengeScalar<F, Theta>;

/// Verifier challenge value, used to commit permutation polynomials
///
/// Ref: https://zcash.github.io/halo2/design/proving-system/permutation.html
#[derive(Clone, Copy, Debug)]
pub(crate) struct Beta;
pub(crate) type ChallengeBeta<F> = ChallengeScalar<F, Beta>;

/// Verifier challenge value, used to commit permutation polynomials
///
/// Ref: https://zcash.github.io/halo2/design/proving-system/permutation.html
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gamma;
pub(crate) type ChallengeGamma<F> = ChallengeScalar<F, Gamma>;

/// Verifier challenge value, used to build quotient polynomial
///
/// Ref: https://zcash.github.io/halo2/design/proving-system/vanishing.html
#[derive(Clone, Copy, Debug)]
pub(crate) struct Y;
pub(crate) type ChallengeY<F> = ChallengeScalar<F, Y>;

/// Verifier challenge value, used for multipoint opening argument
///
/// Ref: https://zcash.github.io/halo2/design/proving-system/multipoint-opening.html
#[derive(Clone, Copy, Debug)]
pub(crate) struct X;
pub(crate) type ChallengeX<F> = ChallengeScalar<F, X>;
