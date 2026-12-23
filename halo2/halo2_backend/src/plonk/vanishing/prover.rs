use std::iter;

use crate::plonk::Error;
use group::Curve;
use halo2_middleware::ff::{Field, FromUniformBytes, WithSmallOrderMulGroup};
use halo2_middleware::zal::{impls::PlonkEngine, traits::MsmAccel};
use reprove_rand::{BlindKind, Label, RandomnessSource};

use super::Argument;
use crate::{
    arithmetic::{eval_polynomial, parallelize, CurveAffine},
    plonk::ChallengeX,
    poly::{
        commitment::{Blind, ParamsProver},
        Coeff, EvaluationDomain, ExtendedLagrangeCoeff, Polynomial, ProverQuery,
    },
    transcript::{EncodedChallenge, TranscriptWrite},
};

pub(in crate::plonk) struct Committed<C: CurveAffine> {
    random_poly: Polynomial<C::Scalar, Coeff>,
}

pub(in crate::plonk) struct Constructed<C: CurveAffine> {
    h_pieces: Vec<Polynomial<C::Scalar, Coeff>>,
    committed: Committed<C>,
}

pub(in crate::plonk) struct Evaluated<C: CurveAffine> {
    h_poly: Polynomial<C::Scalar, Coeff>,
    committed: Committed<C>,
}

/// Coefficients of the quotient h(X), given h(X) * t(X) over the extended domain.
pub(in crate::plonk) fn quotient_coeffs<F: WithSmallOrderMulGroup<3>>(
    domain: &EvaluationDomain<F>,
    h_poly: Polynomial<F, ExtendedLagrangeCoeff>,
) -> Vec<F> {
    // Divide by t(X) = X^{params.n} - 1.
    let h_poly = domain.divide_by_vanishing_poly(h_poly);

    // Obtain final h(X) polynomial
    let mut h_poly = domain.extended_to_coeff(h_poly);

    // Truncate it to match the size of the quotient polynomial; the
    // evaluation domain might be slightly larger than necessary because
    // it always lies on a power-of-two boundary.
    h_poly.truncate(((1u64 << domain.k()) as usize) * domain.get_quotient_poly_degree());
    h_poly
}

impl<C: CurveAffine> Argument<C> {
    pub(in crate::plonk) fn commit<
        P: ParamsProver<C>,
        E: EncodedChallenge<C>,
        T: TranscriptWrite<C, E>,
    >(
        engine: &impl MsmAccel<C>,
        params: &P,
        domain: &EvaluationDomain<C::Scalar>,
        rand: &RandomnessSource,
        transcript: &mut T,
    ) -> Result<Committed<C>, Error>
    where
        C::Scalar: FromUniformBytes<64>,
    {
        // Sample a random polynomial of degree n - 1
        let n = 1usize << domain.k() as usize;
        let mut rand_vec = vec![C::Scalar::ZERO; n];

        // Coefficient i depends only on (key, i), never on how rows are split across threads.
        let label = Label::new(BlindKind::VanishingRandomPoly, 0, 0);
        parallelize(&mut rand_vec, |chunk, offset| {
            rand.fill(label, offset as u64, chunk)
        });

        let random_poly: Polynomial<C::Scalar, Coeff> = domain.coeff_from_vec(rand_vec);

        // Sample a random blinding factor
        let random_blind = Blind(rand.field_at(Label::new(BlindKind::VanishingBlind, 0, 0), 0));

        // Commit
        let c = params
            .commit(engine, &random_poly, random_blind)
            .to_affine();
        transcript.write_point(c)?;

        Ok(Committed { random_poly })
    }
}

impl<C: CurveAffine> Committed<C> {
    pub(in crate::plonk) fn construct<
        P: ParamsProver<C>,
        E: EncodedChallenge<C>,
        T: TranscriptWrite<C, E>,
        M: MsmAccel<C>,
    >(
        self,
        engine: &PlonkEngine<C, M>,
        params: &P,
        domain: &EvaluationDomain<C::Scalar>,
        h_coeffs: Vec<C::Scalar>,
        rand: &RandomnessSource,
        transcript: &mut T,
    ) -> Result<Constructed<C>, Error>
    where
        C::Scalar: FromUniformBytes<64>,
    {
        // Split h(X) up into pieces
        let h_pieces = h_coeffs
            .chunks_exact(params.n() as usize)
            .map(|v| domain.coeff_from_vec(v.to_vec()))
            .collect::<Vec<_>>();
        drop(h_coeffs);
        let h_blinds: Vec<_> = h_pieces
            .iter()
            .enumerate()
            .map(|(i, _)| Blind(rand.field_at(Label::new(BlindKind::QuotientBlind, 0, i), 0)))
            .collect();

        // Compute commitments to each h(X) piece
        let h_commitments = {
            let h_commitments_projective: Vec<_> = h_pieces
                .iter()
                .zip(h_blinds.iter())
                .map(|(h_piece, blind)| params.commit(&engine.msm_backend, h_piece, *blind))
                .collect();
            let mut h_commitments = vec![C::identity(); h_commitments_projective.len()];
            C::Curve::batch_normalize(&h_commitments_projective, &mut h_commitments);
            h_commitments
        };

        // Hash each h(X) piece
        for c in h_commitments {
            transcript.write_point(c)?;
        }

        Ok(Constructed {
            h_pieces,
            committed: self,
        })
    }
}

impl<C: CurveAffine> Constructed<C> {
    pub(in crate::plonk) fn evaluate<E: EncodedChallenge<C>, T: TranscriptWrite<C, E>>(
        self,
        x: ChallengeX<C>,
        xn: C::Scalar,
        domain: &EvaluationDomain<C::Scalar>,
        transcript: &mut T,
    ) -> Result<Evaluated<C>, Error> {
        let h_poly = self
            .h_pieces
            .iter()
            .rev()
            .fold(domain.empty_coeff(), |acc, eval| acc * xn + eval);

        let random_eval = eval_polynomial(&self.committed.random_poly, *x);
        transcript.write_scalar(random_eval)?;

        Ok(Evaluated {
            h_poly,
            committed: self.committed,
        })
    }
}

impl<C: CurveAffine> Evaluated<C> {
    pub(in crate::plonk) fn open(
        &self,
        x: ChallengeX<C>,
    ) -> impl Iterator<Item = ProverQuery<'_, C>> + Clone {
        iter::empty()
            .chain(Some(ProverQuery {
                point: *x,
                poly: &self.h_poly,
            }))
            .chain(Some(ProverQuery {
                point: *x,
                poly: &self.committed.random_poly,
            }))
    }
}
