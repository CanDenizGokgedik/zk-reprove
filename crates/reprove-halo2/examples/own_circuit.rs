//! Using ReProve with a circuit of your own: knowledge of two factors of a public number whose
//! sum is also public.
//! Usage: `own_circuit <seed file> <checkpoint path> <proof file>`
//!
//! The setup here is for demonstration: a real SRS comes from a ceremony, not from `setup`.

use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem, ErrorFront, Instance,
        ProvingKey, Selector,
    },
    poly::{kzg::commitment::ParamsKZG, Rotation},
};
use halo2curves::{
    bn256::{Bn256, Fr, G1Affine},
    ff::PrimeField,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use reprove_halo2::prover::{params_digest, Job};

pub const K: u32 = 6;

#[derive(Clone, Default)]
pub struct Factors(pub Option<[Fr; 2]>);

#[derive(Clone)]
pub struct Config {
    advice: [Column<Advice>; 4],
    product: Column<Instance>,
    sum: Column<Instance>,
    q: Selector,
}

impl Circuit<Fr> for Factors {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Config {
        let config = Config {
            advice: [(); 4].map(|()| meta.advice_column()),
            product: meta.instance_column(),
            sum: meta.instance_column(),
            q: meta.selector(),
        };
        meta.enable_equality(config.advice[2]);
        meta.enable_equality(config.advice[3]);
        meta.enable_equality(config.product);
        meta.enable_equality(config.sum);
        meta.create_gate("product and sum", |meta| {
            let q = meta.query_selector(config.q);
            let [a, b, product, sum] = config.advice.map(|c| meta.query_advice(c, Rotation::cur()));
            vec![
                q.clone() * (a.clone() * b.clone() - product),
                q * (a + b - sum),
            ]
        });
        config
    }

    fn synthesize(&self, c: Config, mut layouter: impl Layouter<Fr>) -> Result<(), ErrorFront> {
        let values = match self.0 {
            Some([a, b]) => [a, b, a * b, a + b].map(Value::known),
            None => [Value::unknown(); 4],
        };
        let cells = layouter.assign_region(
            || "factors",
            |mut region| {
                c.q.enable(&mut region, 0)?;
                let mut cells = Vec::new();
                for (column, value) in c.advice.into_iter().zip(values) {
                    cells.push(region.assign_advice(|| "value", column, 0, || value)?);
                }
                Ok(cells)
            },
        )?;
        layouter.constrain_instance(cells[2].cell(), c.product, 0)?;
        layouter.constrain_instance(cells[3].cell(), c.sum, 0)
    }
}

pub fn setup() -> (ParamsKZG<Bn256>, ProvingKey<G1Affine>) {
    let rng = ChaCha20Rng::from_seed([1; 32]);
    let params = ParamsKZG::<Bn256>::setup(K, rng);
    let vk = keygen_vk(&params, &Factors::default()).expect("keygen_vk");
    let pk = keygen_pk(&params, vk, &Factors::default()).expect("keygen_pk");
    (params, pk)
}

/// One list per instance column.
pub fn public_inputs([a, b]: [Fr; 2]) -> Vec<Vec<Fr>> {
    vec![vec![a * b], vec![a + b]]
}

/// Everything secret: the circuit computes all its other values from these two.
pub fn witness(factors: [Fr; 2]) -> Vec<u8> {
    factors
        .iter()
        .flat_map(|f| f.to_repr().as_ref().to_vec())
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [seed, checkpoint, output] = &args[..] else {
        return Err("usage: own_circuit <seed file> <checkpoint path> <proof file>".into());
    };
    let seed = reprove_seed::load(seed.as_ref())?;
    let (params, pk) = setup();

    let factors = [Fr::from(641), Fr::from(6_700_417)];
    let digest = params_digest(&params);
    let (circuits, instances) = ([Factors(Some(factors))], [public_inputs(factors)]);
    let secret = witness(factors);
    let job = Job::new(&params, &digest, &pk, &circuits, &instances, &secret, &seed);

    let run = job.prove_resumable(checkpoint.as_ref(), |saved| eprintln!("saved {saved:?}"))?;
    if !job.verify(&run.proof) {
        return Err("do not use this proof".into());
    }
    reprove_checkpoint::write_file(output.as_ref(), &run.proof)?;
    job.discard_checkpoint(checkpoint.as_ref())?;
    println!(
        "{} bytes, {} commitments reused",
        run.proof.len(),
        run.reused
    );
    Ok(())
}
