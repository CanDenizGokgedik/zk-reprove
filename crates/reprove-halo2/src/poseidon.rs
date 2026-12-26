//! Poseidon over BN254 with circomlib's two-input parameters: width 3, x^5, 8 full and
//! 57 partial rounds. Constants come from the reference Grain LFSR.

pub mod chip;

use halo2curves::{
    bn256::Fr,
    ff::{Field, PrimeField},
};
use std::sync::LazyLock;

pub const WIDTH: usize = 3;
pub const FULL_ROUNDS: usize = 8;
pub const PARTIAL_ROUNDS: usize = 57;
pub const ROUNDS: usize = FULL_ROUNDS + PARTIAL_ROUNDS;

pub type State = [Fr; WIDTH];

pub struct Params {
    pub round_constants: Vec<State>,
    pub mds: [State; WIDTH],
}

pub static PARAMS: LazyLock<Params> = LazyLock::new(Params::generate);

/// Partial rounds sit between two halves of the full rounds.
pub fn is_full(round: usize) -> bool {
    !(FULL_ROUNDS / 2..FULL_ROUNDS / 2 + PARTIAL_ROUNDS).contains(&round)
}

pub fn round(round: usize, state: State) -> State {
    let mut s = state;
    for (i, x) in s.iter_mut().enumerate() {
        *x += PARAMS.round_constants[round][i];
        if i == 0 || is_full(round) {
            *x *= x.square().square();
        }
    }
    PARAMS
        .mds
        .map(|row| row.iter().zip(s).map(|(m, x)| m * x).sum())
}

/// circomlib's `Poseidon(2)`.
pub fn hash(left: Fr, right: Fr) -> Fr {
    (0..ROUNDS).fold([Fr::ZERO, left, right], |s, r| round(r, s))[0]
}

struct Grain([bool; 80]);

impl Grain {
    fn new() -> Self {
        // (value, bits): prime field, x^5 S-box, field size, width, rounds, padding.
        let fields = [
            (1u32, 2),
            (0, 4),
            (Fr::NUM_BITS, 12),
            (WIDTH as u32, 12),
            (FULL_ROUNDS as u32, 10),
            (PARTIAL_ROUNDS as u32, 10),
            (u32::MAX >> 2, 30),
        ];
        let bits = fields
            .into_iter()
            .flat_map(|(v, n)| (0..n).rev().map(move |i| v >> i & 1 == 1));
        let mut state = [false; 80];
        state.iter_mut().zip(bits).for_each(|(s, b)| *s = b);
        let mut grain = Self(state);
        for _ in 0..160 {
            grain.step();
        }
        grain
    }

    fn step(&mut self) -> bool {
        let s = &mut self.0;
        let bit = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[13] ^ s[0];
        s.rotate_left(1);
        s[79] = bit;
        bit
    }

    /// Bits come in pairs; the second is output only if the first is set.
    fn bit(&mut self) -> bool {
        loop {
            let (keep, bit) = (self.step(), self.step());
            if keep {
                return bit;
            }
        }
    }

    /// A 254-bit big-endian integer, as little-endian bytes.
    fn integer(&mut self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for i in (0..Fr::NUM_BITS as usize).rev() {
            bytes[i / 8] |= (self.bit() as u8) << (i % 8);
        }
        bytes
    }

    fn below_modulus(&mut self) -> Fr {
        loop {
            if let Some(x) = Fr::from_repr(self.integer().into()).into() {
                return x;
            }
        }
    }

    fn reduced(&mut self) -> Fr {
        let bytes = self.integer();
        let base = Fr::from(256);
        bytes
            .iter()
            .rev()
            .fold(Fr::ZERO, |acc, b| acc * base + Fr::from(*b as u64))
    }
}

impl Params {
    fn generate() -> Self {
        let mut grain = Grain::new();
        let round_constants = (0..ROUNDS)
            .map(|_| [(); WIDTH].map(|_| grain.below_modulus()))
            .collect();
        let xs = [(); WIDTH].map(|_| grain.reduced());
        let ys = [(); WIDTH].map(|_| grain.reduced());
        let mds = xs.map(|x| ys.map(|y| (x + y).invert().expect("Cauchy matrix")));
        Self {
            round_constants,
            mds,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// circomlib's published vector for `poseidon([1, 2])`.
    #[test]
    fn matches_circomlib() {
        let expected =
            "7853200120776062878684798364095072458815029376092732009249414926327459813530";
        assert_eq!(
            hash(Fr::from(1), Fr::from(2)),
            Fr::from_str_vartime(expected).unwrap()
        );
    }
}
