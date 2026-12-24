//! An encrypted cache file for one large intermediate value.
//!
//! ```text
//! magic "RPRC" | version u16 | nonce [24] | XChaCha20-Poly1305 ciphertext and tag
//! ```
//! The associated data is the magic, the version and a caller-supplied context.

use crate::{remove_if_present, remove_temporaries, with_suffix, write_atomic};
use chacha20poly1305::{
    aead::{AeadCore, AeadInPlace, OsRng},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const HEADER: &[u8; 6] = b"RPRC\x01\x00";
const NONCE: usize = 24;
const TEMPORARY: &str = ".tmp.";

pub struct Sealed {
    path: PathBuf,
    cipher: XChaCha20Poly1305,
}

/// Outcome of [`Sealed::load`].
pub enum Unsealed {
    Value(Zeroizing<Vec<u8>>),
    Missing,
    /// Damaged, or sealed under another key or context.
    Rejected,
}

impl Sealed {
    pub fn new(path: &Path, key: [u8; 32]) -> Self {
        let key = Zeroizing::new(key);
        Self {
            path: path.to_owned(),
            cipher: XChaCha20Poly1305::new((&*key).into()),
        }
    }

    /// Encrypts `value` and replaces the file atomically. `context` must determine the
    /// value; it is authenticated but not stored.
    pub fn store(&self, context: &[u8; 32], value: &[u8]) -> io::Result<()> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let start = HEADER.len() + NONCE;
        // Reserved up front: growing would leave plaintext behind in freed memory.
        let mut file = Vec::with_capacity(start + value.len() + 16);
        file.extend(HEADER);
        file.extend(nonce);
        file.extend(value);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, &aad(context), &mut file[start..])
            .map_err(|_| io::Error::other("value too large to encrypt"))?;
        file.extend(tag);
        write_atomic(&self.path, &with_suffix(&self.path, TEMPORARY), &file)
    }

    /// Deletes the file at `path` and what killed runs left of it.
    pub fn discard(path: &Path) -> io::Result<()> {
        remove_temporaries(&with_suffix(path, TEMPORARY))?;
        remove_if_present(path)
    }

    /// The value stored for `context`, if the file is intact.
    pub fn load(&self, context: &[u8; 32]) -> Unsealed {
        let mut file = match fs::read(&self.path) {
            Ok(file) => Zeroizing::new(file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Unsealed::Missing,
            Err(_) => return Unsealed::Rejected,
        };
        let start = HEADER.len() + NONCE;
        if file.len() < start || !file.starts_with(HEADER) {
            return Unsealed::Rejected;
        }
        let nonce = *XNonce::from_slice(&file[HEADER.len()..start]);
        file.drain(..start);
        match self
            .cipher
            .decrypt_in_place(&nonce, &aad(context), &mut *file)
        {
            Ok(()) => Unsealed::Value(file),
            Err(_) => Unsealed::Rejected,
        }
    }
}

fn aad(context: &[u8; 32]) -> Vec<u8> {
    [&HEADER[..], context].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &[u8] = b"witness-derived polynomial coefficients";

    fn is_value(u: Unsealed) -> bool {
        matches!(u, Unsealed::Value(v) if v[..] == *VALUE)
    }

    #[test]
    fn only_the_right_key_and_context_open_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let sealed = Sealed::new(&path, [1; 32]);
        assert!(matches!(sealed.load(&[2; 32]), Unsealed::Missing));
        sealed.store(&[2; 32], VALUE).unwrap();
        assert!(is_value(sealed.load(&[2; 32])));
        assert!(matches!(sealed.load(&[3; 32]), Unsealed::Rejected));
        let other = Sealed::new(&path, [9; 32]);
        assert!(matches!(other.load(&[2; 32]), Unsealed::Rejected));
    }

    #[test]
    fn file_hides_the_value_and_never_repeats() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let sealed = Sealed::new(&path, [1; 32]);
        let files = [(); 2].map(|_| {
            sealed.store(&[2; 32], VALUE).unwrap();
            fs::read(&path).unwrap()
        });
        assert_ne!(files[0], files[1]);
        for file in files {
            assert!(!file.windows(8).any(|w| VALUE.windows(8).any(|v| v == w)));
        }
    }

    #[test]
    fn damage_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let sealed = Sealed::new(&path, [1; 32]);
        sealed.store(&[2; 32], VALUE).unwrap();
        let good = fs::read(&path).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            for bad in [&bad[..], &good[..i]] {
                fs::write(&path, bad).unwrap();
                assert!(matches!(sealed.load(&[2; 32]), Unsealed::Rejected));
            }
        }
    }
}
