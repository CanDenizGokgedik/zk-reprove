//! Files for the secret seed of proving jobs.
//!
//! A seed file is readable by its owner only. To take a seed to another machine, write a
//! protected copy, which is encrypted under a passphrase, and turn it back into a seed file
//! there. Existing files are never overwritten: losing a seed means its unfinished jobs have to
//! start over.
//!
//! ```text
//! seed file:      magic "RPSD" | version u8 | 0 | seed [32] | checksum [8]
//! protected copy: magic "RPSD" | version u8 | 1 | salt [16] | nonce [24] | ciphertext and tag [48]
//! ```
//! The passphrase key is Argon2id with 64 MiB and 3 passes. The parameters belong to the
//! version, so a file cannot ask for weaker ones.

use argon2::{Algorithm, Argon2, Params, Version};
use blake2b_simd::Params as Blake2b;
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use reprove_rand::Seed;
use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"RPSD";
const VERSION: u8 = 1;
const PLAIN: u8 = 0;
const PROTECTED: u8 = 1;
const HEADER: usize = 6;
const PLAIN_LEN: usize = HEADER + 32 + 8;
const PROTECTED_LEN: usize = HEADER + 16 + 24 + 32 + 16;

/// Shortest accepted passphrase, in characters.
pub const MIN_PASSPHRASE: usize = 12;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// Not a seed file, or an incomplete one.
    Malformed,
    UnsupportedVersion(u8),
    /// The checksum of a seed file is wrong.
    Damaged,
    /// Others can read or write the seed file; its permission bits.
    Exposed(u32),
    /// A protected copy where a seed file was expected.
    IsProtected,
    /// A seed file where a protected copy was expected.
    IsNotProtected,
    /// Wrong passphrase, or a damaged protected copy. The two cannot be told apart.
    CannotDecrypt,
    PassphraseTooShort,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Malformed => write!(f, "not a seed file, or an incomplete one"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported seed file version {v}"),
            Self::Damaged => write!(f, "the seed file is damaged"),
            Self::Exposed(mode) => write!(
                f,
                "other users have access to the seed file (mode {mode:03o}). \
                 If nobody could have read it, run chmod 600 on it; otherwise use a new seed"
            ),
            Self::IsProtected => write!(f, "this is a protected copy: unprotect it first"),
            Self::IsNotProtected => write!(f, "this is a seed file, not a protected copy"),
            Self::CannotDecrypt => write!(f, "wrong passphrase, or the file is damaged"),
            Self::PassphraseTooShort => write!(
                f,
                "the passphrase needs at least {MIN_PASSPHRASE} characters"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Generates a seed with the operating system's generator and stores it in a new file.
pub fn create(path: &Path) -> Result<Seed, Error> {
    let mut bytes = Zeroizing::new([0; 32]);
    random(&mut bytes[..])?;
    let seed = Seed::new(*bytes);
    store(path, &seed)?;
    Ok(seed)
}

/// Stores a seed in a new file that only its owner can read.
pub fn store(path: &Path, seed: &Seed) -> Result<(), Error> {
    let mut file = Zeroizing::new(Vec::with_capacity(PLAIN_LEN));
    file.extend(header(PLAIN));
    file.extend(seed.expose_secret());
    let sum = checksum(&file);
    file.extend(sum);
    write_new(path, &file)
}

/// Reads a seed file. Refuses one that other users have access to (checked on Unix only).
pub fn load(path: &Path) -> Result<Seed, Error> {
    let file = File::open(path)?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        file.metadata()?.permissions().mode() & 0o777
    };
    let bytes = read(file, PLAIN)?;
    // After the kind, because a protected copy may be readable by anyone.
    #[cfg(unix)]
    if mode & 0o077 != 0 {
        return Err(Error::Exposed(mode));
    }
    let (body, sum) = bytes.split_at(PLAIN_LEN - 8);
    if sum != checksum(body) {
        return Err(Error::Damaged);
    }
    Ok(Seed::new(body[HEADER..].try_into().expect("32 bytes")))
}

/// Stores a copy encrypted under `passphrase` in a new file, for moving it elsewhere.
pub fn store_protected(path: &Path, seed: &Seed, passphrase: &str) -> Result<(), Error> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err(Error::PassphraseTooShort);
    }
    let mut file = header(PROTECTED).to_vec();
    let mut salt_and_nonce = [0; 16 + 24];
    random(&mut salt_and_nonce)?;
    file.extend(salt_and_nonce);
    let (salt, nonce) = salt_and_nonce.split_at(16);
    let sealed = cipher(passphrase, salt)
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: seed.expose_secret(),
                aad: &header(PROTECTED),
            },
        )
        .expect("32 bytes can be encrypted");
    file.extend(sealed);
    write_new(path, &file)
}

/// Reads a copy written by [`store_protected`].
pub fn load_protected(path: &Path, passphrase: &str) -> Result<Seed, Error> {
    let bytes = read(File::open(path)?, PROTECTED)?;
    let (salt, rest) = bytes[HEADER..].split_at(16);
    let (nonce, sealed) = rest.split_at(24);
    let seed = cipher(passphrase, salt)
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &header(PROTECTED),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::CannotDecrypt)?;
    Ok(Seed::new(seed[..].try_into().expect("32 bytes")))
}

/// A short public name for a seed, to check that two files hold the same one. It reveals
/// nothing useful about a seed made by [`create`].
pub fn id(seed: &Seed) -> String {
    let hash = Blake2b::new()
        .hash_length(8)
        .personal(b"ReProve-seed-id\0")
        .key(seed.expose_secret())
        .hash(b"");
    hash.to_hex().to_string()
}

fn header(kind: u8) -> [u8; HEADER] {
    let [a, b, c, d] = *MAGIC;
    [a, b, c, d, VERSION, kind]
}

/// Catches accidental damage only: a flipped bit would otherwise silently be another seed.
fn checksum(bytes: &[u8]) -> [u8; 8] {
    let hash = Blake2b::new()
        .hash_length(8)
        .personal(b"ReProve-seed-sum")
        .hash(bytes);
    hash.as_bytes().try_into().expect("8 bytes")
}

fn cipher(passphrase: &str, salt: &[u8]) -> XChaCha20Poly1305 {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("valid parameters");
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .expect("valid lengths");
    XChaCha20Poly1305::new((&*key).into())
}

fn random(out: &mut [u8]) -> io::Result<()> {
    getrandom::getrandom(out).map_err(|e| io::Error::other(e.to_string()))
}

/// Reads a whole file of the given kind, checking everything but its contents.
fn read(file: File, kind: u8) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Reserved up front: growing would leave copies behind in freed memory.
    let limit = PLAIN_LEN.max(PROTECTED_LEN) + 1;
    let mut bytes = Zeroizing::new(Vec::with_capacity(2 * limit));
    file.take(limit as u64).read_to_end(&mut bytes)?;
    if bytes.len() < HEADER || !bytes.starts_with(MAGIC) {
        return Err(Error::Malformed);
    }
    if bytes[4] != VERSION {
        return Err(Error::UnsupportedVersion(bytes[4]));
    }
    let expected = match bytes[5] {
        PLAIN => PLAIN_LEN,
        PROTECTED => PROTECTED_LEN,
        _ => return Err(Error::Malformed),
    };
    if bytes.len() != expected {
        return Err(Error::Malformed);
    }
    match (bytes[5], kind) {
        (PROTECTED, PLAIN) => Err(Error::IsProtected),
        (PLAIN, PROTECTED) => Err(Error::IsNotProtected),
        _ => Ok(bytes),
    }
}

/// Creates the file and makes it durable. A crash can leave an incomplete file, which
/// [`read`] refuses.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "correct horse battery";

    fn err<T>(result: Result<T, Error>) -> Error {
        result.err().expect("an error")
    }

    #[test]
    fn seeds_are_random_and_survive_a_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        let seed = create(&a).unwrap();
        assert_ne!(id(&seed), id(&create(&b).unwrap()));
        assert_eq!(load(&a).unwrap().expose_secret(), seed.expose_secret());
    }

    #[test]
    fn protected_copy_restores_the_seed() {
        let dir = tempfile::tempdir().unwrap();
        let [seed_file, copy, copy2] = ["seed", "copy", "copy2"].map(|n| dir.path().join(n));
        let seed = create(&seed_file).unwrap();
        store_protected(&copy, &seed, PASSPHRASE).unwrap();
        store_protected(&copy2, &seed, PASSPHRASE).unwrap();
        let restored = load_protected(&copy, PASSPHRASE).unwrap();
        assert_eq!(restored.expose_secret(), seed.expose_secret());

        let bytes = fs::read(&copy).unwrap();
        assert_ne!(bytes, fs::read(&copy2).unwrap(), "salt or nonce repeated");
        assert!(!bytes.windows(8).any(|w| w == &seed.expose_secret()[..8]));

        let wrong = load_protected(&copy, "correct horse batterz");
        assert!(matches!(err(wrong), Error::CannotDecrypt));
        assert!(matches!(err(load(&copy)), Error::IsProtected));
        let not_protected = load_protected(&seed_file, PASSPHRASE);
        assert!(matches!(err(not_protected), Error::IsNotProtected));
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed");
        let seed = create(&path).unwrap();
        let before = fs::read(&path).unwrap();
        for result in [
            create(&path).map(drop),
            store(&path, &Seed::new([1; 32])),
            store_protected(&path, &seed, PASSPHRASE),
        ] {
            let Error::Io(e) = err(result) else {
                panic!("expected an I/O error")
            };
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        }
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn short_passphrases_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("copy");
        // 11 characters, but more than 12 bytes.
        let result = store_protected(&path, &Seed::new([1; 32]), "ğğğğğğğğğğğ");
        assert!(matches!(err(result), Error::PassphraseTooShort));
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_has_access() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed");
        create(&path).unwrap();
        let set = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for mode in [0o640, 0o604, 0o620, 0o610] {
            set(mode);
            assert!(matches!(err(load(&path)), Error::Exposed(m) if m == mode));
        }
        set(0o400);
        load(&path).unwrap();
    }

    /// Every flipped byte, truncation and extension of a seed file is noticed.
    #[test]
    fn damaged_seed_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed");
        create(&path).unwrap();
        let good = fs::read(&path).unwrap();
        // In place, to keep the permissions.
        let refused = |bytes: &[u8]| {
            fs::write(&path, bytes).unwrap();
            load(&path).is_err()
        };
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(refused(&bad), "byte {i}");
            assert!(refused(&good[..i]), "length {i}");
        }
        assert!(refused(&[&good[..], &[0]].concat()));
        assert!(!refused(&good));
    }

    #[test]
    fn damaged_protected_copies_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("copy");
        store_protected(&path, &Seed::new([1; 32]), PASSPHRASE).unwrap();
        let good = fs::read(&path).unwrap();
        // One byte of each field: every attempt costs an Argon2 run.
        for i in [0, 4, 5, HEADER, HEADER + 16, HEADER + 40, good.len() - 1] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            fs::write(&path, bad).unwrap();
            assert!(load_protected(&path, PASSPHRASE).is_err(), "byte {i}");
        }
        fs::write(&path, &good[..good.len() - 1]).unwrap();
        let short = load_protected(&path, PASSPHRASE);
        assert!(matches!(err(short), Error::Malformed));
    }

    /// Files written today must stay readable. Both values were also computed with Python's
    /// hashlib.
    #[test]
    fn format_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed");
        store(&path, &Seed::new([7; 32])).unwrap();
        let hex: String = fs::read(&path)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, "5250534401000707070707070707070707070707070707070707070707070707070707070707e636fa993fe7e7a8");
        assert_eq!(id(&Seed::new([7; 32])), "efb4c5b823f3f3c5");
    }
}
