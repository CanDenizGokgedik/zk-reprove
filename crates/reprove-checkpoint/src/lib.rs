//! Authenticated, atomically written proving checkpoints.
//!
//! A checkpoint is the ordered list of commitments computed so far. Commitments are part
//! of the final proof, so the file holds no blinding value, seed or witness. Each entry
//! carries a tag of the polynomial it commits to; the reader must recompute the tag before
//! using the commitment.
//!
//! ```text
//! magic "RPRV" | version u16 | job_id [32] | count u32
//! count * ( tag [32] | len u16 | commitment [len] )
//! MAC [32]   keyed BLAKE2b over everything before it
//! ```
//! Integers are little-endian.

mod sealed;
pub use sealed::{Sealed, Unsealed};

use std::{
    ffi::OsString,
    fmt,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"RPRV";
pub const FORMAT_VERSION: u16 = 1;
const HEADER: usize = 4 + 2 + 32 + 4;
const MAC: usize = 32;

/// Per-job values, both derived from the secret job key.
pub struct Keys {
    /// Identifies the job. Stored in the clear.
    pub job_id: [u8; 32],
    /// Authenticates the file. Never stored.
    pub mac: [u8; 32],
}

/// Why a checkpoint file was not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Malformed,
    UnsupportedVersion(u16),
    /// Written for another seed, circuit, input, witness or ReProve version.
    WrongJob,
    BadMac,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => write!(f, "not a complete checkpoint file"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported format version {v}"),
            Self::WrongJob => write!(f, "belongs to a different job"),
            Self::BadMac => write!(f, "corrupted or tampered with"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub tag: [u8; 32],
    pub commitment: Vec<u8>,
}

pub struct Checkpoint {
    path: PathBuf,
    job_id: [u8; 32],
    mac_key: Zeroizing<[u8; 32]>,
    entries: Vec<Entry>,
}

impl Checkpoint {
    /// Loads the checkpoint at `path`, or starts an empty one if there is none.
    ///
    /// A file that cannot be used is moved to `<path>.rejected`, not overwritten: it may
    /// be another job's progress.
    pub fn open(path: &Path, keys: Keys) -> io::Result<(Self, Option<Rejection>)> {
        let mut checkpoint = Self {
            path: path.to_owned(),
            job_id: keys.job_id,
            mac_key: Zeroizing::new(keys.mac),
            entries: Vec::new(),
        };
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((checkpoint, None)),
            Err(e) => return Err(e),
        };
        match checkpoint.decode(&bytes) {
            Ok(entries) => {
                checkpoint.entries = entries;
                Ok((checkpoint, None))
            }
            Err(rejection) => {
                match fs::rename(path, with_suffix(path, ".rejected")) {
                    // Another process may have moved it first.
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                Ok((checkpoint, Some(rejection)))
            }
        }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Drops every entry from `len` on.
    pub fn truncate(&mut self, len: usize) {
        self.entries.truncate(len);
    }

    /// Appends an entry. Call [`Self::save`] to make it durable.
    pub fn push(&mut self, entry: Entry) {
        self.entries.push(entry);
    }

    /// Replaces the file atomically: a crash leaves the previous checkpoint or this one.
    pub fn save(&self) -> io::Result<()> {
        write_atomic(&self.path, &self.encode())
    }

    fn mac(&self, data: &[u8]) -> blake2b_simd::Hash {
        blake2b_simd::Params::new()
            .hash_length(MAC)
            .key(&self.mac_key[..])
            .hash(data)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(MAGIC);
        out.extend(FORMAT_VERSION.to_le_bytes());
        out.extend(self.job_id);
        out.extend((self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            let len: u16 = entry.commitment.len().try_into().expect("short commitment");
            out.extend(entry.tag);
            out.extend(len.to_le_bytes());
            out.extend(&entry.commitment);
        }
        let mac = self.mac(&out);
        out.extend(mac.as_bytes());
        out
    }

    fn decode(&self, bytes: &[u8]) -> Result<Vec<Entry>, Rejection> {
        if bytes.len() < HEADER + MAC || &bytes[..4] != MAGIC {
            return Err(Rejection::Malformed);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FORMAT_VERSION {
            return Err(Rejection::UnsupportedVersion(version));
        }
        if bytes[6..38] != self.job_id {
            return Err(Rejection::WrongJob);
        }
        let (body, mac) = bytes.split_at(bytes.len() - MAC);
        // `blake2b_simd::Hash` compares in constant time.
        if self.mac(body) != *mac {
            return Err(Rejection::BadMac);
        }

        let count = u32::from_le_bytes(body[38..HEADER].try_into().unwrap());
        let mut rest = &body[HEADER..];
        let mut take = |n: usize| {
            let (head, tail) = rest.split_at_checked(n).ok_or(Rejection::Malformed)?;
            rest = tail;
            Ok(head)
        };
        let mut entries = Vec::new();
        for _ in 0..count {
            let tag = take(32)?.try_into().unwrap();
            let len = u16::from_le_bytes(take(2)?.try_into().unwrap());
            let commitment = take(len.into())?.to_vec();
            entries.push(Entry { tag, commitment });
        }
        if !rest.is_empty() {
            return Err(Rejection::Malformed);
        }
        Ok(entries)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Unique, so that two runs of the same job never write to one temporary file.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = with_suffix(path, &format!(".tmp.{}.{nanos}", process::id()));
    let written = File::create_new(&tmp)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return written;
    }
    // Make the rename itself durable.
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
    }
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s: OsString = path.into();
    s.push(suffix);
    s.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(job: u8) -> Keys {
        Keys {
            job_id: [job; 32],
            mac: [job ^ 0xff; 32],
        }
    }

    fn entry(i: u8) -> Entry {
        Entry {
            tag: [i; 32],
            commitment: vec![i; 32],
        }
    }

    fn saved(dir: &Path) -> PathBuf {
        let path = dir.join("job.ckpt");
        let (mut checkpoint, _) = Checkpoint::open(&path, keys(1)).unwrap();
        for i in 0..3 {
            checkpoint.push(entry(i));
        }
        checkpoint.save().unwrap();
        path
    }

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path());
        let (checkpoint, rejection) = Checkpoint::open(&path, keys(1)).unwrap();
        assert_eq!(rejection, None);
        assert_eq!(checkpoint.entries(), [entry(0), entry(1), entry(2)]);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no leftovers");
    }

    #[test]
    fn every_flipped_byte_and_every_truncation_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path());
        let good = fs::read(&path).unwrap();
        let flipped = (0..good.len()).map(|i| {
            let mut bad = good.clone();
            bad[i] ^= 1;
            bad
        });
        let truncated = (0..good.len()).map(|n| good[..n].to_vec());
        let extended = [[&good[..], &[0]].concat()];
        for bad in flipped.chain(truncated).chain(extended) {
            fs::write(&path, &bad).unwrap();
            let (checkpoint, rejection) = Checkpoint::open(&path, keys(1)).unwrap();
            assert!(rejection.is_some() && checkpoint.entries().is_empty());
            assert!(!path.exists());
        }
    }

    #[test]
    fn foreign_checkpoint_is_kept_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path());
        let good = fs::read(&path).unwrap();
        let (_, rejection) = Checkpoint::open(&path, keys(2)).unwrap();
        assert_eq!(rejection, Some(Rejection::WrongJob));
        assert_eq!(fs::read(with_suffix(&path, ".rejected")).unwrap(), good);
    }

    #[test]
    fn half_written_temporary_file_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path());
        fs::write(with_suffix(&path, ".tmp.1.2"), b"RPRV\x01").unwrap();
        let (checkpoint, rejection) = Checkpoint::open(&path, keys(1)).unwrap();
        assert_eq!((checkpoint.entries().len(), rejection), (3, None));
    }
}
