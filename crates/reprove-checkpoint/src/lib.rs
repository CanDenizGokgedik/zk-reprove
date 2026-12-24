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
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"RPRV";
/// 2: tags are hashed in blocks.
pub const FORMAT_VERSION: u16 = 2;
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

#[derive(Clone)]
pub struct Checkpoint {
    path: PathBuf,
    job_id: [u8; 32],
    mac_key: Zeroizing<[u8; 32]>,
    entries: Vec<Entry>,
}

/// Why a checkpoint was not saved.
#[derive(Debug)]
pub enum SaveError {
    Io(io::Error),
    /// Another run of the job has saved a different polynomial for this entry.
    Conflict(usize),
}

impl From<io::Error> for SaveError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl Checkpoint {
    /// Loads the checkpoint at `path`, or starts an empty one if there is none.
    ///
    /// A file that cannot be used is moved to `<path>.rejected.<unique>`, not overwritten: it
    /// may be another job's progress.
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
                let rejection = checkpoint.set_aside()?.then_some(rejection);
                Ok((checkpoint, rejection))
            }
        }
    }

    /// Moves the file aside, unless a run of this job has replaced it since it was read: then
    /// its entries are taken over. Returns whether the file was unusable.
    fn set_aside(&mut self) -> io::Result<bool> {
        let aside = with_suffix(&self.path, &format!(".rejected.{}", unique()));
        match fs::rename(&self.path, &aside) {
            Ok(()) => {}
            // Another process moved it first.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(e) => return Err(e),
        }
        let Ok(entries) = self.decode(&fs::read(&aside)?) else {
            return Ok(true);
        };
        self.entries = entries;
        match self.save() {
            // The other run's file stays, and this run meets it again at its next save.
            Ok(()) | Err(SaveError::Conflict(_)) => {}
            Err(SaveError::Io(e)) => return Err(e),
        }
        fs::remove_file(&aside)?;
        Ok(false)
    }

    /// Deletes the job's checkpoint at `path` and what its killed runs left behind. Another
    /// job's files stay.
    pub fn discard(path: &Path, job_id: &[u8; 32]) -> io::Result<()> {
        remove_temporaries(&temporary_prefix(path, job_id))?;
        if belongs_to(path, job_id)? {
            remove_if_present(path)?;
        }
        Ok(())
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
    ///
    /// The file may meanwhile hold the progress of another run of this job. If that is further
    /// ahead, it stays. If it contradicts this run, it stays too, and this is an error.
    pub fn save(&self) -> Result<(), SaveError> {
        // Released when dropped, also if the process dies. Not every file system has locks;
        // without one, two saves at the same moment may miss each other.
        let directory = File::open(parent(&self.path));
        let _lock = directory.as_ref().map(File::lock);
        if let Some(others) = self.on_disk()? {
            let pairs = others.iter().zip(&self.entries);
            if let Some(i) = pairs.into_iter().position(|(a, b)| a.tag != b.tag) {
                return Err(SaveError::Conflict(i));
            }
            if others.len() > self.entries.len() {
                return Ok(());
            }
        }
        let temporary = temporary_prefix(&self.path, &self.job_id);
        write_atomic(&self.path, &temporary, &self.encode())?;
        Ok(())
    }

    /// The entries in the file, if it is an intact checkpoint of this job.
    fn on_disk(&self) -> io::Result<Option<Vec<Entry>>> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(self.decode(&bytes).ok()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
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

/// Whether the file at `path` is a checkpoint of the given job, going by its header.
fn belongs_to(path: &Path, job_id: &[u8; 32]) -> io::Result<bool> {
    let mut header = Vec::new();
    match File::open(path) {
        Ok(file) => file.take(38).read_to_end(&mut header)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(header.len() == 38 && header.starts_with(MAGIC) && header[6..] == *job_id)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Differs between processes, and between calls in one process.
fn unique() -> String {
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let call = CALLS.fetch_add(1, Ordering::Relaxed);
    format!("{}.{nanos}.{call}", process::id())
}

/// Start of the names of a job's temporary checkpoint files. It holds the job, because a file
/// left by a killed process may be empty and then cannot tell whose it is.
fn temporary_prefix(path: &Path, job_id: &[u8; 32]) -> PathBuf {
    let id: String = job_id[..8].iter().map(|b| format!("{b:02x}")).collect();
    with_suffix(path, &format!(".{id}.tmp."))
}

/// Deletes the files whose names start with `prefix`.
fn remove_temporaries(prefix: &Path) -> io::Result<()> {
    let Some(name_prefix) = prefix.file_name() else {
        return Ok(());
    };
    let entries = match fs::read_dir(parent(prefix)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .as_encoded_bytes()
            .starts_with(name_prefix.as_encoded_bytes())
        {
            remove_if_present(&entry.path())?;
        }
    }
    Ok(())
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Writes a file so that a crash leaves it either complete or as it was.
pub fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic(path, &with_suffix(path, ".tmp."), bytes)
}

fn write_atomic(path: &Path, temporary_prefix: &Path, bytes: &[u8]) -> io::Result<()> {
    // Unique, so that two runs of the same job never write to one temporary file.
    let tmp = with_suffix(temporary_prefix, &unique());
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
    File::open(parent(path))?.sync_all()?;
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
        // Twice: the second one does not replace the first.
        for count in 1..=2 {
            fs::write(&path, &good).unwrap();
            let (_, rejection) = Checkpoint::open(&path, keys(2)).unwrap();
            assert_eq!(rejection, Some(Rejection::WrongJob));
            let files: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .map(|f| f.unwrap().path())
                .collect();
            assert_eq!(files.len(), count);
            for file in files {
                assert!(file.to_string_lossy().contains("job.ckpt.rejected."));
                assert_eq!(fs::read(file).unwrap(), good);
            }
        }
    }

    /// Between reading a bad file and moving it, another run of the job saves a good one.
    #[test]
    fn a_good_file_is_not_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path());
        let mut late = Checkpoint {
            path: path.clone(),
            job_id: keys(1).job_id,
            mac_key: Zeroizing::new(keys(1).mac),
            entries: Vec::new(),
        };
        assert!(!late.set_aside().unwrap());
        assert_eq!(late.entries().len(), 3);
        let (checkpoint, rejection) = Checkpoint::open(&path, keys(1)).unwrap();
        assert_eq!((checkpoint.entries().len(), rejection), (3, None));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no leftovers");
    }

    fn with_entries(path: &Path, entries: impl IntoIterator<Item = u8>) -> Checkpoint {
        Checkpoint {
            path: path.to_owned(),
            job_id: keys(1).job_id,
            mac_key: Zeroizing::new(keys(1).mac),
            entries: entries.into_iter().map(entry).collect(),
        }
    }

    #[test]
    fn save_keeps_what_another_run_has_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path());
        let good = fs::read(&path).unwrap();
        with_entries(&path, 0..2).save().unwrap();
        assert!(fs::read(&path).unwrap() == good, "further ahead");
        let conflict = with_entries(&path, [0, 9, 2, 3]).save();
        assert!(matches!(conflict, Err(SaveError::Conflict(1))));
        assert!(fs::read(&path).unwrap() == good, "contradicts");
        with_entries(&path, 0..4).save().unwrap();
        assert!(fs::read(&path).unwrap() != good);
    }

    /// Of runs that contradict each other only one can save its last entry, even if they all
    /// save at the same moment.
    #[test]
    fn contradicting_runs_do_not_miss_each_other() {
        for _ in 0..50 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("job.ckpt");
            let start = std::sync::Barrier::new(4);
            let run = |last: u8| {
                let checkpoint = with_entries(&path, [0, 1, last]);
                start.wait();
                checkpoint.save().is_ok()
            };
            let finished = std::thread::scope(|scope| {
                let runs = [10, 11, 12, 13].map(|last| scope.spawn(move || run(last)));
                runs.map(|r| r.join().unwrap())
            });
            assert_eq!(finished.iter().filter(|ok| **ok).count(), 1);
        }
    }

    #[test]
    fn discard_deletes_only_the_jobs_own_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path());
        // Left by a process killed before it wrote anything.
        let leftover = with_suffix(&temporary_prefix(&path, &keys(1).job_id), "1.2.3");
        let unrelated = with_suffix(&temporary_prefix(&path, &keys(3).job_id), "1.2.3");
        fs::write(&leftover, []).unwrap();
        fs::write(&unrelated, []).unwrap();
        Checkpoint::discard(&path, &keys(2).job_id).unwrap();
        assert!(path.exists() && leftover.exists());
        Checkpoint::discard(&path, &keys(1).job_id).unwrap();
        assert!(!path.exists() && !leftover.exists() && unrelated.exists());
        Checkpoint::discard(&path, &keys(1).job_id).unwrap();
        Checkpoint::discard(&dir.path().join("none/job.ckpt"), &keys(1).job_id).unwrap();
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
