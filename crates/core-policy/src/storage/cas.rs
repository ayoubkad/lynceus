//! Immutable local SHA-256 content-addressed storage (`docs/Architecture.md` §10.1, §10.3).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::canonical::sha256_digest;
use crate::error::PolicyError;
use crate::ports::ArtifactStore;
use crate::types::{ArtifactId, ArtifactKind, ArtifactRecord, Provenance, Sha256Digest};

/// Filesystem-backed immutable CAS rooted at a caller-supplied directory
/// (default `~/.local/share/lynceus/objects/sha256/`).
#[derive(Debug, Clone)]
pub struct FsArtifactStore {
    root: PathBuf,
    tmp_dir: PathBuf,
}

impl FsArtifactStore {
    /// Opens or initializes a CAS rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        let root = root.into();
        let tmp_dir = root.join(".tmp");
        fs::create_dir_all(&root)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas root: {e}")))?;
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas tmp dir: {e}")))?;
        Ok(Self { root, tmp_dir })
    }

    /// Returns the root path of this CAS.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn object_path(&self, digest: &Sha256Digest) -> PathBuf {
        let hex = digest.as_str();
        self.root.join(&hex[..2]).join(hex)
    }

    fn create_temp_file(&self, bytes: &[u8]) -> Result<PathBuf, PolicyError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| PolicyError::AdapterFailure(format!("csprng failed: {e}")))?;
        let mut name = String::with_capacity(36);
        name.push_str("tmp-");
        for b in nonce {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            name.push(HEX[usize::from(b >> 4)] as char);
            name.push(HEX[usize::from(b & 0x0f)] as char);
        }
        let path = self.tmp_dir.join(name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas temp create: {e}")))?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&path);
            return Err(PolicyError::AdapterFailure(format!(
                "cas temp write/sync: {e}"
            )));
        }
        Ok(path)
    }

    fn verify_file_exact(
        path: &Path,
        expected_digest: &Sha256Digest,
        expected_len: Option<usize>,
    ) -> Result<Vec<u8>, PolicyError> {
        let data = fs::read(path).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                PolicyError::NotFound("artifact")
            } else {
                PolicyError::AdapterFailure(format!("cas read-back: {e}"))
            }
        })?;
        if let Some(len) = expected_len
            && data.len() != len
        {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact length mismatch",
            ));
        }
        let actual = sha256_digest(&data);
        if &actual != expected_digest {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact SHA-256 digest mismatch",
            ));
        }
        Ok(data)
    }

    #[cfg(unix)]
    fn sync_dir(dir: &Path) -> Result<(), PolicyError> {
        let f = File::open(dir)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas dir open for fsync: {e}")))?;
        f.sync_all()
            .map_err(|e| PolicyError::AdapterFailure(format!("cas dir fsync: {e}")))
    }

    #[cfg(not(unix))]
    fn sync_dir(_dir: &Path) -> Result<(), PolicyError> {
        Ok(())
    }
}

impl ArtifactStore for FsArtifactStore {
    fn put_immutable(
        &mut self,
        id: ArtifactId,
        kind: ArtifactKind,
        bytes: &[u8],
        expected_digest: &Sha256Digest,
        provenance: Provenance,
    ) -> Result<ArtifactRecord, PolicyError> {
        let computed = sha256_digest(bytes);
        if &computed != expected_digest {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "input bytes do not match expected SHA-256 digest",
            ));
        }

        let final_path = self.object_path(expected_digest);
        if final_path.exists() {
            // §10.3 step 1: verify existing object content & length before reuse.
            Self::verify_file_exact(&final_path, expected_digest, Some(bytes.len()))?;
            return Ok(ArtifactRecord {
                id,
                kind,
                digest: expected_digest.clone(),
                length: bytes.len() as u64,
                provenance,
            });
        }

        let Some(shard_dir) = final_path.parent() else {
            return Err(PolicyError::AdapterFailure("invalid CAS shard path".into()));
        };
        fs::create_dir_all(shard_dir)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas shard mkdir: {e}")))?;

        let tmp_path = self.create_temp_file(bytes)?;
        // Atomic non-overwriting install: hard-link fails with AlreadyExists if raced.
        let install_res = fs::hard_link(&tmp_path, &final_path);
        let _ = fs::remove_file(&tmp_path);
        match install_res {
            Ok(()) => {
                Self::sync_dir(shard_dir)?;
                Self::sync_dir(&self.tmp_dir)?;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                // Existing object won race — verify integrity before reuse.
            }
            Err(e) => {
                return Err(PolicyError::AdapterFailure(format!(
                    "cas atomic install: {e}"
                )));
            }
        }

        // Mandatory read-back verification of length and digest (§10.3 step 1).
        Self::verify_file_exact(&final_path, expected_digest, Some(bytes.len()))?;

        Ok(ArtifactRecord {
            id,
            kind,
            digest: expected_digest.clone(),
            length: bytes.len() as u64,
            provenance,
        })
    }

    fn get_verified(&self, digest: &Sha256Digest) -> Result<Vec<u8>, PolicyError> {
        let path = self.object_path(digest);
        Self::verify_file_exact(&path, digest, None)
    }

    fn exists(&self, digest: &Sha256Digest) -> Result<bool, PolicyError> {
        Ok(self.object_path(digest).is_file())
    }
}
