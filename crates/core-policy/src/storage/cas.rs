//! Immutable local SHA-256 content-addressed storage (`docs/Architecture.md` §10.1, §10.3).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use crate::canonical::sha256_digest;
use crate::error::PolicyError;
use crate::ports::ArtifactStore;
use crate::sealing::{is_symlink_loop, open_nofollow_nonblock};
use crate::types::{ArtifactId, ArtifactKind, ArtifactRecord, Provenance, Sha256Digest};

const DEFAULT_MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;

/// Filesystem-backed immutable CAS rooted at a caller-supplied directory
/// (default `~/.local/share/lynceus/objects/sha256/`).
#[derive(Debug, Clone)]
pub struct FsArtifactStore {
    root: PathBuf,
    tmp_dir: PathBuf,
    max_object_bytes: usize,
}

impl FsArtifactStore {
    /// Opens or initializes a CAS rooted at `root` with the default 64 MiB object cap.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        Self::open_with_max_object_bytes(root, DEFAULT_MAX_OBJECT_BYTES)
    }

    /// Opens or initializes a CAS rooted at `root` with an explicit pre-read object byte cap.
    pub fn open_with_max_object_bytes(
        root: impl Into<PathBuf>,
        max_object_bytes: usize,
    ) -> Result<Self, PolicyError> {
        let root = root.into();
        let tmp_dir = root.join(".tmp");
        fs::create_dir_all(&root)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas root: {e}")))?;
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas tmp dir: {e}")))?;
        Ok(Self {
            root,
            tmp_dir,
            max_object_bytes,
        })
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
        max_bytes: usize,
    ) -> Result<Vec<u8>, PolicyError> {
        let file = open_nofollow_nonblock(path).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                PolicyError::NotFound("artifact")
            } else if is_symlink_loop(&e) {
                PolicyError::ArtifactIntegrityConflict("CAS object must not be a symlink")
            } else {
                PolicyError::AdapterFailure(format!("cas open: {e}"))
            }
        })?;
        let meta = file
            .metadata()
            .map_err(|e| PolicyError::AdapterFailure(format!("cas stat: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "CAS object is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 != 0 {
                return Err(PolicyError::ArtifactIntegrityConflict(
                    "CAS object must not have executable permissions",
                ));
            }
        }
        if let Some(len) = expected_len
            && len > max_bytes
        {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact exceeds maximum allowed size",
            ));
        }
        let cap = expected_len.map_or(max_bytes, |len| len.min(max_bytes));
        if let Some(len) = expected_len
            && meta.len() != len as u64
        {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact length mismatch",
            ));
        }
        if meta.len() > cap as u64 {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact exceeds maximum allowed size",
            ));
        }
        let mut data = Vec::new();
        file.take((cap as u64).saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas read-back: {e}")))?;
        if data.len() > cap {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact exceeds maximum allowed size",
            ));
        }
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
        if bytes.len() > self.max_object_bytes {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact exceeds maximum allowed size",
            ));
        }
        let computed = sha256_digest(bytes);
        if &computed != expected_digest {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "input bytes do not match expected SHA-256 digest",
            ));
        }

        let final_path = self.object_path(expected_digest);
        if fs::symlink_metadata(&final_path).is_ok() {
            // §10.3 step 1: verify existing object content, file type, & length before reuse.
            Self::verify_file_exact(
                &final_path,
                expected_digest,
                Some(bytes.len()),
                self.max_object_bytes,
            )?;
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
        let shard_existed = fs::symlink_metadata(shard_dir).is_ok();
        fs::create_dir_all(shard_dir)
            .map_err(|e| PolicyError::AdapterFailure(format!("cas shard mkdir: {e}")))?;
        if !shard_existed {
            Self::sync_dir(&self.root)?;
        }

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
        Self::verify_file_exact(
            &final_path,
            expected_digest,
            Some(bytes.len()),
            self.max_object_bytes,
        )?;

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
        Self::verify_file_exact(&path, digest, None, self.max_object_bytes)
    }

    fn exists(&self, digest: &Sha256Digest) -> Result<bool, PolicyError> {
        Ok(fs::symlink_metadata(self.object_path(digest)).is_ok_and(|m| m.file_type().is_file()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::types::{NonEmptyString, TrustLevel};

    #[test]
    fn verify_file_exact_enforces_pre_read_byte_cap() {
        let dir = std::env::temp_dir().join(format!("lynceus-cas-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut cas = FsArtifactStore::open_with_max_object_bytes(&dir, 16).unwrap();
        let big = vec![b'x'; 64];
        let dg = sha256_digest(&big);
        let prov = Provenance::new(
            [TrustLevel::UntrustedRepo],
            Vec::<ArtifactId>::new(),
            NonEmptyString::parse("test").unwrap(),
            NonEmptyString::parse("1").unwrap(),
        );
        assert_eq!(
            cas.put_immutable(
                ArtifactId::parse("big").unwrap(),
                ArtifactKind::StaticEvidence,
                &big,
                &dg,
                prov,
            ),
            Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact exceeds maximum allowed size"
            ))
        );
        assert!(!cas.exists(&dg).unwrap());

        // Even if an oversized object is placed directly on disk, get_verified rejects it.
        let shard = dir.join(&dg.as_str()[..2]);
        fs::create_dir_all(&shard).unwrap();
        let obj_path = shard.join(dg.as_str());
        fs::write(&obj_path, &big).unwrap();
        assert_eq!(
            cas.get_verified(&dg),
            Err(PolicyError::ArtifactIntegrityConflict(
                "stored artifact exceeds maximum allowed size"
            ))
        );

        // On Unix, executable mode bits on a valid-size CAS object MUST be rejected.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let small = b"hello";
            let sdg = sha256_digest(small);
            let sprov = Provenance::new(
                [TrustLevel::UntrustedRepo],
                Vec::<ArtifactId>::new(),
                NonEmptyString::parse("test").unwrap(),
                NonEmptyString::parse("1").unwrap(),
            );
            cas.put_immutable(
                ArtifactId::parse("small").unwrap(),
                ArtifactKind::StaticEvidence,
                small,
                &sdg,
                sprov,
            )
            .unwrap();
            let spath = dir.join(&sdg.as_str()[..2]).join(sdg.as_str());
            for mode in [0o700, 0o610, 0o601] {
                fs::set_permissions(&spath, fs::Permissions::from_mode(mode)).unwrap();
                assert_eq!(
                    cas.get_verified(&sdg),
                    Err(PolicyError::ArtifactIntegrityConflict(
                        "CAS object must not have executable permissions"
                    )),
                    "expected mode {mode:o} rejected"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
