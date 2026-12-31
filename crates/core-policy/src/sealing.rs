//! Ed25519 detached envelope signing and verification (`docs/Architecture.md` §9.2, §10.1).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::canonical::{encode_seal_envelope_unsigned, validate_rfc3339_utc};
use crate::error::PolicyError;
use crate::ports::{SealEnvelope, SealProvider};
use crate::types::{NonEmptyString, Seal, Sha256Digest};

/// Expected domain separation label (§9.2).
pub const SEAL_DOMAIN: &str = "EvidenceBundle";
/// Expected canonicalization version label (§9.2).
pub const SEAL_CANONICALIZATION: &str = "RFC8785";
/// Expected hash algorithm label (§9.2).
pub const SEAL_HASH_ALGORITHM: &str = "sha256";
/// Expected signature algorithm label (§9.2).
pub const SEAL_SIGNATURE_ALGORITHM: &str = "ed25519";

/// Ed25519 [`SealProvider`] backed by an in-memory zeroized `SigningKey`.
pub struct Ed25519SealProvider {
    key_id: NonEmptyString,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl std::fmt::Debug for Ed25519SealProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519SealProvider")
            .field("key_id", &self.key_id)
            .field("verifying_key_bytes", &self.verifying_key.to_bytes())
            .finish_non_exhaustive()
    }
}

impl Ed25519SealProvider {
    /// Generates a new Ed25519 key pair using the OS CSPRNG without writing to disk.
    pub fn generate(key_id: NonEmptyString) -> Result<Self, PolicyError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|e| PolicyError::AdapterFailure(format!("csprng failed: {e}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            key_id,
            signing_key,
            verifying_key,
        })
    }

    /// Constructs a provider from a raw 32-byte secret seed (zeroized by caller/drop).
    pub fn from_seed_bytes(key_id: NonEmptyString, seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        Self {
            key_id,
            signing_key,
            verifying_key,
        }
    }

    /// Generates and persists a new `operator.key` with Unix `0600` permissions.
    ///
    /// Refuses to overwrite an existing key file (§11.1).
    pub fn generate_and_save_key(path: &Path, key_id: NonEmptyString) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| PolicyError::AdapterFailure(format!("key dir create: {e}")))?;
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|e| PolicyError::AdapterFailure(format!("csprng failed: {e}")))?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                PolicyError::KeyAlreadyExists(path.display().to_string())
            } else {
                PolicyError::InvalidKeyFile(format!("cannot create key file: {e}"))
            }
        })?;
        file.write_all(&*seed)
            .and_then(|()| file.sync_all())
            .map_err(|e| PolicyError::InvalidKeyFile(format!("cannot write key file: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::symlink_metadata(path)
                .map_err(|e| PolicyError::InvalidKeyFile(format!("stat key file: {e}")))?
                .permissions();
            if perms.mode() & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| PolicyError::InvalidKeyFile(format!("chmod 0600 failed: {e}")))?;
            }
        }

        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            key_id,
            signing_key,
            verifying_key,
        })
    }

    /// Loads an existing 32-byte `operator.key` using `O_NOFOLLOW | O_NONBLOCK` and open-fd
    /// metadata checks, rejecting symlinks, non-regular files, and non-`0600`/`0400` modes (§10.1).
    pub fn load_key(path: &Path, key_id: NonEmptyString) -> Result<Self, PolicyError> {
        let file = open_nofollow_nonblock(path).map_err(|e| {
            if is_symlink_loop(&e) {
                PolicyError::InvalidKeyFile("key file must not be a symlink".into())
            } else {
                PolicyError::InvalidKeyFile(format!("cannot open key file: {e}"))
            }
        })?;
        let meta = file
            .metadata()
            .map_err(|e| PolicyError::InvalidKeyFile(format!("cannot stat key file: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(PolicyError::InvalidKeyFile(
                "key file must be a regular file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o177 != 0 {
                return Err(PolicyError::InvalidKeyFile(
                    "key file permissions too permissive (expected 0600)".into(),
                ));
            }
        }
        if meta.len() != 32 {
            return Err(PolicyError::InvalidKeyFile(format!(
                "expected 32-byte Ed25519 seed, found {} bytes",
                meta.len()
            )));
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(33));
        file.take(33)
            .read_to_end(&mut buf)
            .map_err(|e| PolicyError::InvalidKeyFile(format!("cannot read key file: {e}")))?;
        if buf.len() != 32 {
            return Err(PolicyError::InvalidKeyFile(format!(
                "expected 32-byte Ed25519 seed, found {} bytes",
                buf.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&buf);
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            key_id,
            signing_key,
            verifying_key,
        })
    }

    /// Returns the raw 32-byte Ed25519 public verifying key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }
}

impl SealProvider for Ed25519SealProvider {
    fn public_key_id(&self) -> &NonEmptyString {
        &self.key_id
    }

    fn sign_envelope(&self, envelope: &SealEnvelope) -> Result<Seal, PolicyError> {
        validate_seal_headers(
            &envelope.domain,
            &envelope.canonicalization_version,
            &envelope.hash_algorithm,
            &envelope.signature_algorithm,
            &envelope.sealed_at_rfc3339,
        )?;
        if envelope.key_id != self.key_id {
            return Err(PolicyError::InvalidSignature(
                "envelope key_id does not match signer",
            ));
        }
        let canonical_unsigned = encode_seal_envelope_unsigned(envelope)?;
        let sig = self.signing_key.sign(&canonical_unsigned);
        let signature_b64 = NonEmptyString::parse(STANDARD.encode(sig.to_bytes()))?;
        Ok(Seal {
            domain: envelope.domain.clone(),
            canonicalization_version: envelope.canonicalization_version.clone(),
            hash_algorithm: envelope.hash_algorithm.clone(),
            signature_algorithm: envelope.signature_algorithm.clone(),
            key_id: envelope.key_id.clone(),
            sealed_at_rfc3339: envelope.sealed_at_rfc3339.clone(),
            bundle_digest: envelope.bundle_digest.clone(),
            signature_b64,
        })
    }

    fn verify_envelope(
        &self,
        expected_key_id: &NonEmptyString,
        bundle_digest: &Sha256Digest,
        seal: &Seal,
    ) -> Result<(), PolicyError> {
        verify_seal_with_public_key(
            &self.verifying_key.to_bytes(),
            expected_key_id,
            bundle_digest,
            seal,
        )
    }
}

/// Pure offline verification of a detached [`Seal`] against a trusted 32-byte Ed25519 public key.
///
/// Uses `verify_strict` to reject small-order public keys and malleable signatures (RFC 8032).
pub fn verify_seal_with_public_key(
    public_key_bytes: &[u8; 32],
    expected_key_id: &NonEmptyString,
    bundle_digest: &Sha256Digest,
    seal: &Seal,
) -> Result<(), PolicyError> {
    validate_seal_headers(
        &seal.domain,
        &seal.canonicalization_version,
        &seal.hash_algorithm,
        &seal.signature_algorithm,
        &seal.sealed_at_rfc3339,
    )?;
    if &seal.key_id != expected_key_id {
        return Err(PolicyError::InvalidSignature("seal key_id mismatch"));
    }
    if &seal.bundle_digest != bundle_digest {
        return Err(PolicyError::InvalidSignature("seal bundle_digest mismatch"));
    }
    let sig_bytes = STANDARD
        .decode(seal.signature_b64.as_str())
        .map_err(|_| PolicyError::InvalidSignature("invalid standard padded base64 signature"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| PolicyError::InvalidSignature("Ed25519 signature must be 64 bytes"))?;
    let signature = Signature::from_bytes(&sig_arr);
    let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
        .map_err(|_| PolicyError::InvalidSignature("invalid Ed25519 public key bytes"))?;

    let unsigned = SealEnvelope {
        domain: seal.domain.clone(),
        canonicalization_version: seal.canonicalization_version.clone(),
        hash_algorithm: seal.hash_algorithm.clone(),
        signature_algorithm: seal.signature_algorithm.clone(),
        key_id: seal.key_id.clone(),
        sealed_at_rfc3339: seal.sealed_at_rfc3339.clone(),
        bundle_digest: seal.bundle_digest.clone(),
    };
    let canonical_unsigned = encode_seal_envelope_unsigned(&unsigned)?;

    verifying_key
        .verify_strict(&canonical_unsigned, &signature)
        .map_err(|_| PolicyError::InvalidSignature("Ed25519 signature verification failed"))
}

fn validate_seal_headers(
    domain: &str,
    canonicalization_version: &str,
    hash_algorithm: &str,
    signature_algorithm: &str,
    sealed_at: &NonEmptyString,
) -> Result<(), PolicyError> {
    if domain != SEAL_DOMAIN {
        return Err(PolicyError::InvalidSignature("unexpected seal domain"));
    }
    if canonicalization_version != SEAL_CANONICALIZATION {
        return Err(PolicyError::InvalidSignature(
            "unexpected canonicalization_version",
        ));
    }
    if hash_algorithm != SEAL_HASH_ALGORITHM {
        return Err(PolicyError::InvalidSignature("unexpected hash_algorithm"));
    }
    if signature_algorithm != SEAL_SIGNATURE_ALGORITHM {
        return Err(PolicyError::InvalidSignature(
            "unexpected signature_algorithm",
        ));
    }
    validate_rfc3339_utc(sealed_at.as_str())
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_ELOOP: i32 = 62;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "aarch64"
))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "aarch64")
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNIX_ELOOP: i32 = 40;

pub(crate) fn open_nofollow_nonblock(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "symlink not allowed",
            ));
        }
    }
    opts.open(path)
}

pub(crate) fn is_symlink_loop(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(UNIX_ELOOP)
    }
    #[cfg(not(unix))]
    {
        err.kind() == std::io::ErrorKind::InvalidInput
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_vector_1_full_signature_bytes() {
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let expected_sig: [u8; 64] = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e,
            0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65,
            0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e,
            0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
            0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        let key = SigningKey::from_bytes(&seed);
        let sig = key.sign(b"");
        assert_eq!(sig.to_bytes(), expected_sig);
        key.verifying_key().verify_strict(b"", &sig).unwrap();
    }
}
