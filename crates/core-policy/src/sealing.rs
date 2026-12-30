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

    /// Loads an existing 32-byte `operator.key`, rejecting symlinks and group/world-accessible
    /// permissions on Unix (§10.1).
    pub fn load_key(path: &Path, key_id: NonEmptyString) -> Result<Self, PolicyError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| PolicyError::InvalidKeyFile(format!("cannot stat key file: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(PolicyError::InvalidKeyFile(
                "key file must not be a symlink".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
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
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut file = fs::File::open(path)
            .map_err(|e| PolicyError::InvalidKeyFile(format!("cannot open key file: {e}")))?;
        file.read_exact(&mut *seed)
            .map_err(|e| PolicyError::InvalidKeyFile(format!("cannot read key file: {e}")))?;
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
