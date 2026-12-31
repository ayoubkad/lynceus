//! MCP `2025-11-25` tool declaration canonical SHA-256 pinning
//! (`docs/Architecture.md` v3.1 §4.2, S10, X-05).
//!
//! Tool declarations are strictly untrusted data. Approved SHA-256 pins MUST reside in an
//! external operator-controlled store outside the target repository. A `PinMatch` confirms
//! declaration integrity only and NEVER grants execution capability.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use core_policy::{
    JcsValue, NonEmptyString, Sha256Digest, parse_strict_json, sha256_digest, to_jcs_bytes,
};

use crate::error::IntelError;

/// Current normative MCP protocol version referenced in §4.2 / Annex B.
pub const MCP_PROTOCOL_VERSION_2025_11_25: &str = "2025-11-25";
const MAX_MCP_DECL_BYTES: usize = 256 * 1024;
const MAX_PIN_STORE_BYTES: usize = 1024 * 1024;

/// Complete canonical MCP tool declaration hashed under RFC 8785 JCS (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolDeclaration {
    /// Server identity.
    pub server_id: NonEmptyString,
    /// MCP protocol version (e.g. `"2025-11-25"`).
    pub protocol_version: NonEmptyString,
    /// Tool name.
    pub name: NonEmptyString,
    /// Tool description (untrusted text).
    pub description: String,
    /// Complete JSON Schema for inputs.
    pub input_schema: JcsValue,
    /// Optional JSON Schema for outputs.
    pub output_schema: Option<JcsValue>,
    /// Optional tool annotations.
    pub annotations: Option<JcsValue>,
}

impl McpToolDeclaration {
    /// Parses a raw MCP tool declaration JSON strictly (rejecting duplicate keys, floats,
    /// unknown top-level fields, and invalid UTF-8).
    pub fn parse_strict(bytes: &[u8]) -> Result<Self, IntelError> {
        let value = parse_strict_json(bytes, MAX_MCP_DECL_BYTES)
            .map_err(|e| IntelError::McpSchemaInvalid(format!("invalid declaration JSON: {e}")))?;
        let JcsValue::Object(map) = value else {
            return Err(IntelError::McpSchemaInvalid(
                "MCP tool declaration must be a JSON object".into(),
            ));
        };
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "server_id"
                    | "protocol_version"
                    | "name"
                    | "description"
                    | "input_schema"
                    | "output_schema"
                    | "annotations"
            ) {
                return Err(IntelError::McpSchemaInvalid(format!(
                    "unknown field '{key}' in MCP tool declaration"
                )));
            }
        }
        let server_id = NonEmptyString::parse(req_str(&map, "server_id")?)?;
        let protocol_version = NonEmptyString::parse(req_str(&map, "protocol_version")?)?;
        let name = NonEmptyString::parse(req_str(&map, "name")?)?;
        let description = req_str(&map, "description")?.to_owned();
        let input_schema = map
            .get("input_schema")
            .cloned()
            .ok_or_else(|| IntelError::McpSchemaInvalid("missing 'input_schema'".into()))?;
        if !matches!(input_schema, JcsValue::Object(_)) {
            return Err(IntelError::McpSchemaInvalid(
                "'input_schema' must be a JSON object".into(),
            ));
        }
        let output_schema = match map.get("output_schema") {
            Some(JcsValue::Null) | None => None,
            Some(obj @ JcsValue::Object(_)) => Some(obj.clone()),
            Some(_) => {
                return Err(IntelError::McpSchemaInvalid(
                    "'output_schema' must be an object or null".into(),
                ));
            }
        };
        let annotations = match map.get("annotations") {
            Some(JcsValue::Null) | None => None,
            Some(obj @ JcsValue::Object(_)) => Some(obj.clone()),
            Some(_) => {
                return Err(IntelError::McpSchemaInvalid(
                    "'annotations' must be an object or null".into(),
                ));
            }
        };

        Ok(Self {
            server_id,
            protocol_version,
            name,
            description,
            input_schema,
            output_schema,
            annotations,
        })
    }

    /// Converts the complete declaration into canonical [`JcsValue`].
    pub fn to_jcs_value(&self) -> JcsValue {
        let mut map = BTreeMap::new();
        map.insert(
            "annotations".into(),
            self.annotations.clone().unwrap_or(JcsValue::Null),
        );
        map.insert(
            "description".into(),
            JcsValue::String(self.description.clone()),
        );
        map.insert("input_schema".into(), self.input_schema.clone());
        map.insert("name".into(), JcsValue::String(self.name.as_str().into()));
        map.insert(
            "output_schema".into(),
            self.output_schema.clone().unwrap_or(JcsValue::Null),
        );
        map.insert(
            "protocol_version".into(),
            JcsValue::String(self.protocol_version.as_str().into()),
        );
        map.insert(
            "server_id".into(),
            JcsValue::String(self.server_id.as_str().into()),
        );
        JcsValue::Object(map)
    }

    /// Computes SHA-256 over the RFC 8785 JCS encoding of the full declaration.
    pub fn canonical_digest(&self) -> Sha256Digest {
        sha256_digest(&to_jcs_bytes(&self.to_jcs_value()))
    }
}

/// Key identifying a pinned MCP tool declaration inside [`ExternalMcpPinStore`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalPinKey {
    /// Server identifier.
    pub server_id: String,
    /// Tool name.
    pub tool_name: String,
}

/// External operator-approved pin store residing strictly outside the target repository (§4.2).
#[derive(Debug, Clone, Default)]
pub struct ExternalMcpPinStore {
    pins: BTreeMap<ExternalPinKey, Sha256Digest>,
}

impl ExternalMcpPinStore {
    /// Creates an empty in-memory pin store (for tests or operator composition).
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an operator-approved canonical SHA-256 pin.
    pub fn insert_pin(&mut self, server_id: &str, tool_name: &str, digest: Sha256Digest) {
        self.pins.insert(
            ExternalPinKey {
                server_id: server_id.to_owned(),
                tool_name: tool_name.to_owned(),
            },
            digest,
        );
    }

    /// Loads an operator-approved JSON pin store from `pin_store_path`, explicitly refusing
    /// any path located inside `repo_root` (§4.2).
    ///
    /// Expected JSON shape: `{ "<server_id>": { "<tool_name>": "<64-hex-sha256>" } }`.
    pub fn load_outside_repo(pin_store_path: &Path, repo_root: &Path) -> Result<Self, IntelError> {
        let link_meta = fs::symlink_metadata(pin_store_path)
            .map_err(|e| IntelError::Io(format!("stat pin_store_path: {e}")))?;
        if link_meta.file_type().is_symlink() {
            return Err(IntelError::McpSchemaInvalid(
                "MCP pin store must not be a symlink".into(),
            ));
        }
        let canon_repo = fs::canonicalize(repo_root)
            .map_err(|e| IntelError::Io(format!("canonicalize repo_root: {e}")))?;
        let canon_store = fs::canonicalize(pin_store_path)
            .map_err(|e| IntelError::Io(format!("canonicalize pin_store_path: {e}")))?;
        if canon_store.starts_with(&canon_repo) {
            return Err(IntelError::McpSchemaInvalid(
                "MCP pin store MUST reside outside the target repository".into(),
            ));
        }
        let file = open_pin_store_nofollow(&canon_store)?;
        let meta = file
            .metadata()
            .map_err(|e| IntelError::Io(format!("fstat pin store: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(IntelError::McpSchemaInvalid(
                "MCP pin store must be a regular file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o002 != 0 {
                return Err(IntelError::McpSchemaInvalid(
                    "MCP pin store must not be world-writable".into(),
                ));
            }
        }
        if meta.len() > MAX_PIN_STORE_BYTES as u64 {
            return Err(IntelError::McpSchemaInvalid(
                "MCP pin store exceeds maximum allowed size".into(),
            ));
        }
        let mut bytes = Vec::new();
        file.take((MAX_PIN_STORE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| IntelError::Io(format!("read pin store: {e}")))?;
        if bytes.len() > MAX_PIN_STORE_BYTES {
            return Err(IntelError::McpSchemaInvalid(
                "MCP pin store exceeds maximum allowed size".into(),
            ));
        }
        let val = parse_strict_json(&bytes, MAX_PIN_STORE_BYTES)
            .map_err(|e| IntelError::McpSchemaInvalid(format!("invalid pin store JSON: {e}")))?;
        let JcsValue::Object(servers) = val else {
            return Err(IntelError::McpSchemaInvalid(
                "pin store root must be an object".into(),
            ));
        };
        let mut store = Self::new();
        for (server_id, tools_val) in servers {
            let JcsValue::Object(tools) = tools_val else {
                return Err(IntelError::McpSchemaInvalid(format!(
                    "pin store entry for '{server_id}' must be an object"
                )));
            };
            for (tool_name, digest_val) in tools {
                let JcsValue::String(hex) = digest_val else {
                    return Err(IntelError::McpSchemaInvalid(format!(
                        "pin digest for '{server_id}:{tool_name}' must be a hex string"
                    )));
                };
                store.insert_pin(&server_id, &tool_name, Sha256Digest::parse(hex)?);
            }
        }
        Ok(store)
    }

    /// Looks up the pinned digest for `(server_id, tool_name)`.
    pub fn get(&self, server_id: &str, tool_name: &str) -> Option<&Sha256Digest> {
        self.pins.get(&ExternalPinKey {
            server_id: server_id.to_owned(),
            tool_name: tool_name.to_owned(),
        })
    }
}

/// Classification emitted by [`McpSchemaPinner::verify_raw_declaration`] (X-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheckStatus {
    /// Canonical digest matches the external operator-approved pin.
    PinMatch {
        /// Matched SHA-256 digest.
        digest: Sha256Digest,
    },
    /// No external pin exists for `(server_id, tool_name)`.
    PinMissing {
        /// Server identifier.
        server_id: String,
        /// Tool name.
        tool_name: String,
        /// Computed SHA-256 of the unpinned declaration.
        computed_digest: Sha256Digest,
    },
    /// Declaration bytes could not be parsed strictly or violated schema constraints.
    SchemaUnreadable {
        /// Server identifier if recoverable.
        server_id: String,
        /// Tool name if recoverable.
        tool_name: String,
        /// Parse/validation failure reason.
        reason: String,
    },
    /// Declaration digest differs from the external approved pin (possible poisoning/rug-pull).
    PinMismatch {
        /// Server identifier.
        server_id: String,
        /// Tool name.
        tool_name: String,
        /// Approved pinned digest.
        expected: Sha256Digest,
        /// Actual computed digest.
        actual: Sha256Digest,
    },
}

/// Result returned by [`McpSchemaPinner`] enforcing integrity-only semantics (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinCheckResult {
    /// Strict pin status classification.
    pub status: PinCheckStatus,
    /// `true` only on `PinMatch`; every other status blocks tool use (X-05).
    pub integrity_verified: bool,
    /// Always `false`: a `PinMatch` verifies integrity only and grants zero execution capability.
    pub grants_execution_capability: bool,
    /// Structured review signal populated on every non-`PinMatch` outcome.
    pub review_signal: Option<String>,
}

impl PinCheckResult {
    /// Returns `true` only when `status` is [`PinCheckStatus::PinMatch`].
    pub const fn is_tool_use_permitted(&self) -> bool {
        self.integrity_verified
    }
}

/// Verifier comparing canonical MCP `2025-11-25` tool declarations against an external pin store.
pub struct McpSchemaPinner;

impl McpSchemaPinner {
    /// Strictly parses `raw_declaration` JSON and verifies its RFC 8785 SHA-256 digest against
    /// `pin_store`. Any non-`PinMatch` outcome blocks tool use and returns a review signal.
    pub fn verify_raw_declaration(
        pin_store: &ExternalMcpPinStore,
        raw_declaration: &[u8],
    ) -> PinCheckResult {
        let decl = match McpToolDeclaration::parse_strict(raw_declaration) {
            Ok(d) => d,
            Err(err) => {
                return PinCheckResult {
                    status: PinCheckStatus::SchemaUnreadable {
                        server_id: "unknown".into(),
                        tool_name: "unknown".into(),
                        reason: err.to_string(),
                    },
                    integrity_verified: false,
                    grants_execution_capability: false,
                    review_signal: Some(format!("MCP declaration unreadable: {err}")),
                };
            }
        };
        Self::verify_declaration(pin_store, &decl)
    }

    /// Verifies a parsed [`McpToolDeclaration`] against `pin_store`.
    pub fn verify_declaration(
        pin_store: &ExternalMcpPinStore,
        decl: &McpToolDeclaration,
    ) -> PinCheckResult {
        let computed = decl.canonical_digest();
        let Some(expected) = pin_store.get(decl.server_id.as_str(), decl.name.as_str()) else {
            return PinCheckResult {
                status: PinCheckStatus::PinMissing {
                    server_id: decl.server_id.as_str().into(),
                    tool_name: decl.name.as_str().into(),
                    computed_digest: computed,
                },
                integrity_verified: false,
                grants_execution_capability: false,
                review_signal: Some(format!(
                    "MCP pin missing for '{}:{}' — tool use blocked pending operator approval",
                    decl.server_id.as_str(),
                    decl.name.as_str()
                )),
            };
        };
        if expected != &computed {
            return PinCheckResult {
                status: PinCheckStatus::PinMismatch {
                    server_id: decl.server_id.as_str().into(),
                    tool_name: decl.name.as_str().into(),
                    expected: expected.clone(),
                    actual: computed,
                },
                integrity_verified: false,
                grants_execution_capability: false,
                review_signal: Some(format!(
                    "MCP pin mismatch for '{}:{}' — tool declaration changed without approval",
                    decl.server_id.as_str(),
                    decl.name.as_str()
                )),
            };
        }

        let protocol_note = if decl.protocol_version.as_str() != MCP_PROTOCOL_VERSION_2025_11_25 {
            Some(format!(
                "MCP tool '{}:{}' matches pin using non-current protocol version '{}' (current: {MCP_PROTOCOL_VERSION_2025_11_25})",
                decl.server_id.as_str(),
                decl.name.as_str(),
                decl.protocol_version.as_str()
            ))
        } else {
            None
        };

        PinCheckResult {
            status: PinCheckStatus::PinMatch { digest: computed },
            integrity_verified: true,
            grants_execution_capability: false,
            review_signal: protocol_note,
        }
    }
}

fn req_str<'a>(map: &'a BTreeMap<String, JcsValue>, key: &str) -> Result<&'a str, IntelError> {
    match map.get(key) {
        Some(JcsValue::String(s)) => Ok(s.as_str()),
        _ => Err(IntelError::McpSchemaInvalid(format!(
            "missing or non-string field '{key}'"
        ))),
    }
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

fn open_pin_store_nofollow(path: &Path) -> Result<fs::File, IntelError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    opts.open(path)
        .map_err(|e| IntelError::McpSchemaInvalid(format!("open pin store safely failed: {e}")))
}
