//! Versioned dependency summaries and sound lockfile-backed matching
//! (`docs/Architecture.md` v3.1 §4.3–§4.4, A3).
//!
//! A declared external dependency is eligible for `DependencyTreatment::Modeled` ONLY when:
//! 1. It has an exact pinned version resolved from a parsed lockfile, AND
//! 2. An explicit matching summary entry exists for `(ecosystem, normalized_name, version)`
//!    in the active [`DependencySummaryCatalog`] matching `summaries_digest`.

use std::collections::BTreeMap;

use core_policy::{JcsValue, Sha256Digest, sha256_digest, to_jcs_bytes};

/// Exact pinned dependency resolved from a parsed lockfile (`package-lock.json`,
/// `pnpm-lock.yaml`, `Pipfile.lock`, `uv.lock`, `poetry.lock`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedDependency {
    /// Ecosystem label (`"npm"` or `"PyPI"`).
    pub ecosystem: String,
    /// Normalized package name (lowercase for npm; PEP 503 for PyPI).
    pub name: String,
    /// Exact pinned version string (no leading `==`, no range operator).
    pub version: String,
    /// Repository-relative lockfile path where this pin was parsed.
    pub source_file: String,
    /// Whether this dependency is declared directly (vs transitive).
    pub direct: bool,
}

/// Declared dependency parsed from a manifest (`package.json`, `pyproject.toml`, `requirements*.txt`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeclaredDependency {
    /// Ecosystem label (`"npm"` or `"PyPI"`).
    pub ecosystem: String,
    /// Normalized package name.
    pub name: String,
    /// Raw declared version specifier (may be a floating range like `"^7.0.0"`).
    pub version_spec: String,
    /// Repository-relative manifest path.
    pub source_file: String,
    /// Whether this dependency is direct.
    pub direct: bool,
}

/// Single versioned dependency summary entry bounding calls/returns/callbacks/effects (§4.4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DependencySummaryEntry {
    /// Stable summary identifier.
    pub summary_id: String,
    /// Ecosystem label (`"npm"` or `"PyPI"`).
    pub ecosystem: String,
    /// Normalized package name.
    pub normalized_name: String,
    /// Exact version (e.g. `"7.0.0"`) or strict comparator constraint (e.g. `">=7.0.0,<8.0.0"`).
    pub version_constraint: String,
    /// Concise modeled effects summary.
    pub effects_summary: String,
}

/// Deterministic versioned catalog of external dependency summaries whose canonical
/// RFC 8785 JCS SHA-256 hash becomes `summaries_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencySummaryCatalog {
    entries: Vec<DependencySummaryEntry>,
    digest: Sha256Digest,
}

impl DependencySummaryCatalog {
    /// Constructs a sorted, deduplicated catalog and computes its canonical JCS SHA-256 digest.
    pub fn from_entries(mut entries: Vec<DependencySummaryEntry>) -> Self {
        for entry in &mut entries {
            entry.normalized_name =
                normalize_package_name(&entry.ecosystem, &entry.normalized_name);
        }
        entries.sort();
        entries.dedup();
        let digest = compute_catalog_digest(&entries);
        Self { entries, digest }
    }

    /// Returns the deterministic built-in P0 baseline summary catalog for small,
    /// pinned, pure/no-dynamic-dispatch packages.
    pub fn builtin() -> Self {
        Self::from_entries(vec![
            DependencySummaryEntry {
                summary_id: "sum-npm-is-number-7.0.0".into(),
                ecosystem: "npm".into(),
                normalized_name: "is-number".into(),
                version_constraint: "7.0.0".into(),
                effects_summary: "pure_type_predicate_no_dynamic_dispatch".into(),
            },
            DependencySummaryEntry {
                summary_id: "sum-npm-ms-2.1.3".into(),
                ecosystem: "npm".into(),
                normalized_name: "ms".into(),
                version_constraint: "2.1.3".into(),
                effects_summary: "pure_duration_formatter_no_dynamic_dispatch".into(),
            },
            DependencySummaryEntry {
                summary_id: "sum-npm-safe-buffer-5.2.1".into(),
                ecosystem: "npm".into(),
                normalized_name: "safe-buffer".into(),
                version_constraint: "5.2.1".into(),
                effects_summary: "buffer_wrapper_no_dynamic_dispatch".into(),
            },
            DependencySummaryEntry {
                summary_id: "sum-pypi-certifi-2024.7.4".into(),
                ecosystem: "PyPI".into(),
                normalized_name: "certifi".into(),
                version_constraint: "2024.7.4".into(),
                effects_summary: "ca_bundle_accessor_no_dynamic_dispatch".into(),
            },
            DependencySummaryEntry {
                summary_id: "sum-pypi-idna-3.7".into(),
                ecosystem: "PyPI".into(),
                normalized_name: "idna".into(),
                version_constraint: "3.7".into(),
                effects_summary: "pure_codec_no_dynamic_dispatch".into(),
            },
            DependencySummaryEntry {
                summary_id: "sum-pypi-typing-extensions-4.12.2".into(),
                ecosystem: "PyPI".into(),
                normalized_name: "typing-extensions".into(),
                version_constraint: "4.12.2".into(),
                effects_summary: "typing_helpers_no_dynamic_dispatch".into(),
            },
        ])
    }

    /// Borrows all sorted summary entries.
    pub fn entries(&self) -> &[DependencySummaryEntry] {
        &self.entries
    }

    /// Returns the deterministic RFC 8785 JCS SHA-256 digest of this summary catalog.
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// Finds an explicit matching summary entry for `(ecosystem, package_name, exact_version)`.
    pub fn find_match(
        &self,
        ecosystem: &str,
        package_name: &str,
        exact_version: &str,
    ) -> Option<&DependencySummaryEntry> {
        if !is_exact_pinned_version(exact_version) {
            return None;
        }
        let norm = normalize_package_name(ecosystem, package_name);
        self.entries.iter().find(|entry| {
            entry.ecosystem.eq_ignore_ascii_case(ecosystem)
                && entry.normalized_name == norm
                && version_matches_constraint(exact_version, &entry.version_constraint)
        })
    }
}

/// Normalizes package names per ecosystem (`npm`: lowercase; `PyPI`: PEP 503).
pub fn normalize_package_name(ecosystem: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if ecosystem.eq_ignore_ascii_case("pypi") {
        let mut out = String::with_capacity(trimmed.len());
        let mut prev_dash = false;
        for ch in trimmed.chars() {
            if matches!(ch, '-' | '_' | '.') {
                if !prev_dash && !out.is_empty() {
                    out.push('-');
                    prev_dash = true;
                }
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
                prev_dash = false;
            }
        }
        out.trim_end_matches('-').to_owned()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Returns `true` strictly when `version` is a non-empty exact pinned version token
/// (no whitespace, wildcards, or range operators).
pub fn is_exact_pinned_version(version: &str) -> bool {
    let v = version.trim();
    if v.is_empty() || v.len() > 128 || !v.is_ascii() {
        return false;
    }
    if v.bytes().any(|b| {
        b.is_ascii_whitespace()
            || matches!(
                b,
                b'^' | b'~' | b'>' | b'<' | b'=' | b'*' | b'|' | b',' | b'(' | b')'
            )
    }) {
        return false;
    }
    v.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
}

/// Returns `true` strictly when `version` is an exact pinned PEP 440 PyPI version
/// (including optional canonical epoch prefix `N!`, e.g. `1!0.1.0`).
pub(crate) fn is_exact_pinned_pypi_version(version: &str) -> bool {
    let v = version.trim();
    if let Some((epoch, rest)) = v.split_once('!') {
        let valid_epoch = !epoch.is_empty()
            && epoch.bytes().all(|b| b.is_ascii_digit())
            && (epoch.len() == 1 || !epoch.starts_with('0'));
        valid_epoch && v.len() <= 128 && is_exact_pinned_version(rest)
    } else {
        is_exact_pinned_version(v)
    }
}

/// Evaluates whether an exact pinned version satisfies a summary's `version_constraint`.
///
/// Supports exact matches (`"7.0.0"`, `"=7.0.0"`, `"==7.0.0"`) and comma-separated
/// numeric comparator clauses (`">=1.0.0,<2.0.0"`). Malformed constraints fail closed (`false`).
pub fn version_matches_constraint(exact_version: &str, constraint: &str) -> bool {
    let c = constraint.trim();
    if c.is_empty() {
        return false;
    }
    if let Some(rest) = c.strip_prefix("==").or_else(|| c.strip_prefix('=')) {
        return rest.trim() == exact_version;
    }
    if !c.contains(',') && !c.starts_with('>') && !c.starts_with('<') && !c.starts_with('!') {
        return c == exact_version;
    }
    let Some(actual) = parse_numeric_segments(exact_version) else {
        return false;
    };
    for raw_clause in c.split(',') {
        let clause = raw_clause.trim();
        let (op, target_str) = if let Some(r) = clause.strip_prefix(">=") {
            (">=", r.trim())
        } else if let Some(r) = clause.strip_prefix("<=") {
            ("<=", r.trim())
        } else if let Some(r) = clause.strip_prefix("==") {
            ("==", r.trim())
        } else if let Some(r) = clause.strip_prefix("!=") {
            ("!=", r.trim())
        } else if let Some(r) = clause.strip_prefix('>') {
            (">", r.trim())
        } else if let Some(r) = clause.strip_prefix('<') {
            ("<", r.trim())
        } else if let Some(r) = clause.strip_prefix('=') {
            ("=", r.trim())
        } else {
            return false;
        };
        let Some(target) = parse_numeric_segments(target_str) else {
            return false;
        };
        let ord = compare_segments(&actual, &target);
        let ok = match op {
            "==" | "=" => ord.is_eq(),
            "!=" => !ord.is_eq(),
            ">=" => ord.is_ge(),
            "<=" => ord.is_le(),
            ">" => ord.is_gt(),
            "<" => ord.is_lt(),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn parse_numeric_segments(ver: &str) -> Option<Vec<u64>> {
    // Reject prerelease/build tags in range comparisons so pre-releases never silently match stable ranges.
    if ver.is_empty() || ver.contains('-') || ver.contains('+') {
        return None;
    }
    let mut out = Vec::new();
    for seg in ver.split('.') {
        if seg.is_empty()
            || !seg.bytes().all(|b| b.is_ascii_digit())
            || (seg.len() > 1 && seg.starts_with('0'))
        {
            return None;
        }
        out.push(seg.parse::<u64>().ok()?);
    }
    if out.is_empty() { None } else { Some(out) }
}

fn compare_segments(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        let ord = av.cmp(&bv);
        if !ord.is_eq() {
            return ord;
        }
    }
    std::cmp::Ordering::Equal
}

fn compute_catalog_digest(entries: &[DependencySummaryEntry]) -> Sha256Digest {
    let arr: Vec<JcsValue> = entries
        .iter()
        .map(|e| {
            let mut m = BTreeMap::new();
            m.insert("ecosystem".into(), JcsValue::String(e.ecosystem.clone()));
            m.insert(
                "effects_summary".into(),
                JcsValue::String(e.effects_summary.clone()),
            );
            m.insert(
                "normalized_name".into(),
                JcsValue::String(e.normalized_name.clone()),
            );
            m.insert("summary_id".into(), JcsValue::String(e.summary_id.clone()));
            m.insert(
                "version_constraint".into(),
                JcsValue::String(e.version_constraint.clone()),
            );
            JcsValue::Object(m)
        })
        .collect();
    sha256_digest(&to_jcs_bytes(&JcsValue::Array(arr)))
}
