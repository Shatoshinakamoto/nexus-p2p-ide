//! extension_lockfile.rs -- reproducible, verifiable lockfile for installed Open VSX extensions
//! (roadmap D08, "Reproducible Extension Lockfiles"; audit 2026-12-19 item #19, previously MISSING).
//!
//! Purpose and place in the project: settings export (`settings_io.rs`) records only extension *ids*
//! (`namespace.name`), so importing on another machine reinstalls "the latest" of each id -- which
//! may be a different version, or a tampered build of the same version. This module produces a
//! **lockfile** that pins each extension's exact version and the SHA-256 of the verified `.vsix`,
//! and verifies a live install against it. An import that follows the lockfile reinstalls the pinned
//! version, and the installer (`extensions::ExtStore::install`) re-verifies that version's published
//! SHA-256 and Ed25519 signature; this module then cross-checks the installed hash against the pin,
//! so a registry-side substitution of the same version number is detected too.
//!
//! Inputs and trust boundaries:
//!   * The installed set comes from this machine's `installed.json` via `ExtStore` (first-party, but
//!     still validated so a corrupt file cannot produce a misleading lockfile).
//!   * A lockfile read back (e.g. from a settings bundle or another machine) is untrusted: `parse`
//!     validates every field and bounds the size before anything trusts it.
//!
//! Security controls:
//!   * Supply-chain reproducibility and integrity (NIST SI-7, CM-2; SSDF PS.2; SLSA; CISA
//!     Secure-by-Design; CWE-494, CWE-829): the pin is (id, version, sha256). A hash mismatch at the
//!     same version is reported as a distinct, high-severity finding (possible tampering or
//!     substitution, CWE-345), never silently accepted.
//!   * Fail-safe on local (side-loaded) extensions: a `.vsix` installed from a file has no registry
//!     hash or signature, so it is recorded in `skipped_local` (and counted), never pinned as if it
//!     were reproducible.
//!   * Strict parsing + bounds (CWE-20, CWE-400): fixed field allow-list, id/version/hex validation,
//!     duplicate-id rejection, a cap on the number of entries and on the serialised size.
//!   * No secrets or paths in the lockfile or in error messages (CWE-532, CWE-200, CWE-209).
//!
//! Dependencies (all already core dependencies -- no new crate): serde / serde_json (the lockfile
//! shape), and `crate::extensions` for the `Installed` record and `ExtStore`.

use crate::extensions::{ExtError, ExtStore, Installed};
use serde::{Deserialize, Serialize};

/// Schema tag of the lockfile format.
const LOCK_SCHEMA: &str = "p2p-ide-ext-lock/v1";

/// Largest serialised lockfile accepted by [`parse`] (CWE-400). 256 KiB is far above a real lockfile
/// (a few hundred entries of ~200 bytes).
pub const MAX_LOCK_BYTES: usize = 256 << 10;

/// Most entries a lockfile may carry (CWE-400). Mirrors the settings bundle's extension cap.
pub const MAX_LOCK_ENTRIES: usize = 200;

/// Errors from parsing or validating a lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// The serialised lockfile exceeded [`MAX_LOCK_BYTES`].
    TooLarge,
    /// The lockfile could not be parsed, had the wrong schema, or a field failed validation.
    Bad,
    /// More than [`MAX_LOCK_ENTRIES`] entries, or a duplicate id.
    TooMany,
}

impl LockError {
    /// A fixed message that never echoes file content (CWE-209).
    pub fn message(&self) -> &'static str {
        match self {
            LockError::TooLarge => "the extension lockfile is too large",
            LockError::Bad => "this is not a valid extension lockfile (or it has a bad entry)",
            LockError::TooMany => "the lockfile lists too many extensions, or a duplicate",
        }
    }
}

/// One pinned extension: enough to reinstall the exact build and verify it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedExtension {
    /// `namespace.name`, lowercase.
    pub id: String,
    pub namespace: String,
    pub name: String,
    /// The exact installed version (never `latest`).
    pub version: String,
    /// Lowercase hex SHA-256 of the verified `.vsix`.
    pub sha256: String,
    /// Whether Open VSX marked the namespace as verified at install time (recorded for audit; a
    /// change here is surfaced on verify but is not itself a hard failure).
    #[serde(default)]
    pub verified_publisher: bool,
}

/// A reproducible lockfile for a set of installed extensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionLockfile {
    pub schema: String,
    /// Unix time the lockfile was produced (caller-supplied).
    pub generated_at: i64,
    /// Pinned registry extensions, sorted by id for a deterministic, diff-friendly file.
    pub extensions: Vec<LockedExtension>,
    /// Ids of locally side-loaded extensions that cannot be reproduced from a registry.
    #[serde(default)]
    pub skipped_local: Vec<String>,
}

/// The outcome of checking a live install against a lockfile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LockDiff {
    /// Ids present and matching the pinned version and hash.
    pub satisfied: Vec<String>,
    /// Ids in the lockfile that are not installed.
    pub missing: Vec<String>,
    /// Ids installed at a different version than pinned (id only; values are not echoed).
    pub version_mismatch: Vec<String>,
    /// Ids installed at the pinned version but with a different `.vsix` hash -- possible tampering
    /// or registry substitution (CWE-345/494). The most serious finding.
    pub hash_mismatch: Vec<String>,
    /// Ids installed here that the lockfile does not mention.
    pub extra: Vec<String>,
}

impl LockDiff {
    /// True when the install reproduces the lockfile exactly: every pinned extension is present at
    /// the pinned version and hash, and there are no mismatches. `extra` installs are allowed (the
    /// lockfile is a lower bound) but can be inspected by the caller.
    pub fn is_reproduced(&self) -> bool {
        self.missing.is_empty() && self.version_mismatch.is_empty() && self.hash_mismatch.is_empty()
    }

    /// True when any integrity finding (a same-version hash mismatch) is present. These are never
    /// benign and should block an "import complete" claim and be surfaced prominently.
    pub fn has_integrity_finding(&self) -> bool {
        !self.hash_mismatch.is_empty()
    }
}

impl ExtensionLockfile {
    /// Builds a lockfile from a list of installed extensions, pinning version + hash.
    ///
    /// Registry extensions with a non-empty `sha256` are pinned; local side-loaded extensions (or
    /// any entry lacking a registry hash) are recorded in `skipped_local`, never pinned. Entries are
    /// sorted by id for determinism. `now` is caller-supplied.
    pub fn from_installed(installed: &[Installed], now: i64) -> ExtensionLockfile {
        let mut extensions = Vec::new();
        let mut skipped_local = Vec::new();
        for e in installed {
            // A reproducible pin needs a registry hash; local installs and empty hashes cannot be
            // reproduced, so they are recorded as skipped rather than pinned (fail-safe).
            if e.local || e.sha256.is_empty() {
                skipped_local.push(e.id.clone());
                continue;
            }
            extensions.push(LockedExtension {
                id: e.id.clone(),
                namespace: e.namespace.clone(),
                name: e.name.clone(),
                version: e.version.clone(),
                sha256: e.sha256.clone(),
                verified_publisher: e.verified_publisher,
            });
        }
        extensions.sort_by(|a, b| a.id.cmp(&b.id));
        skipped_local.sort();
        ExtensionLockfile { schema: LOCK_SCHEMA.to_string(), generated_at: now, extensions, skipped_local }
    }

    /// Builds a lockfile from the extensions currently installed in `store`.
    pub fn from_store(store: &ExtStore, now: i64) -> Result<ExtensionLockfile, ExtError> {
        Ok(ExtensionLockfile::from_installed(&store.list()?, now))
    }

    /// Serialises the lockfile to pretty JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, LockError> {
        serde_json::to_vec_pretty(self).map_err(|_| LockError::Bad)
    }

    /// Parses and fully validates a lockfile from bytes.
    ///
    /// SECURITY: bounds the size first (CWE-400), then checks the schema and every field (CWE-20);
    /// rejects duplicate ids so a diff cannot be confused by two entries for one id (CWE-694).
    pub fn parse(bytes: &[u8]) -> Result<ExtensionLockfile, LockError> {
        if bytes.len() > MAX_LOCK_BYTES {
            return Err(LockError::TooLarge);
        }
        let lock: ExtensionLockfile = serde_json::from_slice(bytes).map_err(|_| LockError::Bad)?;
        lock.validate()?;
        Ok(lock)
    }

    /// Validates schema, counts and every entry.
    pub fn validate(&self) -> Result<(), LockError> {
        if self.schema != LOCK_SCHEMA {
            return Err(LockError::Bad);
        }
        if self.extensions.len() > MAX_LOCK_ENTRIES || self.skipped_local.len() > MAX_LOCK_ENTRIES {
            return Err(LockError::TooMany);
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.extensions {
            if !ext_id_ok(&e.id)
                || !name_part_ok(&e.namespace)
                || !name_part_ok(&e.name)
                || e.id != format!("{}.{}", e.namespace, e.name)
                || !version_ok(&e.version)
                || !is_sha256_hex(&e.sha256)
            {
                return Err(LockError::Bad);
            }
            // A duplicate id makes "which pin applies?" ambiguous; reject it (CWE-694).
            if !seen.insert(e.id.clone()) {
                return Err(LockError::TooMany);
            }
        }
        for id in &self.skipped_local {
            if !ext_id_ok(id) {
                return Err(LockError::Bad);
            }
        }
        Ok(())
    }

    /// Compares this lockfile against a set of installed extensions, producing a [`LockDiff`].
    ///
    /// For each pinned extension: not installed -> `missing`; installed at another version ->
    /// `version_mismatch`; installed at the pinned version but a different hash -> `hash_mismatch`
    /// (the integrity finding); otherwise `satisfied`. Installed extensions not in the lockfile go
    /// to `extra`. All lists hold ids only (no versions or hashes are echoed, CWE-200).
    pub fn diff_against_installed(&self, installed: &[Installed]) -> LockDiff {
        use std::collections::BTreeMap;
        let by_id: BTreeMap<&str, &Installed> = installed.iter().map(|e| (e.id.as_str(), e)).collect();
        let mut diff = LockDiff::default();
        let mut pinned_ids = std::collections::BTreeSet::new();
        for pin in &self.extensions {
            pinned_ids.insert(pin.id.as_str());
            match by_id.get(pin.id.as_str()) {
                None => diff.missing.push(pin.id.clone()),
                Some(got) if got.version != pin.version => diff.version_mismatch.push(pin.id.clone()),
                Some(got) if !sha_eq(&got.sha256, &pin.sha256) => diff.hash_mismatch.push(pin.id.clone()),
                Some(_) => diff.satisfied.push(pin.id.clone()),
            }
        }
        for e in installed {
            if !pinned_ids.contains(e.id.as_str()) && !self.skipped_local.contains(&e.id) {
                diff.extra.push(e.id.clone());
            }
        }
        diff
    }

    /// Compares this lockfile against the extensions currently installed in `store`.
    pub fn verify_store(&self, store: &ExtStore) -> Result<LockDiff, ExtError> {
        Ok(self.diff_against_installed(&store.list()?))
    }

    /// The pinned (id, version) pairs an importer should install to reproduce this lockfile. Every
    /// version is exact (never `latest`), so the install is reproducible and the installer re-checks
    /// each build's published hash and signature.
    pub fn install_plan(&self) -> Vec<(String, String)> {
        self.extensions.iter().map(|e| (e.id.clone(), e.version.clone())).collect()
    }
}

// --- validation helpers (local copies so this module does not depend on settings_io) ---

/// True for an Open VSX id `namespace.name` (lowercase letters, digits, `-`, `_`).
fn ext_id_ok(id: &str) -> bool {
    matches!(id.split_once('.'), Some((ns, name)) if name_part_ok(ns) && name_part_ok(name))
}

/// True for one id part: 1-64 of lowercase letters, digits, `-`, `_`.
fn name_part_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// True for a version: 1-64 of `0-9 A-Z a-z . - +` (same shape the installer accepts, but never
/// `latest` -- a lockfile must pin an exact version).
fn version_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s != "latest"
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'+')
}

/// True for exactly 64 lowercase hex characters.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Case-insensitive, length-checked hex comparison of two SHA-256 strings.
///
/// SECURITY: an integrity decision must not depend on hex letter case; compare normalised. This is a
/// correctness comparison of public digests, not a secret, so constant time is not required.
fn sha_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.eq_ignore_ascii_case(b)
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;
    use crate::extensions::{Installed, Kind};

    fn inst(id: &str, version: &str, sha: &str, local: bool) -> Installed {
        let (ns, name) = id.split_once('.').unwrap();
        Installed {
            id: id.to_string(),
            namespace: ns.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            display_name: name.to_string(),
            description: String::new(),
            kind: Kind::Declarative,
            enabled: true,
            installed_at: 0,
            sha256: sha.to_string(),
            verified_publisher: true,
            folder: format!("{id}-{version}"),
            network: false,
            local,
        }
    }

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn from_installed_pins_version_and_hash_and_sorts() {
        let list = vec![inst("redhat.java", "1.2.3", SHA_A, false), inst("acme.tool", "0.9.0", SHA_B, false)];
        let lock = ExtensionLockfile::from_installed(&list, 100);
        assert_eq!(lock.schema, LOCK_SCHEMA);
        assert_eq!(lock.generated_at, 100);
        // sorted by id: acme before redhat
        assert_eq!(lock.extensions[0].id, "acme.tool");
        assert_eq!(lock.extensions[1].id, "redhat.java");
        assert_eq!(lock.extensions[1].version, "1.2.3");
        assert_eq!(lock.extensions[1].sha256, SHA_A);
        assert!(lock.skipped_local.is_empty());
    }

    #[test]
    fn local_and_hashless_installs_are_skipped_not_pinned() {
        let list = vec![
            inst("redhat.java", "1.2.3", SHA_A, false),
            inst("local.ext", "1.0.0", "", true),   // local side-load
            inst("broken.ext", "1.0.0", "", false), // registry but no hash recorded
        ];
        let lock = ExtensionLockfile::from_installed(&list, 0);
        assert_eq!(lock.extensions.len(), 1);
        assert_eq!(lock.skipped_local, vec!["broken.ext", "local.ext"]);
    }

    #[test]
    fn roundtrip_through_json_parses_and_validates() {
        let list = vec![inst("redhat.java", "1.2.3", SHA_A, false)];
        let lock = ExtensionLockfile::from_installed(&list, 7);
        let bytes = lock.to_json_bytes().unwrap();
        let back = ExtensionLockfile::parse(&bytes).unwrap();
        assert_eq!(lock, back);
        assert_eq!(back.install_plan(), vec![("redhat.java".to_string(), "1.2.3".to_string())]);
    }

    #[test]
    fn diff_reports_satisfied_missing_version_and_hash() {
        let lock = ExtensionLockfile::from_installed(
            &[
                inst("a.one", "1.0.0", SHA_A, false),
                inst("b.two", "2.0.0", SHA_A, false),
                inst("c.three", "3.0.0", SHA_A, false),
            ],
            0,
        );
        let installed = vec![
            inst("a.one", "1.0.0", SHA_A, false),   // satisfied
            inst("b.two", "2.1.0", SHA_A, false),   // version mismatch
            inst("c.three", "3.0.0", SHA_B, false), // hash mismatch (same version, different bytes)
            inst("d.extra", "9.0.0", SHA_A, false), // extra
        ];
        let diff = lock.diff_against_installed(&installed);
        assert_eq!(diff.satisfied, vec!["a.one"]);
        assert_eq!(diff.version_mismatch, vec!["b.two"]);
        assert_eq!(diff.hash_mismatch, vec!["c.three"]);
        assert_eq!(diff.extra, vec!["d.extra"]);
        assert!(!diff.is_reproduced());
        assert!(diff.has_integrity_finding());
    }

    #[test]
    fn exact_reproduction_is_reproduced_with_no_findings() {
        let list = vec![inst("a.one", "1.0.0", SHA_A, false), inst("b.two", "2.0.0", SHA_B, false)];
        let lock = ExtensionLockfile::from_installed(&list, 0);
        let diff = lock.diff_against_installed(&list);
        assert!(diff.is_reproduced());
        assert!(!diff.has_integrity_finding());
        assert_eq!(diff.satisfied.len(), 2);
        assert!(diff.extra.is_empty());
    }

    #[test]
    fn skipped_local_is_not_counted_as_extra() {
        let list = vec![inst("a.one", "1.0.0", SHA_A, false), inst("local.ext", "1.0.0", "", true)];
        let lock = ExtensionLockfile::from_installed(&list, 0);
        // The same machine: the local ext is in skipped_local, so it must not show as extra.
        let diff = lock.diff_against_installed(&list);
        assert!(diff.extra.is_empty());
        assert!(diff.is_reproduced());
    }

    #[test]
    fn hash_compare_is_case_insensitive() {
        let lock = ExtensionLockfile::from_installed(&[inst("a.one", "1.0.0", SHA_A, false)], 0);
        let upper = SHA_A.to_ascii_uppercase();
        let installed = vec![inst("a.one", "1.0.0", &upper, false)];
        let diff = lock.diff_against_installed(&installed);
        assert_eq!(diff.satisfied, vec!["a.one"], "same digest in different case must match");
        assert!(diff.hash_mismatch.is_empty());
    }

    #[test]
    fn parse_rejects_bad_schema_fields_and_duplicates() {
        // wrong schema
        let j = br#"{"schema":"other","generated_at":0,"extensions":[]}"#;
        assert_eq!(ExtensionLockfile::parse(j), Err(LockError::Bad));
        // bad id / mismatched namespace.name
        let bad_id = format!(
            r#"{{"schema":"{LOCK_SCHEMA}","generated_at":0,"extensions":[{{"id":"a.one","namespace":"x","name":"y","version":"1.0.0","sha256":"{SHA_A}"}}]}}"#
        );
        assert_eq!(ExtensionLockfile::parse(bad_id.as_bytes()), Err(LockError::Bad));
        // `latest` is not an exact pin
        let latest = format!(
            r#"{{"schema":"{LOCK_SCHEMA}","generated_at":0,"extensions":[{{"id":"a.one","namespace":"a","name":"one","version":"latest","sha256":"{SHA_A}"}}]}}"#
        );
        assert_eq!(ExtensionLockfile::parse(latest.as_bytes()), Err(LockError::Bad));
        // bad hash length
        let bad_hash = format!(
            r#"{{"schema":"{LOCK_SCHEMA}","generated_at":0,"extensions":[{{"id":"a.one","namespace":"a","name":"one","version":"1.0.0","sha256":"abc"}}]}}"#
        );
        assert_eq!(ExtensionLockfile::parse(bad_hash.as_bytes()), Err(LockError::Bad));
        // duplicate id
        let dup = format!(
            r#"{{"schema":"{LOCK_SCHEMA}","generated_at":0,"extensions":[{{"id":"a.one","namespace":"a","name":"one","version":"1.0.0","sha256":"{SHA_A}"}},{{"id":"a.one","namespace":"a","name":"one","version":"1.0.1","sha256":"{SHA_B}"}}]}}"#
        );
        assert_eq!(ExtensionLockfile::parse(dup.as_bytes()), Err(LockError::TooMany));
    }

    #[test]
    fn parse_rejects_unknown_fields_and_oversize() {
        let extra_field = format!(r#"{{"schema":"{LOCK_SCHEMA}","generated_at":0,"extensions":[],"evil":1}}"#);
        assert_eq!(ExtensionLockfile::parse(extra_field.as_bytes()), Err(LockError::Bad));
        let big = vec![b'x'; MAX_LOCK_BYTES + 1];
        assert_eq!(ExtensionLockfile::parse(&big), Err(LockError::TooLarge));
    }

    #[test]
    fn install_plan_pins_exact_versions() {
        let lock = ExtensionLockfile::from_installed(
            &[inst("a.one", "1.0.0", SHA_A, false), inst("b.two", "2.3.4", SHA_B, false)],
            0,
        );
        let plan = lock.install_plan();
        assert!(plan.iter().all(|(_, v)| v != "latest"));
        assert_eq!(plan.len(), 2);
    }
}
