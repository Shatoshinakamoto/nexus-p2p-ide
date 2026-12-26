// =============================================================================
// File: core/src/audit_chain.rs
// @security NIST SP 800-53 AU-9 (protection of audit information) / AU-10 (non-repudiation) /
//           AU-2, OWASP ASVS L2 V7, CWE-117 (log injection) / CWE-532 (log of sensitive info) /
//           CWE-400 (resource exhaustion) / CWE-20 (input validation)
// Purpose: Roadmap D02 "SHA-256 Activity Audit Hash Chain" (audit item #4, was MISSING). Until now
//          the IDE's activity audit was a line of `eprintln!` in the Tauri shell
//          (`app/src-tauri/src/main.rs:90`): not persisted and not tamper-evident, so a deleted or
//          reordered event left no trace. This module is the tamper-evident backing store: an
//          append-only, hash-chained activity log where each record carries the SHA-256 of the
//          record before it, so removing, reordering or editing any past record breaks the chain
//          and `verify` reports exactly where.
//
//          This crate (`core`) is GUI-free and builds/tests everywhere; the Tauri shell links it.
//          The shell's `audit(event, kind)` sink is intended to append through `AuditChain` (its
//          event/kind vocabulary is mirrored here as constants so adoption is a one-line change);
//          that wiring lands separately because the shell cannot be built in the headless CI
//          container (no WebKit/GTK) — this library and its behaviour are what is verified here.
//
// Inputs:  `event`/`kind` labels (a fixed vocabulary from the shell — validated here regardless,
//          CWE-20/117), a log file path (operator/app controlled), and the current Unix time
//          (caller-supplied, so the logic is deterministic and testable).
// Outputs: a JSON-lines audit file; `AuditRecord`s; a `VerifyReport`.
//
// Dependencies: `sha2` (already a `core` dependency, used by universal_matrix/chats) for FIPS 180-4
//          SHA-256; `serde`/`serde_json` (already deps) for the on-disk JSON-lines records. No new
//          third-party dependency is introduced.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

/// Domain-separation tag mixed into every hash so a record from this log can never be confused with
/// a hash produced elsewhere in the app (e.g. the chats or universal-matrix SHA-256 uses).
///
/// SECURITY: domain separation (NIST SP 800-57 §5.1 guidance; prevents cross-protocol hash reuse).
const CHAIN_DOMAIN: &str = "nexus-p2p-ide-activity-audit-v1";

/// Maximum length of an `event` or `kind` label.
///
/// SECURITY: bounds a stored field so a mis-use cannot write unbounded data to the audit file
/// (CWE-400). The real vocabulary is a handful of short static strings.
pub const MAX_LABEL_LEN: usize = 64;

/// Maximum bytes of a single line accepted by [`verify_file`], and maximum number of records read.
///
/// SECURITY (CWE-400): a damaged or hostile file cannot exhaust memory. 1 MiB/line is far above any
/// real record (~200 bytes); 1,000,000 records is years of activity.
const MAX_LINE_BYTES: u64 = 1 << 20;
const MAX_RECORDS: usize = 1_000_000;

// ---- Activity vocabulary (mirrors the Tauri shell's `audit(event, kind)` call sites) -----------
// Kept here so the shell can adopt the chain with `AuditChain::append(EVENT_SCM, KIND_COMMITTED)`
// and so this library documents the real audit surface rather than a toy.
pub const EVENT_WORKSPACE: &str = "workspace";
pub const EVENT_SCM: &str = "scm";
pub const EVENT_RUN: &str = "run";
pub const EVENT_SETTINGS: &str = "settings";
pub const EVENT_DEV_ORCH: &str = "dev_orch";
pub const EVENT_CONTAINER: &str = "container";
pub const EVENT_REFUSED: &str = "refused";

/// Errors from the audit chain. Messages carry only labels/positions — never file contents, paths
/// or secrets (CWE-532/CWE-200).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// An `event`/`kind` label was empty, too long, or contained a control character / NUL.
    InvalidLabel(&'static str),
    /// The log file could not be read or written (the underlying reason is intentionally coarse).
    Io(String),
    /// A stored line could not be parsed as a record.
    Corrupt { line: usize },
    /// An existing chain file failed verification, so appending is refused (fail-closed). `verified`
    /// is how many records formed an unbroken prefix before the break.
    BrokenChain { verified: usize },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::InvalidLabel(which) => write!(f, "invalid audit {which} label"),
            AuditError::Io(what) => write!(f, "audit log I/O error: {what}"),
            AuditError::Corrupt { line } => write!(f, "audit log corrupt at line {line}"),
            AuditError::BrokenChain { verified } => {
                write!(f, "audit chain broken after {verified} intact record(s)")
            }
        }
    }
}
impl std::error::Error for AuditError {}

/// One persisted audit record. `prev` is the hash of the record before it (the genesis record's
/// `prev` is the hash of the domain tag alone); `hash` is this record's own hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    /// Unix time in seconds, supplied by the caller.
    pub time: u64,
    pub event: String,
    pub kind: String,
    /// Hex SHA-256 of the previous record (64 lowercase hex chars).
    pub prev: String,
    /// Hex SHA-256 of this record (64 lowercase hex chars).
    pub hash: String,
}

/// Result of verifying a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Number of records that form an unbroken chain from genesis.
    pub verified: usize,
}

/// Validates an `event`/`kind` label. Rejects empty, over-long, and any ASCII control byte or NUL
/// (defeats log injection / forged line breaks, CWE-117, and bounds the field, CWE-400/CWE-20).
fn check_label(label: &str, which: &'static str) -> Result<(), AuditError> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(AuditError::InvalidLabel(which));
    }
    if label.bytes().any(|b| b.is_ascii_control() || b == 0) {
        return Err(AuditError::InvalidLabel(which));
    }
    Ok(())
}

/// The genesis `prev` value: the hash of the domain tag alone. Every valid chain starts from this.
#[must_use]
pub fn genesis_prev() -> String {
    let mut h = Sha256::new();
    h.update(CHAIN_DOMAIN.as_bytes());
    format!("{:x}", h.finalize())
}

/// Computes a record's hash from its fields and the previous hash.
///
/// The pre-image is length-prefixed so it is unambiguous regardless of label content: the domain
/// tag, then `seq` and `time` as little-endian u64, then each label as (len u64, bytes), then the
/// previous hex hash. Two different field tuples can never collide on the same pre-image.
///
/// SECURITY: FIPS 180-4 SHA-256 (NIST SC-13); length-prefixing prevents a field-boundary ambiguity
/// attack; the domain tag gives cross-use separation.
fn record_hash(seq: u64, time: u64, event: &str, kind: &str, prev: &str) -> String {
    let mut h = Sha256::new();
    h.update(CHAIN_DOMAIN.as_bytes());
    h.update(b"\n");
    h.update(seq.to_le_bytes());
    h.update(time.to_le_bytes());
    h.update((event.len() as u64).to_le_bytes());
    h.update(event.as_bytes());
    h.update((kind.len() as u64).to_le_bytes());
    h.update(kind.as_bytes());
    h.update(prev.as_bytes());
    format!("{:x}", h.finalize())
}

/// Builds the next record in a chain, given the previous record's hash and sequence number.
/// Pure (no I/O); used by [`AuditChain::append`] and directly in tests.
fn next_record(
    prev_hash: &str,
    prev_seq: Option<u64>,
    time: u64,
    event: &str,
    kind: &str,
) -> Result<AuditRecord, AuditError> {
    check_label(event, "event")?;
    check_label(kind, "kind")?;
    let seq = match prev_seq {
        Some(s) => s.saturating_add(1),
        None => 0,
    };
    let hash = record_hash(seq, time, event, kind, prev_hash);
    Ok(AuditRecord { seq, time, event: event.to_string(), kind: kind.to_string(), prev: prev_hash.to_string(), hash })
}

/// An append-only, hash-chained activity audit log backed by a JSON-lines file.
///
/// Open it once with [`AuditChain::open`] (which verifies any existing file and refuses to append
/// onto a broken chain — fail-closed), then call [`AuditChain::append`] for each activity event.
pub struct AuditChain {
    path: std::path::PathBuf,
    tip_hash: String,
    last_seq: Option<u64>,
}

impl AuditChain {
    /// Opens (or creates) the chain at `path`. If the file exists it is fully verified first; a
    /// broken existing chain is refused with [`AuditError::BrokenChain`] so new records are never
    /// appended onto tampered history (fail-closed, NIST AU-9). A missing file — and an existing
    /// file that is empty (zero records) — starts a fresh chain from genesis.
    ///
    /// SECURITY: refusing to continue a chain whose every record does not verify means an attacker
    /// cannot edit, delete or reorder past events and then hide the break by appending fresh,
    /// self-consistent records after it (CWE-345 insufficient verification of data authenticity).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        let (tip_hash, last_seq) = if path.exists() {
            let records = read_records(&path)?;
            if records.is_empty() {
                (genesis_prev(), None)
            } else {
                // The WHOLE file must verify; a partial prefix means the tail (or a middle record)
                // was tampered, so we refuse rather than continue from a record we cannot trust.
                let report = verify_records(&records)?;
                if report.verified != records.len() {
                    return Err(AuditError::BrokenChain { verified: report.verified });
                }
                let last = records.last().expect("non-empty implies a last record");
                (last.hash.clone(), Some(last.seq))
            }
        } else {
            (genesis_prev(), None)
        };
        Ok(Self { path, tip_hash, last_seq })
    }

    /// Appends one activity event, returning the written record. The file is opened append-only and
    /// each record is one JSON line (newline-terminated).
    ///
    /// SECURITY: labels are validated (CWE-20/117); only `event`/`kind`/`seq`/`time`/hashes are
    /// stored — never paths, prompts or secrets (CWE-532/200). `time` is caller-supplied so the
    /// record is deterministic and the caller owns the single clock read.
    pub fn append(&mut self, event: &str, kind: &str, time: u64) -> Result<AuditRecord, AuditError> {
        let record = next_record(&self.tip_hash, self.last_seq, time, event, kind)?;
        let line = serde_json::to_string(&record).map_err(|e| AuditError::Io(e.to_string()))? + "\n";
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| AuditError::Io(e.kind().to_string()))?;
        f.write_all(line.as_bytes()).map_err(|e| AuditError::Io(e.kind().to_string()))?;
        self.tip_hash = record.hash.clone();
        self.last_seq = Some(record.seq);
        Ok(record)
    }

    /// The hash of the most recent record (or the genesis value if empty). An external anchor of
    /// this value (e.g. in settings) lets a verifier also detect truncation of the tail.
    #[must_use]
    pub fn tip(&self) -> &str {
        &self.tip_hash
    }
}

/// Reads and parses every record line from a log file, bounded for safety (CWE-400).
pub(crate) fn read_records(path: impl AsRef<Path>) -> Result<Vec<AuditRecord>, AuditError> {
    let file = std::fs::File::open(path.as_ref()).map_err(|e| AuditError::Io(e.kind().to_string()))?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for (i, line) in reader.split(b'\n').enumerate() {
        if out.len() >= MAX_RECORDS {
            return Err(AuditError::Io("audit log exceeds record cap".into()));
        }
        let bytes = line.map_err(|e| AuditError::Io(e.kind().to_string()))?;
        if bytes.len() as u64 > MAX_LINE_BYTES {
            return Err(AuditError::Corrupt { line: i + 1 });
        }
        if bytes.is_empty() {
            continue; // tolerate a trailing newline / blank line
        }
        let rec: AuditRecord = serde_json::from_slice(&bytes).map_err(|_| AuditError::Corrupt { line: i + 1 })?;
        out.push(rec);
    }
    Ok(out)
}

/// Verifies an on-disk chain file end to end.
pub fn verify_file(path: impl AsRef<Path>) -> Result<VerifyReport, AuditError> {
    let records = read_records(path)?;
    verify_records(&records)
}

/// Verifies a slice of records forms an unbroken chain from genesis (pure; the heart of the
/// tamper-evidence, tested directly).
///
/// Checks, in order, for every record: `seq` is exactly its index (no gaps, no reorder); `prev`
/// equals the running tip (genesis for the first); and `hash` equals the recomputed hash of its
/// fields. The first failure stops verification and is reported as the count of records that *did*
/// verify, so a caller can see exactly how far the intact prefix extends.
pub fn verify_records(records: &[AuditRecord]) -> Result<VerifyReport, AuditError> {
    let mut expected_prev = genesis_prev();
    for (i, rec) in records.iter().enumerate() {
        if rec.seq != i as u64 {
            return Ok(VerifyReport { verified: i });
        }
        if rec.prev != expected_prev {
            return Ok(VerifyReport { verified: i });
        }
        let recomputed = record_hash(rec.seq, rec.time, &rec.event, &rec.kind, &rec.prev);
        if recomputed != rec.hash {
            return Ok(VerifyReport { verified: i });
        }
        expected_prev = rec.hash.clone();
    }
    Ok(VerifyReport { verified: records.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_765_000_000;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        std::env::temp_dir().join(format!("nxide_audit_{tag}_{}_{nanos}.jsonl", std::process::id()))
    }

    fn sample_chain() -> Vec<AuditRecord> {
        // Build a 3-record chain the way AuditChain would, purely.
        let r0 = next_record(&genesis_prev(), None, T0, EVENT_WORKSPACE, "opened").unwrap();
        let r1 = next_record(&r0.hash, Some(r0.seq), T0 + 1, EVENT_SCM, "committed").unwrap();
        let r2 = next_record(&r1.hash, Some(r1.seq), T0 + 2, EVENT_RUN, "started").unwrap();
        vec![r0, r1, r2]
    }

    #[test]
    fn empty_chain_verifies_as_zero() {
        assert_eq!(verify_records(&[]).unwrap(), VerifyReport { verified: 0 });
    }

    #[test]
    fn well_formed_chain_verifies_fully() {
        let c = sample_chain();
        assert_eq!(verify_records(&c).unwrap().verified, 3);
        // seq is 0,1,2 and each prev links to the one before.
        assert_eq!((c[0].seq, c[1].seq, c[2].seq), (0, 1, 2));
        assert_eq!(c[0].prev, genesis_prev());
        assert_eq!(c[1].prev, c[0].hash);
        assert_eq!(c[2].prev, c[1].hash);
    }

    #[test]
    fn tampering_a_field_breaks_the_chain_at_that_record() {
        let mut c = sample_chain();
        c[1].kind = "share_created".to_string(); // edit a past record without recomputing its hash
                                                 // Record 0 still verifies; the break is detected at index 1.
        assert_eq!(verify_records(&c).unwrap().verified, 1);
    }

    #[test]
    fn recomputing_hash_after_tamper_still_breaks_the_link() {
        // A forger who edits a field AND fixes that record's own hash still cannot relink: the next
        // record's `prev` no longer matches, so the chain breaks at the following record.
        let mut c = sample_chain();
        c[1].kind = "share_created".to_string();
        c[1].hash = record_hash(c[1].seq, c[1].time, &c[1].event, &c[1].kind, &c[1].prev);
        // record 1 now self-consistent, but record 2's prev still points at the OLD hash.
        assert_eq!(verify_records(&c).unwrap().verified, 2);
    }

    #[test]
    fn reordering_two_records_is_detected() {
        let mut c = sample_chain();
        c.swap(1, 2); // now seq goes 0,2,1 — seq mismatch at index 1
        assert_eq!(verify_records(&c).unwrap().verified, 1);
    }

    #[test]
    fn deleting_a_middle_record_is_detected() {
        let mut c = sample_chain();
        c.remove(1); // now [seq0, seq2] — seq mismatch at new index 1
        assert_eq!(verify_records(&c).unwrap().verified, 1);
    }

    #[test]
    fn invalid_labels_are_rejected() {
        assert!(next_record(&genesis_prev(), None, T0, "", "k").is_err());
        assert!(next_record(&genesis_prev(), None, T0, &"x".repeat(MAX_LABEL_LEN + 1), "k").is_err());
        assert!(next_record(&genesis_prev(), None, T0, "evt\nforged", "k").is_err());
        assert!(next_record(&genesis_prev(), None, T0, "evt", "k\0ind").is_err());
    }

    #[test]
    fn file_round_trip_appends_and_verifies() {
        let path = temp_path("rt");
        let _ = std::fs::remove_file(&path);
        {
            let mut chain = AuditChain::open(&path).unwrap();
            chain.append(EVENT_WORKSPACE, "opened", T0).unwrap();
            chain.append(EVENT_SCM, "committed", T0 + 1).unwrap();
            let tip = chain.append(EVENT_SETTINGS, "exported", T0 + 2).unwrap();
            assert_eq!(tip.seq, 2);
            assert_eq!(chain.tip(), tip.hash);
        }
        // Verify from disk, then reopen and continue the chain.
        assert_eq!(verify_file(&path).unwrap().verified, 3);
        {
            let mut chain = AuditChain::open(&path).unwrap();
            let r = chain.append(EVENT_RUN, "started", T0 + 3).unwrap();
            assert_eq!(r.seq, 3);
            assert_eq!(r.prev, verify_disk_last_hash(&path, 2));
        }
        assert_eq!(verify_file(&path).unwrap().verified, 4);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_refuses_to_append_onto_a_broken_file() {
        let path = temp_path("broken");
        let _ = std::fs::remove_file(&path);
        {
            let mut chain = AuditChain::open(&path).unwrap();
            chain.append(EVENT_WORKSPACE, "opened", T0).unwrap();
            chain.append(EVENT_SCM, "committed", T0 + 1).unwrap();
        }
        // Corrupt the first line on disk (edit a past event without fixing its hash).
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
        lines[0] = lines[0].replace("opened", "deleted");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        // verify_file reports the break at record 0, and open() REFUSES rather than appending onto
        // tampered history (fail-closed).
        assert_eq!(verify_file(&path).unwrap().verified, 0);
        assert!(matches!(AuditChain::open(&path), Err(AuditError::BrokenChain { verified: 0 })));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_refuses_when_only_the_tail_is_tampered() {
        // A chain whose early records verify but whose LAST record was edited must still be refused
        // (otherwise an attacker could continue from an untrusted tip). Guards the previous bug
        // where open() continued from records.last() whenever any prefix verified.
        let path = temp_path("tail");
        let _ = std::fs::remove_file(&path);
        {
            let mut chain = AuditChain::open(&path).unwrap();
            chain.append(EVENT_WORKSPACE, "opened", T0).unwrap();
            chain.append(EVENT_SCM, "committed", T0 + 1).unwrap();
        }
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
        lines[1] = lines[1].replace("committed", "reverted"); // tamper the tail, don't fix its hash
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert_eq!(verify_file(&path).unwrap().verified, 1); // record 0 intact, record 1 broken
        assert!(matches!(AuditChain::open(&path), Err(AuditError::BrokenChain { verified: 1 })));
        let _ = std::fs::remove_file(&path);
    }

    // Helper: read the hash of record `seq` straight from disk, for the round-trip assertion.
    fn verify_disk_last_hash(path: &std::path::Path, seq: u64) -> String {
        read_records(path).unwrap().into_iter().find(|r| r.seq == seq).unwrap().hash
    }
}
