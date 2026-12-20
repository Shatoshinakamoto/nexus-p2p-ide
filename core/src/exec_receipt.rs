//! exec_receipt.rs -- signed, tamper-evident archival of command/test executions (roadmap D04,
//! "Signed Execution Receipt Archival"; audit 2026-12-19 item #10, previously MISSING).
//!
//! Purpose and place in the project: the IDE runs project tests and single commands through
//! [`crate::runner`] (on the gateway sandbox). Before this module there was no durable, verifiable
//! record that a given command ran with a given outcome -- the activity log was prose only. This
//! module produces an append-only JSONL archive where every execution is (a) signed with an Ed25519
//! key so a third party can later prove which signer attested the record (non-repudiation), and
//! (b) hash-chained to the record before it so insertion, deletion or reordering is detectable.
//! It complements [`crate::audit_chain`] (which chains activity labels) by adding a cryptographic
//! signature over the full execution outcome.
//!
//! Inputs and trust boundaries:
//!   * The execution facts (argv, cwd, exit code, output) originate from the webview or from model
//!     output and are therefore untrusted: the command string is redacted and bounded before it is
//!     ever written, output is reduced to a SHA-256 digest (never stored verbatim), and all labels
//!     are length- and charset-checked.
//!   * The archive file and the key file live in the application data directory, never inside the
//!     open workspace, so project content can never overwrite or impersonate them.
//!   * An archive read back from disk is untrusted data: [`ReceiptArchive::open`] verifies every
//!     record end to end and fails closed rather than trusting a broken file.
//!
//! Security controls:
//!   * Non-repudiation (NIST IA-9, AU-10): each record is signed with Ed25519 (FIPS 186-5 /
//!     ed25519-dalek, the vetted curve25519-dalek 5 backend already used by discovery.rs). The
//!     signed pre-image is domain-separated and length-prefixed so no two field tuples share a
//!     pre-image (CWE-347, CWE-345, CWE-694).
//!   * Tamper evidence (NIST AU-9): records are SHA-256 hash-chained; [`verify_records`] returns the
//!     length of the intact prefix and any break stops verification. [`ReceiptArchive::open`]
//!     refuses to append onto a broken history, so a tampered record cannot be hidden by appending
//!     fresh self-consistent records.
//!   * No secrets at rest (CWE-532, CWE-200): command text is passed through
//!     [`crate::secret_redactor`] and bounded; stdout/stderr are stored only as digests.
//!   * Resource bounds (CWE-400): bounded line length and record count on read; the key and archive
//!     files are read with a byte cap via `take`.
//!   * Key file at rest: created atomically, never following a symlink (CWE-59), owner-only (0600 on
//!     Unix, NIST SC-12/SC-28). The private seed is 32 bytes from the OS CSPRNG (CWE-330).
//!   * Deterministic time: the wall-clock value is supplied by the caller (`now_unix`), so there is
//!     no hidden clock dependency or TOCTOU inside signing (CWE-367).
//!
//! Dependencies (all already core dependencies -- no new crate):
//!   * ed25519-dalek 3 -- signing and verification, same crate/version as discovery.rs.
//!   * sha2 -- SHA-256 for the chain and the output digests (FIPS 180-4).
//!   * base64 0.22 -- compact encoding of the signature, public key and key seed.
//!   * getrandom 0.2 -- OS CSPRNG for the signing-key seed.
//!   * serde / serde_json -- the JSONL record shape.
//!   * crate::secret_redactor -- strips secrets from the recorded command.

use crate::secret_redactor;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Domain tag mixed into every signed pre-image and every chain hash.
///
/// SECURITY: cross-protocol separation -- a signature or hash from this module can never be mistaken
/// for one from another NEXUS context (discovery adverts, audit chain, partition signatures).
const RECEIPT_DOMAIN: &str = "nexus-p2p-ide-exec-receipt-v1";

/// Schema string stored in each record and in the key file, so a format change is explicit.
const RECORD_SCHEMA: &str = "exec-receipt/1";
const KEY_SCHEMA: &str = "exec-receipt-key/1";

/// Longest command or cwd string kept in a record.
///
/// SECURITY (CWE-400): bounds a stored field. A real command summary is short; this is generous.
pub const MAX_COMMAND_LEN: usize = 4096;
pub const MAX_CWD_LEN: usize = 1024;

/// Read limits for [`verify_file`] and the key file.
///
/// SECURITY (CWE-400): a damaged or hostile file cannot exhaust memory. 64 KiB/line is far above any
/// real record; one million records is years of runs; the key file is tiny.
const MAX_LINE_BYTES: u64 = 64 << 10;
const MAX_RECORDS: usize = 1_000_000;
const MAX_KEY_FILE_BYTES: u64 = 4 << 10;

/// Errors from building or verifying receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    /// A label failed validation (empty, too long, or control characters).
    BadField(&'static str),
    /// A SHA-256 hex field was not 64 lowercase hex characters.
    BadDigest,
    /// The archive could not be parsed, or a line exceeded the byte cap.
    Malformed,
    /// The chain or a signature did not verify; `verified` records were intact before the break.
    Broken { verified: usize },
    /// The pinned signer id did not match the record's key.
    WrongSigner,
    /// A key or archive file operation failed, or a path was not a regular file.
    Io,
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SECURITY (CWE-209): messages are generic and carry no secret or path content.
        match self {
            ReceiptError::BadField(w) => write!(f, "invalid field: {w}"),
            ReceiptError::BadDigest => write!(f, "invalid digest"),
            ReceiptError::Malformed => write!(f, "malformed archive"),
            ReceiptError::Broken { verified } => write!(f, "broken chain after {verified} records"),
            ReceiptError::WrongSigner => write!(f, "unexpected signer"),
            ReceiptError::Io => write!(f, "io error"),
        }
    }
}

impl std::error::Error for ReceiptError {}

/// The facts of one execution, as they are recorded. Output is reduced to digests here, never kept
/// verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutcome {
    /// A short, redacted, bounded summary of the command that ran.
    pub command: String,
    /// The working directory, relative to the workspace root (`""` = root).
    pub cwd: String,
    /// Process exit code (or a synthetic code the runner assigns).
    pub exit_code: i32,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Lowercase hex SHA-256 of the captured stdout.
    pub stdout_sha256: String,
    /// Lowercase hex SHA-256 of the captured stderr.
    pub stderr_sha256: String,
}

impl ExecOutcome {
    /// Builds an outcome from raw execution parts, redacting and bounding the command and hashing
    /// the output streams.
    ///
    /// `argv` is the argument list that ran (argv[0] is the program). `cwd` is relative to the
    /// workspace root. `stdout`/`stderr` are the captured bytes; only their SHA-256 is kept.
    ///
    /// SECURITY: the joined command is passed through [`secret_redactor::redact`] so a token given
    /// as an argument is not archived in the clear (CWE-532), then control characters are removed
    /// and the length is capped (CWE-117, CWE-400). Output is never stored, only digested
    /// (CWE-200).
    pub fn from_parts(
        argv: &[String],
        cwd: &str,
        exit_code: i32,
        duration_ms: u64,
        stdout: &[u8],
        stderr: &[u8],
    ) -> ExecOutcome {
        let joined = argv.join(" ");
        let redacted = secret_redactor::redact(&joined).text;
        let command = clamp_label(&redacted, MAX_COMMAND_LEN);
        let cwd = clamp_label(cwd, MAX_CWD_LEN);
        ExecOutcome {
            command,
            cwd,
            exit_code,
            duration_ms,
            stdout_sha256: sha256_hex(stdout),
            stderr_sha256: sha256_hex(stderr),
        }
    }

    /// Validates the stored fields: non-empty command, bounded lengths, no control characters, and
    /// well-formed digests. Returns the kind of the first problem.
    fn validate(&self) -> Result<(), ReceiptError> {
        check_label(&self.command, MAX_COMMAND_LEN, "command")?;
        // cwd may be empty (the root), so only bound and charset-check it.
        if self.cwd.len() > MAX_CWD_LEN {
            return Err(ReceiptError::BadField("cwd"));
        }
        if self.cwd.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ReceiptError::BadField("cwd"));
        }
        if !is_sha256_hex(&self.stdout_sha256) || !is_sha256_hex(&self.stderr_sha256) {
            return Err(ReceiptError::BadDigest);
        }
        Ok(())
    }
}

/// One signed, chained record as it is written to the archive (one JSON object per line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRecord {
    /// Record schema marker.
    pub schema: String,
    /// 0-based position in the chain.
    pub seq: u64,
    /// Caller-supplied Unix time (seconds) when the record was made.
    pub time_unix: u64,
    /// The execution facts.
    pub outcome: ExecOutcome,
    /// Base64 of the 32-byte Ed25519 public key that signed this record.
    pub signer_pub: String,
    /// First 40 hex characters of SHA-256 of the public key -- a short, collision-resistant id.
    pub signer_id: String,
    /// Base64 of the 64-byte Ed25519 signature over the pre-image.
    pub sig: String,
    /// Chain hash of the previous record (genesis for `seq == 0`).
    pub prev_hash: String,
    /// This record's chain hash (binds the signature and the previous hash).
    pub record_hash: String,
}

/// An Ed25519 signing identity for execution receipts.
pub struct ReceiptSigner {
    key: SigningKey,
    signer_pub_b64: String,
    signer_id: String,
}

impl ReceiptSigner {
    /// Builds a signer from a 32-byte seed. Use [`ReceiptSigner::generate`] for a fresh random
    /// identity or [`ReceiptSigner::load_or_create`] to persist one.
    pub fn from_seed(seed: &[u8; 32]) -> ReceiptSigner {
        let key = SigningKey::from_bytes(seed);
        let pub_bytes = key.verifying_key().to_bytes();
        let signer_pub_b64 = B64.encode(pub_bytes);
        let signer_id = signer_id_of(&pub_bytes);
        ReceiptSigner { key, signer_pub_b64, signer_id }
    }

    /// Creates a fresh random signing identity using the OS CSPRNG.
    ///
    /// SECURITY: the seed comes from `getrandom` (CWE-330); returns [`ReceiptError::Io`] if the OS
    /// random source fails rather than falling back to a weak source.
    pub fn generate() -> Result<ReceiptSigner, ReceiptError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| ReceiptError::Io)?;
        Ok(ReceiptSigner::from_seed(&seed))
    }

    /// The short signer id (40 hex) that identifies this identity in records.
    pub fn signer_id(&self) -> &str {
        &self.signer_id
    }

    /// Signs the given pre-image, returning the base64 signature.
    fn sign_b64(&self, preimage: &[u8]) -> String {
        let sig: Signature = self.key.sign(preimage);
        B64.encode(sig.to_bytes())
    }

    /// Loads the signing key from `<data_dir>/exec-receipt-key.json`, creating it on first use.
    ///
    /// SECURITY: the file is read without following a symlink and with a byte cap (CWE-59, CWE-400);
    /// on creation it is written owner-only (0600 on Unix) and atomically via a temp file + rename
    /// so a concurrent reader never sees a half-written key (NIST SC-12). The seed is base64 of 32
    /// random bytes; a malformed or wrong-length seed is rejected rather than silently regenerated,
    /// so an existing identity is never lost by accident.
    pub fn load_or_create(data_dir: &Path) -> Result<ReceiptSigner, ReceiptError> {
        fs::create_dir_all(data_dir).map_err(|_| ReceiptError::Io)?;
        let path = data_dir.join("exec-receipt-key.json");
        match read_regular_capped(&path, MAX_KEY_FILE_BYTES) {
            Ok(Some(bytes)) => {
                let rec: KeyFile = serde_json::from_slice(&bytes).map_err(|_| ReceiptError::Malformed)?;
                if rec.schema != KEY_SCHEMA {
                    return Err(ReceiptError::Malformed);
                }
                let seed_vec = B64.decode(rec.seed_b64.as_bytes()).map_err(|_| ReceiptError::Malformed)?;
                let seed: [u8; 32] = seed_vec.as_slice().try_into().map_err(|_| ReceiptError::Malformed)?;
                Ok(ReceiptSigner::from_seed(&seed))
            }
            Ok(None) => {
                let mut seed = [0u8; 32];
                getrandom::getrandom(&mut seed).map_err(|_| ReceiptError::Io)?;
                let rec = KeyFile { schema: KEY_SCHEMA.to_string(), seed_b64: B64.encode(seed) };
                let bytes = serde_json::to_vec(&rec).map_err(|_| ReceiptError::Io)?;
                write_private_atomic(&path, &bytes)?;
                Ok(ReceiptSigner::from_seed(&seed))
            }
            Err(e) => Err(e),
        }
    }
}

/// On-disk shape of the key file.
#[derive(Serialize, Deserialize)]
struct KeyFile {
    schema: String,
    seed_b64: String,
}

/// An append-only archive of signed execution receipts backed by a JSONL file.
#[derive(Debug)]
pub struct ReceiptArchive {
    path: PathBuf,
    tip: String,
    next_seq: u64,
}

impl ReceiptArchive {
    /// Opens (or begins) the archive at `path`, verifying every existing record end to end.
    ///
    /// SECURITY: fails closed. If the file exists and any record's signature, internal consistency
    /// or chain link does not verify, this returns [`ReceiptError::Broken`] rather than appending
    /// onto tampered history, so a break cannot be masked by later well-formed records (NIST AU-9).
    pub fn open(path: &Path) -> Result<ReceiptArchive, ReceiptError> {
        match read_regular_capped(path, MAX_LINE_BYTES * (MAX_RECORDS as u64)) {
            Ok(Some(bytes)) => {
                let records = parse_records(&bytes)?;
                let verified = verify_records(&records);
                if verified != records.len() {
                    return Err(ReceiptError::Broken { verified });
                }
                let (tip, next_seq) = match records.last() {
                    Some(r) => (r.record_hash.clone(), r.seq + 1),
                    None => (genesis_hash(), 0),
                };
                Ok(ReceiptArchive { path: path.to_path_buf(), tip, next_seq })
            }
            Ok(None) => Ok(ReceiptArchive { path: path.to_path_buf(), tip: genesis_hash(), next_seq: 0 }),
            Err(e) => Err(e),
        }
    }

    /// The current chain tip (the last record's hash, or the genesis hash when empty). An external
    /// log or display can anchor to this to prove no record is later removed.
    pub fn tip(&self) -> &str {
        &self.tip
    }

    /// The sequence number the next appended record will take.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Builds, signs and appends a record for `outcome`, chained to the current tip.
    ///
    /// `now_unix` is caller-supplied so signing is deterministic and clock handling stays with the
    /// caller. Returns the record that was written.
    ///
    /// SECURITY: the outcome is validated before anything is signed or written (CWE-20); the line is
    /// appended (never rewriting earlier records) and flushed to disk.
    pub fn append(
        &mut self,
        signer: &ReceiptSigner,
        outcome: &ExecOutcome,
        now_unix: u64,
    ) -> Result<ReceiptRecord, ReceiptError> {
        outcome.validate()?;
        let seq = self.next_seq;
        let prev_hash = self.tip.clone();
        let preimage = signing_preimage(seq, now_unix, outcome, &self.tip);
        let sig = signer.sign_b64(&preimage);
        let record_hash = chain_hash(&sig, &prev_hash);
        let record = ReceiptRecord {
            schema: RECORD_SCHEMA.to_string(),
            seq,
            time_unix: now_unix,
            outcome: outcome.clone(),
            signer_pub: signer.signer_pub_b64.clone(),
            signer_id: signer.signer_id.clone(),
            sig,
            prev_hash,
            record_hash: record_hash.clone(),
        };
        let mut line = serde_json::to_vec(&record).map_err(|_| ReceiptError::Io)?;
        line.push(b'\n');
        let mut f = fs::OpenOptions::new().create(true).append(true).open(&self.path).map_err(|_| ReceiptError::Io)?;
        f.write_all(&line).map_err(|_| ReceiptError::Io)?;
        f.sync_all().map_err(|_| ReceiptError::Io)?;
        self.tip = record_hash;
        self.next_seq += 1;
        Ok(record)
    }
}

/// Verifies a slice of records as a chain and returns the length of the intact prefix.
///
/// A record is intact when: its schema and fields validate; `signer_id` matches its own public key;
/// the Ed25519 signature verifies over the pre-image rebuilt from its fields and `prev_hash`; its
/// `prev_hash` equals the previous record's `record_hash` (genesis for the first); its `seq` is the
/// expected position; and its `record_hash` equals `chain_hash(sig, prev_hash)`. The first failure
/// stops verification (NIST AU-9, CWE-345, CWE-347).
pub fn verify_records(records: &[ReceiptRecord]) -> usize {
    let mut prev = genesis_hash();
    for (i, r) in records.iter().enumerate() {
        if r.schema != RECORD_SCHEMA || r.seq != i as u64 || r.prev_hash != prev {
            return i;
        }
        if r.outcome.validate().is_err() {
            return i;
        }
        if !is_signer_id(&r.signer_id) || !is_sha256_hex(&r.prev_hash) {
            return i;
        }
        // The signer id must be derived from the key carried in the record (CWE-345).
        let Some(pub_bytes) = decode_pub(&r.signer_pub) else { return i };
        if signer_id_of(&pub_bytes) != r.signer_id {
            return i;
        }
        let Some(vk) = VerifyingKey::from_bytes(&pub_bytes).ok() else { return i };
        let Some(sig) = decode_sig(&r.sig) else { return i };
        let preimage = signing_preimage(r.seq, r.time_unix, &r.outcome, &r.prev_hash);
        if vk.verify(&preimage, &sig).is_err() {
            return i;
        }
        if chain_hash(&r.sig, &r.prev_hash) != r.record_hash {
            return i;
        }
        prev = r.record_hash.clone();
    }
    records.len()
}

/// Reads and fully verifies an archive file, returning its records.
///
/// SECURITY: fails closed -- any malformed line or broken link returns an error with the intact
/// count rather than a partial, trust-implying list (NIST AU-9).
pub fn verify_file(path: &Path) -> Result<Vec<ReceiptRecord>, ReceiptError> {
    let bytes = match read_regular_capped(path, MAX_LINE_BYTES * (MAX_RECORDS as u64))? {
        Some(b) => b,
        None => return Ok(Vec::new()),
    };
    let records = parse_records(&bytes)?;
    let verified = verify_records(&records);
    if verified != records.len() {
        return Err(ReceiptError::Broken { verified });
    }
    Ok(records)
}

/// Verifies a file and additionally pins the signer: every record must be signed by `expected_id`.
///
/// Use this to prove that an archive was produced only by a known identity (non-repudiation against
/// one signer, NIST IA-9). Returns [`ReceiptError::WrongSigner`] on the first record signed by
/// another key.
pub fn verify_file_signed_by(path: &Path, expected_id: &str) -> Result<Vec<ReceiptRecord>, ReceiptError> {
    let records = verify_file(path)?;
    for r in &records {
        if r.signer_id != expected_id {
            return Err(ReceiptError::WrongSigner);
        }
    }
    Ok(records)
}

// --- internal helpers ---

/// Parses JSONL bytes into records, enforcing the per-line and record-count caps.
fn parse_records(bytes: &[u8]) -> Result<Vec<ReceiptRecord>, ReceiptError> {
    let mut out = Vec::new();
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if line.len() as u64 > MAX_LINE_BYTES {
            return Err(ReceiptError::Malformed);
        }
        if out.len() >= MAX_RECORDS {
            return Err(ReceiptError::Malformed);
        }
        let rec: ReceiptRecord = serde_json::from_slice(line).map_err(|_| ReceiptError::Malformed)?;
        out.push(rec);
    }
    Ok(out)
}

/// The signed pre-image: domain tag, then every field length-prefixed so field boundaries are
/// unambiguous (CWE-694). `prev_hash` is included so the signature itself binds chain order.
fn signing_preimage(seq: u64, time_unix: u64, o: &ExecOutcome, prev_hash: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(256);
    m.extend_from_slice(RECEIPT_DOMAIN.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(&seq.to_le_bytes());
    m.extend_from_slice(&time_unix.to_le_bytes());
    m.extend_from_slice(&o.exit_code.to_le_bytes());
    m.extend_from_slice(&o.duration_ms.to_le_bytes());
    for field in [
        o.command.as_bytes(),
        o.cwd.as_bytes(),
        o.stdout_sha256.as_bytes(),
        o.stderr_sha256.as_bytes(),
        prev_hash.as_bytes(),
    ] {
        m.extend_from_slice(&(field.len() as u64).to_le_bytes());
        m.extend_from_slice(field);
    }
    m
}

/// The chain hash binding a record's signature to the previous hash (NIST AU-9, FIPS 180-4).
fn chain_hash(sig_b64: &str, prev_hash: &str) -> String {
    let mut h = Sha256::new();
    h.update(RECEIPT_DOMAIN.as_bytes());
    h.update(b"\n");
    h.update((sig_b64.len() as u64).to_le_bytes());
    h.update(sig_b64.as_bytes());
    h.update(prev_hash.as_bytes());
    format!("{:x}", h.finalize())
}

/// The genesis hash used as the previous hash of the first record.
fn genesis_hash() -> String {
    let mut h = Sha256::new();
    h.update(RECEIPT_DOMAIN.as_bytes());
    format!("{:x}", h.finalize())
}

/// First 40 hex characters of SHA-256 of a public key -- the short signer id (same construction as
/// a discovery gateway id).
fn signer_id_of(pub_bytes: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(pub_bytes);
    let full = format!("{:x}", h.finalize());
    full[..40].to_string()
}

/// Lowercase-hex SHA-256 of bytes.
fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

/// Removes control characters (keeping the text printable and single-line) and caps the length to a
/// character boundary. Used only for stored labels, never for anything executed.
fn clamp_label(s: &str, max: usize) -> String {
    let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
    if cleaned.len() <= max {
        return cleaned;
    }
    let mut end = max;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_string()
}

/// Validates a required label: non-empty, bounded, no control characters.
fn check_label(s: &str, max: usize, which: &'static str) -> Result<(), ReceiptError> {
    if s.is_empty() || s.len() > max {
        return Err(ReceiptError::BadField(which));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ReceiptError::BadField(which));
    }
    Ok(())
}

/// True for exactly 64 lowercase hex characters.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True for exactly 40 lowercase hex characters (a signer id).
fn is_signer_id(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decodes a base64 32-byte public key, or `None` on any irregularity.
fn decode_pub(b64: &str) -> Option<[u8; 32]> {
    let v = B64.decode(b64.as_bytes()).ok()?;
    v.as_slice().try_into().ok()
}

/// Decodes a base64 64-byte signature, or `None` on any irregularity.
fn decode_sig(b64: &str) -> Option<Signature> {
    let v = B64.decode(b64.as_bytes()).ok()?;
    let bytes: [u8; 64] = v.as_slice().try_into().ok()?;
    Some(Signature::from_bytes(&bytes))
}

/// Reads a regular file with a byte cap, refusing to follow a symlink. Returns `Ok(None)` when the
/// file does not exist.
///
/// SECURITY: `symlink_metadata` + an is-regular check prevents reading through a planted symlink
/// (CWE-59); `take(cap + 1)` bounds memory and lets an over-cap file be rejected (CWE-400).
fn read_regular_capped(path: &Path, cap: u64) -> Result<Option<Vec<u8>>, ReceiptError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => return Err(ReceiptError::Io),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ReceiptError::Io),
    }
    let f = fs::File::open(path).map_err(|_| ReceiptError::Io)?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf).map_err(|_| ReceiptError::Io)?;
    if buf.len() as u64 > cap {
        return Err(ReceiptError::Malformed);
    }
    Ok(Some(buf))
}

/// Writes bytes to `path` atomically and owner-only, never following a symlink at the final name.
///
/// SECURITY: writes a sibling temp file with `create_new` (so an existing symlink cannot be written
/// through, CWE-59), sets 0600 before rename on Unix (CWE-276, NIST SC-12), then renames into place.
fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), ReceiptError> {
    let tmp = path.with_extension("tmp");
    let res = (|| {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|_| ReceiptError::Io)?;
        f.write_all(bytes).map_err(|_| ReceiptError::Io)?;
        f.sync_all().map_err(|_| ReceiptError::Io)?;
        drop(f);
        fs::rename(&tmp, path).map_err(|_| ReceiptError::Io)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP: AtomicU64 = AtomicU64::new(0);

    fn tmp_dir() -> PathBuf {
        let n = TMP.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nexus-receipt-test-{}-{}", std::process::id(), n));
        let _ = fs::create_dir_all(&p);
        p
    }

    fn signer() -> ReceiptSigner {
        ReceiptSigner::from_seed(&[7u8; 32])
    }

    fn outcome(cmd: &[&str]) -> ExecOutcome {
        let argv: Vec<String> = cmd.iter().map(|s| s.to_string()).collect();
        ExecOutcome::from_parts(&argv, "sub/dir", 0, 42, b"out", b"err")
    }

    #[test]
    fn empty_archive_tip_is_genesis_and_verifies() {
        let dir = tmp_dir();
        let a = ReceiptArchive::open(&dir.join("r.jsonl")).unwrap();
        assert_eq!(a.tip(), genesis_hash());
        assert_eq!(a.next_seq(), 0);
    }

    #[test]
    fn append_then_reopen_verifies_and_chains() {
        let dir = tmp_dir();
        let path = dir.join("r.jsonl");
        let s = signer();
        {
            let mut a = ReceiptArchive::open(&path).unwrap();
            a.append(&s, &outcome(&["cargo", "test"]), 1000).unwrap();
            a.append(&s, &outcome(&["ls", "-la"]), 1001).unwrap();
            assert_eq!(a.next_seq(), 2);
        }
        // Reopen: full end-to-end verification must pass and the tip must match.
        let a2 = ReceiptArchive::open(&path).unwrap();
        assert_eq!(a2.next_seq(), 2);
        let records = verify_file(&path).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].seq, 0);
        assert_eq!(records[1].prev_hash, records[0].record_hash);
        assert_eq!(a2.tip(), records[1].record_hash);
        // Every record is signed by our identity.
        verify_file_signed_by(&path, s.signer_id()).unwrap();
    }

    #[test]
    fn signature_verifies_under_the_recorded_key() {
        let dir = tmp_dir();
        let path = dir.join("r.jsonl");
        let s = signer();
        let mut a = ReceiptArchive::open(&path).unwrap();
        let rec = a.append(&s, &outcome(&["cargo", "build"]), 5).unwrap();
        let pub_bytes = decode_pub(&rec.signer_pub).unwrap();
        let vk = VerifyingKey::from_bytes(&pub_bytes).unwrap();
        let sig = decode_sig(&rec.sig).unwrap();
        let pre = signing_preimage(rec.seq, rec.time_unix, &rec.outcome, &rec.prev_hash);
        assert!(vk.verify(&pre, &sig).is_ok());
        assert_eq!(rec.signer_id, s.signer_id());
    }

    #[test]
    fn tampering_with_an_outcome_breaks_verification() {
        let dir = tmp_dir();
        let path = dir.join("r.jsonl");
        let s = signer();
        {
            let mut a = ReceiptArchive::open(&path).unwrap();
            a.append(&s, &outcome(&["cargo", "test"]), 1).unwrap();
            a.append(&s, &outcome(&["cargo", "fmt"]), 2).unwrap();
        }
        // Flip the exit code of record 0 in the file; its signature no longer matches.
        let mut records = verify_file(&path).unwrap();
        records[0].outcome.exit_code = 1;
        rewrite(&path, &records);
        match ReceiptArchive::open(&path) {
            Err(ReceiptError::Broken { verified }) => assert_eq!(verified, 0),
            other => panic!("expected Broken, got {other:?}"),
        }
        assert!(matches!(verify_file(&path), Err(ReceiptError::Broken { verified: 0 })));
    }

    #[test]
    fn deleting_a_middle_record_breaks_the_chain() {
        let dir = tmp_dir();
        let path = dir.join("r.jsonl");
        let s = signer();
        {
            let mut a = ReceiptArchive::open(&path).unwrap();
            for i in 0..3 {
                a.append(&s, &outcome(&["step", "x"]), 100 + i).unwrap();
            }
        }
        let mut records = verify_file(&path).unwrap();
        records.remove(1); // drop the middle record
        rewrite(&path, &records);
        // Record 0 is still intact; the former record 2 now sits at index 1 with a wrong seq/prev.
        assert!(matches!(verify_file(&path), Err(ReceiptError::Broken { verified: 1 })));
    }

    #[test]
    fn reordering_records_breaks_the_chain() {
        let dir = tmp_dir();
        let path = dir.join("r.jsonl");
        let s = signer();
        {
            let mut a = ReceiptArchive::open(&path).unwrap();
            a.append(&s, &outcome(&["a"]), 1).unwrap();
            a.append(&s, &outcome(&["b"]), 2).unwrap();
        }
        let mut records = verify_file(&path).unwrap();
        records.swap(0, 1);
        rewrite(&path, &records);
        assert!(matches!(verify_file(&path), Err(ReceiptError::Broken { verified: 0 })));
    }

    #[test]
    fn a_record_signed_by_another_key_is_rejected_when_pinned() {
        let dir = tmp_dir();
        let path = dir.join("r.jsonl");
        let s1 = ReceiptSigner::from_seed(&[1u8; 32]);
        let s2 = ReceiptSigner::from_seed(&[2u8; 32]);
        {
            let mut a = ReceiptArchive::open(&path).unwrap();
            a.append(&s1, &outcome(&["a"]), 1).unwrap();
            a.append(&s2, &outcome(&["b"]), 2).unwrap(); // different signer, valid chain
        }
        // The chain itself verifies (each record self-consistent)...
        assert_eq!(verify_file(&path).unwrap().len(), 2);
        // ...but pinning to s1 rejects the record s2 signed.
        assert!(matches!(verify_file_signed_by(&path, s1.signer_id()), Err(ReceiptError::WrongSigner)));
    }

    #[test]
    fn forged_signer_id_not_matching_the_key_is_rejected() {
        // A record whose signer_id does not derive from its own public key must fail (CWE-345).
        let s = signer();
        let o = outcome(&["x"]);
        let pre = signing_preimage(0, 1, &o, &genesis_hash());
        let sig = s.sign_b64(&pre);
        let bad = ReceiptRecord {
            schema: RECORD_SCHEMA.to_string(),
            seq: 0,
            time_unix: 1,
            outcome: o,
            signer_pub: s.signer_pub_b64.clone(),
            signer_id: "0".repeat(40), // wrong id
            sig: sig.clone(),
            prev_hash: genesis_hash(),
            record_hash: chain_hash(&sig, &genesis_hash()),
        };
        assert_eq!(verify_records(&[bad]), 0);
    }

    #[test]
    fn command_secrets_are_redacted_and_control_chars_stripped() {
        let argv = vec![
            "deploy".to_string(),
            "--token=ghp_0123456789abcdefghijABCDEFGHIJ012345".to_string(),
            "line\nbreak\u{7}".to_string(),
        ];
        let o = ExecOutcome::from_parts(&argv, "", 0, 1, b"", b"");
        assert!(!o.command.contains("ghp_0123456789abcdefghij"), "token must be redacted");
        assert!(o.command.contains("[REDACTED"));
        assert!(!o.command.contains('\n') && !o.command.contains('\u{7}'), "control chars removed");
    }

    #[test]
    fn output_is_stored_only_as_a_digest() {
        let o = ExecOutcome::from_parts(&["echo".to_string()], "", 0, 1, b"secret-output", b"");
        assert_eq!(o.stdout_sha256, sha256_hex(b"secret-output"));
        assert!(is_sha256_hex(&o.stdout_sha256) && is_sha256_hex(&o.stderr_sha256));
    }

    #[test]
    fn invalid_outcome_is_rejected_before_append() {
        let dir = tmp_dir();
        let mut a = ReceiptArchive::open(&dir.join("r.jsonl")).unwrap();
        let s = signer();
        let mut o = outcome(&["x"]);
        o.command = String::new(); // empty command is invalid
        assert!(matches!(a.append(&s, &o, 1), Err(ReceiptError::BadField("command"))));
        let mut o2 = outcome(&["x"]);
        o2.stdout_sha256 = "NOTHEX".to_string();
        assert!(matches!(a.append(&s, &o2, 1), Err(ReceiptError::BadDigest)));
    }

    #[test]
    fn key_file_is_persisted_and_reused() {
        let dir = tmp_dir();
        let s1 = ReceiptSigner::load_or_create(&dir).unwrap();
        let id1 = s1.signer_id().to_string();
        let s2 = ReceiptSigner::load_or_create(&dir).unwrap();
        assert_eq!(id1, s2.signer_id(), "second load must reuse the same identity");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(dir.join("exec-receipt-key.json")).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600, "key file must be owner-only");
        }
    }

    #[test]
    fn symlinked_key_path_is_refused() {
        // A symlink in place of the key file must not be read through (CWE-59).
        #[cfg(unix)]
        {
            let dir = tmp_dir();
            let target = dir.join("real.json");
            fs::write(&target, b"{}").unwrap();
            let link = dir.join("exec-receipt-key.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(matches!(ReceiptSigner::load_or_create(&dir), Err(ReceiptError::Io)));
        }
    }

    #[test]
    fn oversized_or_malformed_lines_are_rejected() {
        let dir = tmp_dir();
        let path = dir.join("r.jsonl");
        fs::write(&path, b"{not json}\n").unwrap();
        assert!(matches!(verify_file(&path), Err(ReceiptError::Malformed)));
    }

    /// Rewrites the archive from a record list (test-only, to simulate tampering).
    fn rewrite(path: &Path, records: &[ReceiptRecord]) {
        let mut out = Vec::new();
        for r in records {
            out.extend_from_slice(&serde_json::to_vec(r).unwrap());
            out.push(b'\n');
        }
        fs::write(path, out).unwrap();
    }
}
