//! `sneakernet_and_leaderboard.rs` --
//!   - `NXH-ENT-04`: monotonic `.nxbundle` revocation tombstone gate refusing
//!     offline resurrection (both by bundle id and by SHA-256 digest) and
//!     wiping cached payload state across offline reboot snapshots.
//!   - `NXH-OSS-08`: cold/warm benchmark row & paired-diff validator reporting
//!     `p50`/`p95`/`p99`, peak RSS, honest 4-bucket KV sum (`HKV/issues/1`),
//!     `points/GiB`, 95% paired CI, and formula-injection-safe `INDEX.csv` rows.
//!
//! Security controls:
//! - Constant-time SHA-256 digest comparison (`CWE-208`).
//! - Checked `u64`/`u128` byte sums (`CWE-190`) and finite-float checks (`CWE-20`).
//! - Bounded tombstone/cache/sample/snapshot limits (`CWE-400`).
//! - CSV formula-injection refusal (`CWE-1236`) on exported string fields.
//! - Zero network calls and zero filesystem mutations.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Schema identifier for serialized `.nxbundle` revocation gate snapshots.
pub const REVOCATION_GATE_SCHEMA: &str = "nexus.nxbundle.revocation_gate.v1";
/// Maximum tombstones retained in one revocation gate (`CWE-400`).
pub const MAX_TOMBSTONES: usize = 16_384;
/// Maximum cached bundles tracked in one revocation gate (`CWE-400`).
pub const MAX_CACHED_BUNDLES: usize = 4_096;
/// Maximum accepted serialized snapshot JSON size (`CWE-400`).
pub const MAX_SNAPSHOT_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted bundle id length.
pub const MAX_BUNDLE_ID_LEN: usize = 128;

/// Schema identifier for standardized cold/warm benchmark archive rows.
pub const BENCHMARK_ROW_SCHEMA: &str = "nexus.benchmark_row.v1";
/// Bytes in one binary gibibyte (`2^30`).
pub const BYTES_PER_GIB: f64 = 1_073_741_824.0;
/// Maximum paired latency samples accepted for CI comparison (`CWE-400`).
pub const MAX_PAIRED_SAMPLES: usize = 10_000;
/// Acceptable floating-point drift tolerance for `points_per_gib` validation.
const POINTS_PER_GIB_TOL: f64 = 1e-3;

fn is_valid_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !s.contains("..")
}

fn is_valid_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if !is_valid_hex_len(s, 64) {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Deterministic error codes for `.nxbundle` revocation tombstone operations (`NXH-ENT-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationError {
    InvalidBundleId,
    InvalidSha256,
    InvalidReason,
    RevocationEpochRegression,
    TombstoneRemovalForbidden,
    BundleRevoked,
    BundleDigestMismatch,
    CapacityExceeded,
    SnapshotTooLarge,
    InvalidSnapshotJson,
    SnapshotSchemaMismatch,
}

/// One monotonic `.nxbundle` revocation tombstone entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationTombstone {
    pub bundle_id: String,
    pub bundle_sha256: String,
    pub revoked_epoch: u64,
    pub reason: String,
}

/// Cached `.nxbundle` entry whose payload is zeroed and marked wiped upon revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedBundleEntry {
    pub bundle_id: String,
    pub bundle_sha256: String,
    pub cached_size_bytes: u64,
    pub payload: Option<Vec<u8>>,
    pub wiped: bool,
    pub wiped_epoch: Option<u64>,
}

/// Offline-reboot-safe monotonic `.nxbundle` revocation tombstone gate (`NXH-ENT-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationGate {
    pub schema: String,
    pub monotonic_epoch: u64,
    pub tombstones: BTreeMap<String, RevocationTombstone>,
    pub cache: BTreeMap<String, CachedBundleEntry>,
    pub total_wiped_entries: u64,
}

impl Default for RevocationGate {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationGate {
    /// Creates an empty revocation gate at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema: REVOCATION_GATE_SCHEMA.to_string(),
            monotonic_epoch: 0,
            tombstones: BTreeMap::new(),
            cache: BTreeMap::new(),
            total_wiped_entries: 0,
        }
    }

    fn validate_tombstone(entry: &RevocationTombstone) -> Result<(), RevocationError> {
        if !is_valid_id(&entry.bundle_id, MAX_BUNDLE_ID_LEN) {
            return Err(RevocationError::InvalidBundleId);
        }
        if !is_valid_hex_len(&entry.bundle_sha256, 64) {
            return Err(RevocationError::InvalidSha256);
        }
        if entry.reason.trim().is_empty() || entry.reason.len() > 256 || entry.reason.chars().any(char::is_control) {
            return Err(RevocationError::InvalidReason);
        }
        Ok(())
    }

    fn is_digest_revoked(&self, digest: &[u8; 32]) -> bool {
        let mut matched = false;
        for ts in self.tombstones.values() {
            if let Some(revoked) = decode_hex_32(&ts.bundle_sha256) {
                matched |= constant_time_eq_32(digest, &revoked);
            }
        }
        matched
    }

    fn wipe_matching_cache(&mut self, epoch: u64) -> usize {
        let mut wiped_now = 0usize;
        let revoked_ids: Vec<String> = self.tombstones.keys().cloned().collect();
        let revoked_digests: Vec<[u8; 32]> =
            self.tombstones.values().filter_map(|ts| decode_hex_32(&ts.bundle_sha256)).collect();

        for (id, entry) in &mut self.cache {
            let id_hit = revoked_ids.iter().any(|r| r == id);
            let digest_hit = decode_hex_32(&entry.bundle_sha256)
                .map(|d| revoked_digests.iter().any(|r| constant_time_eq_32(&d, r)))
                .unwrap_or(true);
            if (id_hit || digest_hit) && (!entry.wiped || entry.payload.is_some() || entry.cached_size_bytes > 0) {
                if let Some(buf) = entry.payload.as_mut() {
                    buf.fill(0);
                }
                entry.payload = None;
                entry.cached_size_bytes = 0;
                entry.wiped = true;
                entry.wiped_epoch = Some(epoch);
                wiped_now += 1;
                self.total_wiped_entries = self.total_wiped_entries.saturating_add(1);
            }
        }
        wiped_now
    }

    /// Applies a monotonic revocation list update.
    ///
    /// Refuses epoch regression (`new_epoch < self.monotonic_epoch`) and refuses dropping
    /// any previously recorded tombstone when `require_superset` is true.
    pub fn apply_revocation_list(
        &mut self,
        new_epoch: u64,
        entries: &[RevocationTombstone],
        require_superset: bool,
    ) -> Result<usize, RevocationError> {
        if new_epoch < self.monotonic_epoch {
            return Err(RevocationError::RevocationEpochRegression);
        }
        for entry in entries {
            Self::validate_tombstone(entry)?;
            if entry.revoked_epoch > new_epoch {
                return Err(RevocationError::RevocationEpochRegression);
            }
        }
        if require_superset {
            for existing_id in self.tombstones.keys() {
                if !entries.iter().any(|e| &e.bundle_id == existing_id) {
                    return Err(RevocationError::TombstoneRemovalForbidden);
                }
            }
        }
        let mut additions = 0usize;
        for entry in entries {
            if !self.tombstones.contains_key(&entry.bundle_id) {
                additions += 1;
            }
        }
        if self.tombstones.len().saturating_add(additions) > MAX_TOMBSTONES {
            return Err(RevocationError::CapacityExceeded);
        }
        for entry in entries {
            self.tombstones.entry(entry.bundle_id.clone()).or_insert_with(|| entry.clone());
        }
        self.monotonic_epoch = new_epoch;
        Ok(self.wipe_matching_cache(new_epoch))
    }

    /// Checks whether a bundle id or SHA-256 digest is currently tombstoned.
    #[must_use]
    pub fn is_revoked(&self, bundle_id: &str, bundle_sha256: &str) -> bool {
        if self.tombstones.contains_key(bundle_id) {
            return true;
        }
        let Some(digest) = decode_hex_32(bundle_sha256) else {
            return true;
        };
        self.is_digest_revoked(&digest)
    }

    /// Mounts or admits a `.nxbundle` payload after verifying its digest and tombstone status.
    ///
    /// Refuses revoked bundles (including renamed copies matching a revoked SHA-256 digest)
    /// and ensures any previously cached entry for the bundle stays wiped.
    pub fn mount_or_admit(
        &mut self,
        bundle_id: &str,
        expected_sha256: &str,
        payload: Vec<u8>,
    ) -> Result<(), RevocationError> {
        if !is_valid_id(bundle_id, MAX_BUNDLE_ID_LEN) {
            return Err(RevocationError::InvalidBundleId);
        }
        let expected_bytes = decode_hex_32(expected_sha256).ok_or(RevocationError::InvalidSha256)?;
        let actual_hex = sha256_hex(&payload);
        let actual_bytes = decode_hex_32(&actual_hex).ok_or(RevocationError::InvalidSha256)?;
        if !constant_time_eq_32(&actual_bytes, &expected_bytes) {
            return Err(RevocationError::BundleDigestMismatch);
        }
        if self.tombstones.contains_key(bundle_id) || self.is_digest_revoked(&actual_bytes) {
            self.wipe_matching_cache(self.monotonic_epoch);
            return Err(RevocationError::BundleRevoked);
        }
        if !self.cache.contains_key(bundle_id) && self.cache.len() >= MAX_CACHED_BUNDLES {
            return Err(RevocationError::CapacityExceeded);
        }
        let size = payload.len() as u64;
        self.cache.insert(
            bundle_id.to_string(),
            CachedBundleEntry {
                bundle_id: bundle_id.to_string(),
                bundle_sha256: actual_hex,
                cached_size_bytes: size,
                payload: Some(payload),
                wiped: false,
                wiped_epoch: None,
            },
        );
        Ok(())
    }

    /// Returns whether the cached state for `bundle_id` has been wiped (`None` if never cached).
    #[must_use]
    pub fn is_cached_wiped(&self, bundle_id: &str) -> Option<bool> {
        self.cache.get(bundle_id).map(|e| e.wiped && e.payload.is_none() && e.cached_size_bytes == 0)
    }

    /// Serializes the gate state for offline reboot persistence.
    pub fn to_snapshot_json(&self) -> Result<String, RevocationError> {
        let raw = serde_json::to_string(self).map_err(|_| RevocationError::InvalidSnapshotJson)?;
        if raw.len() > MAX_SNAPSHOT_JSON_BYTES {
            return Err(RevocationError::SnapshotTooLarge);
        }
        Ok(raw)
    }

    /// Restores gate state after an offline reboot, refusing epoch rollback below `min_epoch`
    /// and wiping any cached bundle matching a tombstone on mount.
    pub fn restore_from_snapshot_json(raw: &str, min_epoch: u64) -> Result<Self, RevocationError> {
        if raw.len() > MAX_SNAPSHOT_JSON_BYTES {
            return Err(RevocationError::SnapshotTooLarge);
        }
        let mut gate: Self = serde_json::from_str(raw).map_err(|_| RevocationError::InvalidSnapshotJson)?;
        if gate.schema != REVOCATION_GATE_SCHEMA {
            return Err(RevocationError::SnapshotSchemaMismatch);
        }
        if gate.monotonic_epoch < min_epoch {
            return Err(RevocationError::RevocationEpochRegression);
        }
        if gate.tombstones.len() > MAX_TOMBSTONES || gate.cache.len() > MAX_CACHED_BUNDLES {
            return Err(RevocationError::CapacityExceeded);
        }
        for ts in gate.tombstones.values() {
            Self::validate_tombstone(ts)?;
            if ts.revoked_epoch > gate.monotonic_epoch {
                return Err(RevocationError::RevocationEpochRegression);
            }
        }
        gate.wipe_matching_cache(gate.monotonic_epoch);
        Ok(gate)
    }
}

/// Honest 4-bucket KV memory accounting (`ashhart/HKV/issues/1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvFourBuckets {
    pub weights_bytes: u64,
    pub ssm_bytes: u64,
    pub hot_kv_bytes: u64,
    pub cold_ssd_bytes: u64,
}

impl KvFourBuckets {
    /// Checks honesty and overflow invariants, returning the exact sum of all 4 buckets.
    pub fn validated_total_bytes(&self) -> Result<u64, BenchmarkError> {
        if self.weights_bytes == 0 {
            return Err(BenchmarkError::ZeroWeights);
        }
        if self.cold_ssd_bytes > 0 && self.hot_kv_bytes == 0 {
            return Err(BenchmarkError::MissingHotKvForColdSsd);
        }
        self.weights_bytes
            .checked_add(self.ssm_bytes)
            .and_then(|v| v.checked_add(self.hot_kv_bytes))
            .and_then(|v| v.checked_add(self.cold_ssd_bytes))
            .ok_or(BenchmarkError::ByteOverflow)
    }
}

/// Latency distribution quantiles in milliseconds (`p50 <= p95 <= p99`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatencyQuantilesMs {
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

impl LatencyQuantilesMs {
    pub fn validate(&self) -> Result<(), BenchmarkError> {
        for v in [self.p50_ms, self.p95_ms, self.p99_ms] {
            if !v.is_finite() {
                return Err(BenchmarkError::NonFiniteMetric);
            }
            if v < 0.0 {
                return Err(BenchmarkError::NegativeMetric);
            }
        }
        if self.p50_ms > self.p95_ms || self.p95_ms > self.p99_ms {
            return Err(BenchmarkError::QuantileOrderViolation);
        }
        Ok(())
    }
}

/// Standardized cold/warm benchmark row compatible with `HistoryTest/benchmarks/INDEX.csv`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkRow {
    pub schema: String,
    pub repo: String,
    pub commit_sha: String,
    pub hardware_id: String,
    pub contamination_audit_sha256: String,
    pub cold: LatencyQuantilesMs,
    pub warm: LatencyQuantilesMs,
    pub peak_rss_bytes: u64,
    pub kv_buckets: KvFourBuckets,
    pub score_points: f64,
    pub points_per_gib: f64,
}

/// Validation errors for benchmark rows and paired comparisons (`NXH-OSS-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkError {
    InvalidSchema,
    EmptyField,
    UnsafeCsvField,
    InvalidCommitSha,
    InvalidSha256,
    NonFiniteMetric,
    NegativeMetric,
    QuantileOrderViolation,
    ZeroWeights,
    MissingHotKvForColdSsd,
    ByteOverflow,
    ZeroPeakRss,
    PointsPerGibMismatch,
    SampleSizeMismatch,
    TooFewSamples,
    TooManySamples,
}

/// Statistical verdict for a paired 95% CI latency comparison (`candidate - baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairedVerdict {
    Faster,
    Slower,
    Inconclusive,
}

/// Paired 95% confidence interval comparison between two commits (`NXH-OSS-08`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairedDiffReport {
    pub n: usize,
    pub mean_diff_ms: f64,
    pub std_dev_ms: f64,
    pub se_ms: f64,
    pub t_crit_95: f64,
    pub ci95_low_ms: f64,
    pub ci95_high_ms: f64,
    pub verdict: PairedVerdict,
    pub cold_p95_delta_ms: f64,
    pub warm_p95_delta_ms: f64,
    pub peak_rss_delta_bytes: i128,
    pub kv_total_delta_bytes: i128,
    pub points_per_gib_delta: f64,
}

fn validate_csv_safe_field(value: &str) -> Result<(), BenchmarkError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(BenchmarkError::EmptyField);
    }
    if value.chars().any(|c| c.is_control() || matches!(c, ',' | '"' | '\n' | '\r')) {
        return Err(BenchmarkError::UnsafeCsvField);
    }
    if matches!(trimmed.as_bytes().first(), Some(b'=' | b'+' | b'-' | b'@' | b'\t')) {
        return Err(BenchmarkError::UnsafeCsvField);
    }
    Ok(())
}

/// Computes `points / (kv_total_bytes / 2^30)`.
pub fn compute_points_per_gib(score_points: f64, kv_total_bytes: u64) -> Result<f64, BenchmarkError> {
    if !score_points.is_finite() {
        return Err(BenchmarkError::NonFiniteMetric);
    }
    if score_points < 0.0 {
        return Err(BenchmarkError::NegativeMetric);
    }
    if kv_total_bytes == 0 {
        return Err(BenchmarkError::ZeroWeights);
    }
    let gib = (kv_total_bytes as f64) / BYTES_PER_GIB;
    let ratio = score_points / gib;
    if !ratio.is_finite() {
        return Err(BenchmarkError::NonFiniteMetric);
    }
    Ok(ratio)
}

/// Validates a benchmark archive row and returns the checked 4-bucket KV total in bytes.
pub fn validate_benchmark_row(row: &BenchmarkRow) -> Result<u64, BenchmarkError> {
    if row.schema != BENCHMARK_ROW_SCHEMA {
        return Err(BenchmarkError::InvalidSchema);
    }
    validate_csv_safe_field(&row.repo)?;
    validate_csv_safe_field(&row.hardware_id)?;
    let sha_len = row.commit_sha.len();
    if !(7..=40).contains(&sha_len) || !row.commit_sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BenchmarkError::InvalidCommitSha);
    }
    if !is_valid_hex_len(&row.contamination_audit_sha256, 64) {
        return Err(BenchmarkError::InvalidSha256);
    }
    row.cold.validate()?;
    row.warm.validate()?;
    if row.peak_rss_bytes == 0 {
        return Err(BenchmarkError::ZeroPeakRss);
    }
    let total_kv_bytes = row.kv_buckets.validated_total_bytes()?;
    let expected_ppg = compute_points_per_gib(row.score_points, total_kv_bytes)?;
    if !row.points_per_gib.is_finite() || row.points_per_gib < 0.0 {
        return Err(BenchmarkError::NonFiniteMetric);
    }
    if (row.points_per_gib - expected_ppg).abs() > POINTS_PER_GIB_TOL {
        return Err(BenchmarkError::PointsPerGibMismatch);
    }
    Ok(total_kv_bytes)
}

/// Two-sided 95% Student-t critical value for `df >= 1`.
fn t_critical_95(df: usize) -> f64 {
    const TABLE: [f64; 30] = [
        12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145, 2.131,
        2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
    ];
    if df == 0 {
        f64::INFINITY
    } else if df <= TABLE.len() {
        TABLE[df - 1]
    } else {
        1.96
    }
}

/// Validates both benchmark rows and computes a paired 95% CI diff (`candidate - baseline`).
pub fn compare_paired_runs(
    baseline: &BenchmarkRow,
    candidate: &BenchmarkRow,
    baseline_samples_ms: &[f64],
    candidate_samples_ms: &[f64],
) -> Result<PairedDiffReport, BenchmarkError> {
    let base_kv = validate_benchmark_row(baseline)?;
    let cand_kv = validate_benchmark_row(candidate)?;
    if baseline_samples_ms.len() != candidate_samples_ms.len() {
        return Err(BenchmarkError::SampleSizeMismatch);
    }
    let n = baseline_samples_ms.len();
    if n < 2 {
        return Err(BenchmarkError::TooFewSamples);
    }
    if n > MAX_PAIRED_SAMPLES {
        return Err(BenchmarkError::TooManySamples);
    }

    let mut diffs = Vec::with_capacity(n);
    for (&b, &c) in baseline_samples_ms.iter().zip(candidate_samples_ms.iter()) {
        if !b.is_finite() || !c.is_finite() {
            return Err(BenchmarkError::NonFiniteMetric);
        }
        if b < 0.0 || c < 0.0 {
            return Err(BenchmarkError::NegativeMetric);
        }
        diffs.push(c - b);
    }

    let mean_diff_ms = diffs.iter().sum::<f64>() / (n as f64);
    let variance = diffs.iter().map(|d| (d - mean_diff_ms) * (d - mean_diff_ms)).sum::<f64>() / ((n - 1) as f64);
    let std_dev_ms = variance.sqrt();
    let se_ms = std_dev_ms / (n as f64).sqrt();
    let t_crit_95 = t_critical_95(n - 1);
    let margin = t_crit_95 * se_ms;
    let ci95_low_ms = mean_diff_ms - margin;
    let ci95_high_ms = mean_diff_ms + margin;

    let verdict = if ci95_high_ms < 0.0 {
        PairedVerdict::Faster
    } else if ci95_low_ms > 0.0 {
        PairedVerdict::Slower
    } else {
        PairedVerdict::Inconclusive
    };

    Ok(PairedDiffReport {
        n,
        mean_diff_ms,
        std_dev_ms,
        se_ms,
        t_crit_95,
        ci95_low_ms,
        ci95_high_ms,
        verdict,
        cold_p95_delta_ms: candidate.cold.p95_ms - baseline.cold.p95_ms,
        warm_p95_delta_ms: candidate.warm.p95_ms - baseline.warm.p95_ms,
        peak_rss_delta_bytes: i128::from(candidate.peak_rss_bytes) - i128::from(baseline.peak_rss_bytes),
        kv_total_delta_bytes: i128::from(cand_kv) - i128::from(base_kv),
        points_per_gib_delta: candidate.points_per_gib - baseline.points_per_gib,
    })
}

/// Formats one validated row for `HistoryTest/benchmarks/INDEX.csv` (formula-injection safe).
pub fn format_index_csv_row(row: &BenchmarkRow) -> Result<String, BenchmarkError> {
    let kv_total = validate_benchmark_row(row)?;
    Ok(format!(
        "{},{},{},{},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{},{},{:.4},{:.4}",
        row.repo,
        row.commit_sha,
        row.hardware_id,
        row.contamination_audit_sha256,
        row.cold.p50_ms,
        row.cold.p95_ms,
        row.cold.p99_ms,
        row.warm.p50_ms,
        row.warm.p95_ms,
        row.warm.p99_ms,
        row.peak_rss_bytes,
        kv_total,
        row.score_points,
        row.points_per_gib,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(commit_sha: &str, warm_p95_ms: f64, score_points: f64) -> BenchmarkRow {
        let kv_buckets = KvFourBuckets {
            weights_bytes: 2_147_483_648,
            ssm_bytes: 33_554_432,
            hot_kv_bytes: 268_435_456,
            cold_ssd_bytes: 1_073_741_824,
        };
        let total = kv_buckets.validated_total_bytes().unwrap();
        BenchmarkRow {
            schema: BENCHMARK_ROW_SCHEMA.to_string(),
            repo: "nexus-p2p-ide".to_string(),
            commit_sha: commit_sha.to_string(),
            hardware_id: "win11-x64-32g".to_string(),
            contamination_audit_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            cold: LatencyQuantilesMs { p50_ms: 42.0, p95_ms: 88.0, p99_ms: 112.0 },
            warm: LatencyQuantilesMs { p50_ms: 12.0, p95_ms: warm_p95_ms, p99_ms: warm_p95_ms + 8.0 },
            peak_rss_bytes: 4_294_967_296,
            kv_buckets,
            score_points,
            points_per_gib: compute_points_per_gib(score_points, total).unwrap(),
        }
    }

    #[test]
    fn revocation_gate_blocks_resurrection_and_wipes_cache_across_reboot() {
        let mut gate = RevocationGate::new();
        let payload = b"signed-offline-pack-v1".to_vec();
        let digest = sha256_hex(&payload);
        gate.mount_or_admit("pack-alpha.nxbundle", &digest, payload.clone()).unwrap();
        assert_eq!(gate.is_cached_wiped("pack-alpha.nxbundle"), Some(false));

        let ts = RevocationTombstone {
            bundle_id: "pack-alpha.nxbundle".to_string(),
            bundle_sha256: digest.clone(),
            revoked_epoch: 2,
            reason: "security advisory".to_string(),
        };
        assert_eq!(gate.apply_revocation_list(2, std::slice::from_ref(&ts), true), Ok(1));
        assert_eq!(gate.is_cached_wiped("pack-alpha.nxbundle"), Some(true));
        assert!(gate.is_revoked("pack-alpha.nxbundle", &digest));

        // Refuse epoch rollback and tombstone drop.
        assert_eq!(
            gate.apply_revocation_list(1, std::slice::from_ref(&ts), true),
            Err(RevocationError::RevocationEpochRegression)
        );
        assert_eq!(gate.apply_revocation_list(3, &[], true), Err(RevocationError::TombstoneRemovalForbidden));

        // Offline reboot snapshot round-trip preserves tombstone and rejects rollback.
        let snap = gate.to_snapshot_json().unwrap();
        assert_eq!(
            RevocationGate::restore_from_snapshot_json(&snap, 5),
            Err(RevocationError::RevocationEpochRegression)
        );
        let mut rebooted = RevocationGate::restore_from_snapshot_json(&snap, 2).unwrap();
        assert_eq!(rebooted.is_cached_wiped("pack-alpha.nxbundle"), Some(true));

        // Refuse resurrection by same id or renamed id sharing the revoked SHA-256.
        assert_eq!(
            rebooted.mount_or_admit("pack-alpha.nxbundle", &digest, payload.clone()),
            Err(RevocationError::BundleRevoked)
        );
        assert_eq!(
            rebooted.mount_or_admit("pack-renamed.nxbundle", &digest, payload),
            Err(RevocationError::BundleRevoked)
        );

        // Digest tampering fails closed before cache insert.
        let other = b"fresh-clean-pack".to_vec();
        let bad_digest = "0".repeat(64);
        assert_eq!(
            rebooted.mount_or_admit("pack-beta.nxbundle", &bad_digest, other),
            Err(RevocationError::BundleDigestMismatch)
        );
    }

    #[test]
    fn benchmark_row_validation_and_paired_ci_comparator() {
        let baseline = sample_row("1111111", 30.0, 80.0);
        let faster = sample_row("2222222", 20.0, 84.0);
        assert_eq!(validate_benchmark_row(&baseline), Ok(3_523_215_360));

        let csv = format_index_csv_row(&baseline).unwrap();
        assert!(csv.starts_with("nexus-p2p-ide,1111111,win11-x64-32g,"));
        assert!(csv.contains(",3523215360,"));

        let faster_cmp =
            compare_paired_runs(&baseline, &faster, &[30.0, 31.0, 29.5, 30.5, 30.2], &[20.0, 20.5, 19.8, 20.1, 20.4])
                .unwrap();
        assert_eq!(faster_cmp.verdict, PairedVerdict::Faster);
        assert!(faster_cmp.ci95_high_ms < 0.0);

        let noisy_cmp =
            compare_paired_runs(&baseline, &faster, &[30.0, 20.0, 31.0, 19.0, 25.0], &[20.0, 31.0, 19.0, 30.0, 25.0])
                .unwrap();
        assert_eq!(noisy_cmp.verdict, PairedVerdict::Inconclusive);

        let mut bad_quant = baseline.clone();
        bad_quant.cold = LatencyQuantilesMs { p50_ms: 50.0, p95_ms: 40.0, p99_ms: 90.0 };
        assert_eq!(validate_benchmark_row(&bad_quant), Err(BenchmarkError::QuantileOrderViolation));

        let mut bad_kv = baseline.clone();
        bad_kv.kv_buckets.hot_kv_bytes = 0;
        assert_eq!(validate_benchmark_row(&bad_kv), Err(BenchmarkError::MissingHotKvForColdSsd));

        let mut bad_overflow = baseline.clone();
        bad_overflow.kv_buckets.weights_bytes = u64::MAX;
        assert_eq!(validate_benchmark_row(&bad_overflow), Err(BenchmarkError::ByteOverflow));

        let mut bad_ppg = baseline.clone();
        bad_ppg.points_per_gib = 999.0;
        assert_eq!(validate_benchmark_row(&bad_ppg), Err(BenchmarkError::PointsPerGibMismatch));

        let mut bad_csv = baseline;
        bad_csv.repo = "=cmd|' /C calc'!A0".to_string();
        assert_eq!(format_index_csv_row(&bad_csv), Err(BenchmarkError::UnsafeCsvField));
    }
}
