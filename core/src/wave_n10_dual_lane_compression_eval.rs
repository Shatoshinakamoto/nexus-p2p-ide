//! `wave_n10_dual_lane_compression_eval.rs` -- Wave N10 pure in-memory helpers for NEXUS P2P IDE:
//!
//! - `NXH-W9-01`: Dual-Lane routing validator (`FastSingleChat` + `SharedPrefixMultiAgentSwarm`
//!   supporting `4..=64` lightweight agents for browser/crawl/video/transcript/research fan-out,
//!   strict `Blood >= 0.0.30` companion gate past the `15` `<= 0.0.28` GHSAs, mandatory `.Net` seal
//!   and loopback auth, Dory 2.0 `k`-pool isolation, and `default_enabled: false`).
//! - `NXH-W9-05`: Token-Compression & Code-Graph evaluation gate (`caveman`, `headroom`,
//!   `graphify`, `Understand-Anything` clean-room evaluation receipts). Requires paired `pass@1`
//!   baseline and candidate accuracy alongside token delta, separate cold/warm timings, on-disk
//!   permissive SPDX license verification, and fails closed on savings-only claims or accuracy
//!   drops beyond the configurable bps threshold.
//!
//! Security & Engineering controls:
//! - Pure in-memory computation: zero I/O, zero subprocesses, zero background polling (`CCR-5`).
//! - Zero `unsafe`, zero new dependencies, zero `AGPL-3.0`/`KVBits`/non-commercial code.
//! - `CWE-20`, `CWE-79` (plain text only), `CWE-190` (`i128`/saturating math), `CWE-400`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

// ---------------------------------------------------------------------------
// NXH-W9-01: Dual-Lane Fast Single-Chat + Shared-Prefix Multi-Agent Swarm
// ---------------------------------------------------------------------------

/// Minimum agent count for the `SharedPrefixMultiAgentSwarm` lane.
pub const MIN_SWARM_AGENTS: u16 = 4;
/// Maximum agent count for the `SharedPrefixMultiAgentSwarm` lane.
pub const MAX_SWARM_AGENTS: u16 = 64;
/// Minimum patched `Blood` compiler version required for the optional `llama.blood` companion.
pub const MIN_BLOOD_VERSION: (u32, u32, u32) = (0, 0, 30);
/// Human-readable minimum patched `Blood` compiler version string.
pub const MIN_BLOOD_VERSION_STR: &str = "0.0.30";
/// Maximum byte length accepted for a `Blood` version string (`CWE-400`).
pub const MAX_BLOOD_VERSION_BYTES: usize = 24;

/// Dual-lane inference route selected explicitly via picker (`CCR-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InferenceLane {
    FastSingleChat,
    SharedPrefixMultiAgentSwarm,
}

/// Supported lightweight fan-out workloads for `SharedPrefixMultiAgentSwarm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmWorkload {
    WebBrowse,
    WebCrawl,
    VideoAnalysis,
    TranscriptPull,
    ParallelResearch,
    DeveloperSwarm,
}

impl SwarmWorkload {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebBrowse => "web_browse",
            Self::WebCrawl => "web_crawl",
            Self::VideoAnalysis => "video_analysis",
            Self::TranscriptPull => "transcript_pull",
            Self::ParallelResearch => "parallel_research",
            Self::DeveloperSwarm => "developer_swarm",
        }
    }
}

/// Parsed strict `major.minor.patch` compiler version (no pre-release bypass).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BloodVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl BloodVersion {
    #[must_use]
    pub fn meets_minimum(self) -> bool {
        (self.major, self.minor, self.patch) >= MIN_BLOOD_VERSION
    }
}

/// Configuration for validating a Dual-Lane route (`NXH-W9-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DualLaneConfig {
    pub lane: InferenceLane,
    pub agent_count: u16,
    #[serde(default)]
    pub workload: Option<SwarmWorkload>,
    /// Opt-in gate for swarm/companion profiles; must remain `false` by default.
    #[serde(default)]
    pub default_enabled: bool,
    /// Opt-in flag for the compiled `llama.blood` (`MIT`) companion lane.
    #[serde(default)]
    pub enable_llama_blood_companion: bool,
    /// Compiler version used to build the `llama.blood` companion (requires `>= 0.0.30`).
    #[serde(default)]
    pub blood_version: Option<String>,
    /// Whether `.Net` worker sealing is enforced on the companion lane.
    #[serde(default)]
    pub net_seal_enabled: bool,
    /// Whether mandatory loopback auth proxy protection is active on the swarm lane.
    #[serde(default)]
    pub loopback_auth_enabled: bool,
    /// Whether `--kv-cache-dir` was requested (refused on experimental Windows `llama.blood`).
    #[serde(default)]
    pub kv_cache_dir_requested: bool,
    /// Future Horizon `NXH-W9-12` auto-offload router flag (scoped off in Wave N10).
    #[serde(default)]
    pub auto_offload_enabled: bool,
    /// Optional Dory 2.0 loop-count `k` assignments active inside the batch pool.
    #[serde(default)]
    pub dory_loop_k_pools: Vec<u16>,
    /// Must be `true` when multiple distinct Dory 2.0 `k` values are scheduled concurrently.
    #[serde(default)]
    pub k_pool_isolated: bool,
}

impl Default for DualLaneConfig {
    fn default() -> Self {
        Self {
            lane: InferenceLane::FastSingleChat,
            agent_count: 1,
            workload: None,
            default_enabled: false,
            enable_llama_blood_companion: false,
            blood_version: None,
            net_seal_enabled: false,
            loopback_auth_enabled: false,
            kv_cache_dir_requested: false,
            auto_offload_enabled: false,
            dory_loop_k_pools: Vec::new(),
            k_pool_isolated: false,
        }
    }
}

/// Validated Dual-Lane routing report returned by [`validate_dual_lane_config`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualLaneValidationReport {
    pub lane: InferenceLane,
    pub agent_count: u16,
    pub workload: Option<SwarmWorkload>,
    pub default_enabled: bool,
    pub shared_prefix_active: bool,
    pub blood_companion_allowed: bool,
    pub validated_blood_version: Option<BloodVersion>,
    pub requires_loopback_auth: bool,
    pub warnings: Vec<String>,
}

/// Fail-closed validation errors for [`parse_blood_version`], [`validate_dual_lane_config`],
/// and [`validate_dual_lane_crossover`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DualLaneError {
    FastSingleChatRequiresOneAgent { count: u16 },
    SwarmAgentCountOutOfRange { count: u16, min: u16, max: u16 },
    SwarmWorkloadRequired,
    CompanionNotAllowedOnSingleChat,
    CompanionMustDefaultDisabled,
    AutoOffloadNotYetEnabled,
    MissingBloodVersion,
    InvalidBloodVersion,
    BloodVersionBelowMinimum,
    LoopbackAuthRequired,
    NetSealRequired,
    KvCacheDirRefusedOnWindowsCompanion,
    TooManyLoopKPools,
    InvalidLoopKValue,
    MixedLoopKPoolsRejected,
    InvalidCrossoverMetrics,
    SingleChatRegressionDetected { regression_bps: u32 },
}

/// Strictly parses a `major.minor.patch` version string (optional leading `v`/`V`).
/// Rejects whitespace, pre-release suffixes (`-alpha`), build metadata (`+dirty`),
/// leading zeros on multi-digit components, and non-ASCII digits.
pub fn parse_blood_version(raw: &str) -> Result<BloodVersion, DualLaneError> {
    if raw.is_empty() || raw.len() > MAX_BLOOD_VERSION_BYTES {
        return Err(DualLaneError::InvalidBloodVersion);
    }
    let stripped = raw.strip_prefix('v').or_else(|| raw.strip_prefix('V')).unwrap_or(raw);
    let mut parts = stripped.split('.');
    let Some(maj_s) = parts.next() else {
        return Err(DualLaneError::InvalidBloodVersion);
    };
    let Some(min_s) = parts.next() else {
        return Err(DualLaneError::InvalidBloodVersion);
    };
    let Some(pat_s) = parts.next() else {
        return Err(DualLaneError::InvalidBloodVersion);
    };
    if parts.next().is_some() {
        return Err(DualLaneError::InvalidBloodVersion);
    }

    let parse_part = |s: &str| -> Result<u32, DualLaneError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DualLaneError::InvalidBloodVersion);
        }
        if s.len() > 1 && s.starts_with('0') {
            return Err(DualLaneError::InvalidBloodVersion);
        }
        s.parse::<u32>().map_err(|_| DualLaneError::InvalidBloodVersion)
    };

    Ok(BloodVersion { major: parse_part(maj_s)?, minor: parse_part(min_s)?, patch: parse_part(pat_s)? })
}

/// Validates a Dual-Lane route config (`NXH-W9-01`), enforcing `default_enabled: false`,
/// `4..=64` swarm agents, `Blood >= 0.0.30`, loopback auth, `.Net` seal, and `k`-pool isolation.
pub fn validate_dual_lane_config(config: &DualLaneConfig) -> Result<DualLaneValidationReport, DualLaneError> {
    if config.default_enabled {
        return Err(DualLaneError::CompanionMustDefaultDisabled);
    }
    if config.auto_offload_enabled {
        return Err(DualLaneError::AutoOffloadNotYetEnabled);
    }
    if config.dory_loop_k_pools.len() > usize::from(MAX_SWARM_AGENTS) {
        return Err(DualLaneError::TooManyLoopKPools);
    }
    let mut distinct_k = BTreeSet::new();
    for &k in &config.dory_loop_k_pools {
        if k == 0 {
            return Err(DualLaneError::InvalidLoopKValue);
        }
        distinct_k.insert(k);
    }
    if distinct_k.len() > 1 && !config.k_pool_isolated {
        return Err(DualLaneError::MixedLoopKPoolsRejected);
    }

    let mut warnings: Vec<String> = Vec::new();
    if distinct_k.len() > 1 && config.k_pool_isolated {
        warnings.push(
            "Dory 2.0 loop-count k-pools are marked isolated: keep k=1 and k=4 pools strictly separated (mixing drops 173->67 tok/s)."
                .to_string(),
        );
    }

    match config.lane {
        InferenceLane::FastSingleChat => {
            if config.agent_count != 1 {
                return Err(DualLaneError::FastSingleChatRequiresOneAgent { count: config.agent_count });
            }
            if config.enable_llama_blood_companion {
                return Err(DualLaneError::CompanionNotAllowedOnSingleChat);
            }
            Ok(DualLaneValidationReport {
                lane: config.lane,
                agent_count: 1,
                workload: config.workload,
                default_enabled: false,
                shared_prefix_active: false,
                blood_companion_allowed: false,
                validated_blood_version: None,
                requires_loopback_auth: false,
                warnings,
            })
        }
        InferenceLane::SharedPrefixMultiAgentSwarm => {
            if !(MIN_SWARM_AGENTS..=MAX_SWARM_AGENTS).contains(&config.agent_count) {
                return Err(DualLaneError::SwarmAgentCountOutOfRange {
                    count: config.agent_count,
                    min: MIN_SWARM_AGENTS,
                    max: MAX_SWARM_AGENTS,
                });
            }
            if config.workload.is_none() {
                return Err(DualLaneError::SwarmWorkloadRequired);
            }
            if !config.loopback_auth_enabled {
                return Err(DualLaneError::LoopbackAuthRequired);
            }

            let mut validated_blood_version = None;
            let mut blood_companion_allowed = false;
            if config.enable_llama_blood_companion {
                let raw_ver = config.blood_version.as_deref().ok_or(DualLaneError::MissingBloodVersion)?;
                let parsed = parse_blood_version(raw_ver)?;
                if !parsed.meets_minimum() {
                    return Err(DualLaneError::BloodVersionBelowMinimum);
                }
                if !config.net_seal_enabled {
                    return Err(DualLaneError::NetSealRequired);
                }
                if config.kv_cache_dir_requested {
                    return Err(DualLaneError::KvCacheDirRefusedOnWindowsCompanion);
                }
                validated_blood_version = Some(parsed);
                blood_companion_allowed = true;
                warnings.push(
                    "llama.blood companion (MIT ref, opt-in, default OFF): requires Blood >= 0.0.30 (15 GHSAs affect <= 0.0.28); Windows build is experimental CUDA-only."
                        .to_string(),
                );
            } else {
                warnings.push(
                    "Shared-prefix swarm uses native shared_prefix_gqa path; optional llama.blood companion remains disabled until Blood >= 0.0.30 is verified."
                        .to_string(),
                );
            }

            Ok(DualLaneValidationReport {
                lane: config.lane,
                agent_count: config.agent_count,
                workload: config.workload,
                default_enabled: false,
                shared_prefix_active: true,
                blood_companion_allowed,
                validated_blood_version,
                requires_loopback_auth: true,
                warnings,
            })
        }
    }
}

/// Honest cold/warm crossover receipt comparing `FastSingleChat` and `SharedPrefixMultiAgentSwarm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DualLaneCrossoverReceipt {
    pub agent_count: u16,
    pub cold_ttft_ms: u64,
    pub warm_ttft_ms: u64,
    pub single_chat_baseline_ttft_ms: u64,
    pub single_chat_regression_bps: u32,
    pub shared_prefix_kv_bytes: u64,
    pub unshared_prefix_kv_bytes: u64,
    pub loopback_auth_enforced: bool,
}

/// Validates a Dual-Lane crossover receipt (`NXH-W9-01`): zero single-chat regression,
/// bounded agent counts (`1` or `4..=64`), non-zero timings, and mandatory loopback auth for swarms.
pub fn validate_dual_lane_crossover(receipt: &DualLaneCrossoverReceipt) -> Result<(), DualLaneError> {
    let valid_count = receipt.agent_count == 1 || (MIN_SWARM_AGENTS..=MAX_SWARM_AGENTS).contains(&receipt.agent_count);
    if !valid_count {
        return Err(DualLaneError::SwarmAgentCountOutOfRange {
            count: receipt.agent_count,
            min: MIN_SWARM_AGENTS,
            max: MAX_SWARM_AGENTS,
        });
    }
    if receipt.cold_ttft_ms == 0
        || receipt.warm_ttft_ms == 0
        || receipt.single_chat_baseline_ttft_ms == 0
        || receipt.shared_prefix_kv_bytes == 0
        || receipt.unshared_prefix_kv_bytes == 0
    {
        return Err(DualLaneError::InvalidCrossoverMetrics);
    }
    if receipt.single_chat_regression_bps > 0 {
        return Err(DualLaneError::SingleChatRegressionDetected { regression_bps: receipt.single_chat_regression_bps });
    }
    if receipt.agent_count > 1 && !receipt.loopback_auth_enforced {
        return Err(DualLaneError::LoopbackAuthRequired);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// NXH-W9-05: Token-Compression & Code-Graph Evaluation Gate
// ---------------------------------------------------------------------------

/// Canonical schema id for Wave N10 compression & code-graph evaluation receipts.
pub const COMPRESSION_EVAL_SCHEMA: &str = "nexus.compression_eval.v1";
/// Maximum accepted JSON payload size for evaluation receipts (`64 KiB`, `CWE-400`).
pub const MAX_EVAL_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum byte length of identifier strings (`task_suite_id`, `spdx_license`).
pub const MAX_EVAL_ID_BYTES: usize = 128;
/// Maximum paired task count allowed in one evaluation receipt.
pub const MAX_EVAL_PAIRED_TASKS: u32 = 10_000;
/// Basis-point denominator (`10_000 bps = 100.00%`).
pub const BPS_SCALE: u32 = 10_000;
/// Conservative default max acceptable `pass@1` drop (`200 bps = 2.00%`).
pub const DEFAULT_MAX_PASS_AT_1_DROP_BPS: u32 = 200;

/// Evaluated clean-room token-compression or code-graph pattern category (`NXH-W9-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionPatternKind {
    Caveman,
    Headroom,
    Graphify,
    UnderstandAnything,
    CustomCleanRoom,
}

impl CompressionPatternKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Caveman => "caveman",
            Self::Headroom => "headroom",
            Self::Graphify => "graphify",
            Self::UnderstandAnything => "understand_anything",
            Self::CustomCleanRoom => "custom_clean_room",
        }
    }
}

/// Strict paired evaluation receipt (`#[serde(deny_unknown_fields)]`, `CWE-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressionEvalReceipt {
    pub schema: String,
    pub pattern: CompressionPatternKind,
    pub task_suite_id: String,
    pub spdx_license: String,
    pub license_verified_on_disk: bool,
    pub paired_task_count: u32,
    pub baseline_input_tokens: u64,
    pub candidate_input_tokens: u64,
    #[serde(default)]
    pub baseline_pass_at_1_bps: Option<u32>,
    #[serde(default)]
    pub candidate_pass_at_1_bps: Option<u32>,
    pub max_allowed_pass_drop_bps: u32,
    pub baseline_cold_ms: u64,
    pub candidate_cold_ms: u64,
    pub baseline_warm_ms: u64,
    pub candidate_warm_ms: u64,
    #[serde(default)]
    pub default_enabled: bool,
}

/// Adoption recommendation status produced by [`evaluate_compression_receipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionEvalStatus {
    AdoptedCandidate,
    RejectedNoTokenSavings,
}

/// Evaluated paired token-delta + `pass@1` retention outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionEvalOutcome {
    pub pattern: CompressionPatternKind,
    pub status: CompressionEvalStatus,
    pub recommended_for_adoption: bool,
    /// Positive means fewer tokens consumed vs. baseline (`bps`).
    pub token_savings_bps: i64,
    /// Negative means fewer tokens consumed vs. baseline (`bps`).
    pub token_delta_bps: i64,
    /// Positive means `pass@1` regressed vs. baseline (`bps`); negative means improved.
    pub pass_at_1_drop_bps: i64,
    pub cold_latency_delta_ms: i128,
    pub warm_latency_delta_ms: i128,
    pub summary_line: String,
}

/// Fail-closed validation errors for [`evaluate_compression_receipt`] and
/// [`validate_compression_eval_json`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionEvalError {
    EmptyPayload,
    PayloadTooLarge,
    InvalidJson,
    InvalidSchema,
    InvalidMetadataField,
    LicenseNotVerifiedOnDisk,
    ForbiddenOrMissingLicense,
    MustDefaultDisabled,
    InvalidBaselineMetrics,
    MissingAccuracyBaseline,
    MissingCandidateAccuracy,
    InvalidBpsValue,
    AccuracyDropExceedsThreshold { drop_bps: u32, max_allowed_bps: u32 },
}

fn is_safe_bounded_text(s: &str, max_bytes: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max_bytes && !s.chars().any(char::is_control)
}

fn is_allowed_permissive_spdx(spdx_trimmed: &str) -> bool {
    matches!(spdx_trimmed, "MIT" | "Apache-2.0" | "MIT OR Apache-2.0" | "Apache-2.0 OR MIT")
}

fn has_forbidden_license_token(spdx: &str) -> bool {
    let lower = spdx.to_ascii_lowercase();
    for token in [
        "agpl",
        "gpl",
        "lgpl",
        "sspl",
        "openmontage",
        "non-commercial",
        "noncommercial",
        "cc-by-nc",
        "littlebit",
        "fermion-community",
        "fermion community",
        "closed-source",
        "proprietary",
        "no-claude",
        "no claude",
        "kvbits",
        "2612.40502",
    ] {
        if lower.contains(token) {
            return true;
        }
    }
    false
}

/// Evaluates a paired token-compression / code-graph receipt (`NXH-W9-05`).
/// Rejects savings-only claims lacking `pass@1` baselines, accuracy regressions beyond
/// `max_allowed_pass_drop_bps`, unverified or non-permissive licenses, and `default_enabled: true`.
pub fn evaluate_compression_receipt(
    receipt: &CompressionEvalReceipt,
) -> Result<CompressionEvalOutcome, CompressionEvalError> {
    if receipt.schema != COMPRESSION_EVAL_SCHEMA {
        return Err(CompressionEvalError::InvalidSchema);
    }
    if !is_safe_bounded_text(&receipt.task_suite_id, MAX_EVAL_ID_BYTES)
        || !is_safe_bounded_text(&receipt.spdx_license, MAX_EVAL_ID_BYTES)
    {
        return Err(CompressionEvalError::InvalidMetadataField);
    }
    if receipt.default_enabled {
        return Err(CompressionEvalError::MustDefaultDisabled);
    }
    if !receipt.license_verified_on_disk {
        return Err(CompressionEvalError::LicenseNotVerifiedOnDisk);
    }
    let spdx = receipt.spdx_license.trim();
    if has_forbidden_license_token(spdx) || !is_allowed_permissive_spdx(spdx) {
        return Err(CompressionEvalError::ForbiddenOrMissingLicense);
    }
    if receipt.paired_task_count == 0
        || receipt.paired_task_count > MAX_EVAL_PAIRED_TASKS
        || receipt.baseline_input_tokens == 0
        || receipt.baseline_cold_ms == 0
        || receipt.baseline_warm_ms == 0
    {
        return Err(CompressionEvalError::InvalidBaselineMetrics);
    }
    if receipt.max_allowed_pass_drop_bps > BPS_SCALE {
        return Err(CompressionEvalError::InvalidBpsValue);
    }

    let baseline_pass = receipt.baseline_pass_at_1_bps.ok_or(CompressionEvalError::MissingAccuracyBaseline)?;
    let candidate_pass = receipt.candidate_pass_at_1_bps.ok_or(CompressionEvalError::MissingCandidateAccuracy)?;
    if baseline_pass > BPS_SCALE || candidate_pass > BPS_SCALE {
        return Err(CompressionEvalError::InvalidBpsValue);
    }

    let pass_at_1_drop_bps = i64::from(baseline_pass) - i64::from(candidate_pass);
    if pass_at_1_drop_bps > i64::from(receipt.max_allowed_pass_drop_bps) {
        let drop_bps = u32::try_from(pass_at_1_drop_bps).unwrap_or(BPS_SCALE);
        return Err(CompressionEvalError::AccuracyDropExceedsThreshold {
            drop_bps,
            max_allowed_bps: receipt.max_allowed_pass_drop_bps,
        });
    }

    let base_tok = i128::from(receipt.baseline_input_tokens);
    let cand_tok = i128::from(receipt.candidate_input_tokens);
    let savings_128 = (base_tok - cand_tok).saturating_mul(i128::from(BPS_SCALE)) / base_tok;
    let token_savings_bps = i64::try_from(savings_128).unwrap_or(if savings_128 < 0 { i64::MIN } else { i64::MAX });
    let token_delta_bps = token_savings_bps.saturating_neg();

    let cold_latency_delta_ms = i128::from(receipt.candidate_cold_ms) - i128::from(receipt.baseline_cold_ms);
    let warm_latency_delta_ms = i128::from(receipt.candidate_warm_ms) - i128::from(receipt.baseline_warm_ms);

    let (status, recommended_for_adoption, summary_line) = if token_savings_bps > 0 {
        (
            CompressionEvalStatus::AdoptedCandidate,
            true,
            format!(
                "{}: {} bps token savings, {} bps pass@1 delta (within {} bps cap)",
                receipt.pattern.as_str(),
                token_savings_bps,
                pass_at_1_drop_bps.saturating_neg(),
                receipt.max_allowed_pass_drop_bps
            ),
        )
    } else {
        (
            CompressionEvalStatus::RejectedNoTokenSavings,
            false,
            format!("{}: no net token savings ({} bps delta); not adopted", receipt.pattern.as_str(), token_delta_bps),
        )
    };

    Ok(CompressionEvalOutcome {
        pattern: receipt.pattern,
        status,
        recommended_for_adoption,
        token_savings_bps,
        token_delta_bps,
        pass_at_1_drop_bps,
        cold_latency_delta_ms,
        warm_latency_delta_ms,
        summary_line,
    })
}

/// Validates raw JSON bytes for a [`CompressionEvalReceipt`] with bounded size (`<= 64 KiB`)
/// and strict `#[serde(deny_unknown_fields)]` decoding before running [`evaluate_compression_receipt`].
pub fn validate_compression_eval_json(json_bytes: &[u8]) -> Result<CompressionEvalOutcome, CompressionEvalError> {
    if json_bytes.is_empty() {
        return Err(CompressionEvalError::EmptyPayload);
    }
    if json_bytes.len() > MAX_EVAL_PAYLOAD_BYTES {
        return Err(CompressionEvalError::PayloadTooLarge);
    }
    let receipt: CompressionEvalReceipt =
        serde_json::from_slice(json_bytes).map_err(|_| CompressionEvalError::InvalidJson)?;
    evaluate_compression_receipt(&receipt)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_swarm_config() -> DualLaneConfig {
        DualLaneConfig {
            lane: InferenceLane::SharedPrefixMultiAgentSwarm,
            agent_count: 16,
            workload: Some(SwarmWorkload::WebCrawl),
            default_enabled: false,
            enable_llama_blood_companion: false,
            blood_version: None,
            net_seal_enabled: false,
            loopback_auth_enabled: true,
            kv_cache_dir_requested: false,
            auto_offload_enabled: false,
            dory_loop_k_pools: vec![1, 1],
            k_pool_isolated: false,
        }
    }

    fn valid_eval_receipt(pattern: CompressionPatternKind) -> CompressionEvalReceipt {
        CompressionEvalReceipt {
            schema: COMPRESSION_EVAL_SCHEMA.to_string(),
            pattern,
            task_suite_id: "monorepo-rust-eval-v1".to_string(),
            spdx_license: "MIT".to_string(),
            license_verified_on_disk: true,
            paired_task_count: 25,
            baseline_input_tokens: 100_000,
            candidate_input_tokens: 68_000,
            baseline_pass_at_1_bps: Some(8_400),
            candidate_pass_at_1_bps: Some(8_300),
            max_allowed_pass_drop_bps: DEFAULT_MAX_PASS_AT_1_DROP_BPS,
            baseline_cold_ms: 4_200,
            candidate_cold_ms: 3_900,
            baseline_warm_ms: 1_500,
            candidate_warm_ms: 1_100,
            default_enabled: false,
        }
    }

    #[test]
    fn parse_blood_version_enforces_strict_semver() {
        assert_eq!(parse_blood_version("0.0.30"), Ok(BloodVersion { major: 0, minor: 0, patch: 30 }));
        assert_eq!(parse_blood_version("v0.0.31"), Ok(BloodVersion { major: 0, minor: 0, patch: 31 }));
        assert!(parse_blood_version("0.0.30").unwrap().meets_minimum());
        assert!(parse_blood_version("0.1.0").unwrap().meets_minimum());
        assert!(parse_blood_version("1.0.0").unwrap().meets_minimum());
        assert!(!parse_blood_version("0.0.28").unwrap().meets_minimum());
        assert!(!parse_blood_version("0.0.29").unwrap().meets_minimum());

        for bad in ["", "0.0", "0.0.30.1", "0.0.30-alpha", "0.0.30+dirty", "00.0.30", " 0.0.30", "x.y.z"] {
            assert_eq!(parse_blood_version(bad), Err(DualLaneError::InvalidBloodVersion), "expected err for {bad}");
        }
    }

    #[test]
    fn dual_lane_validates_fast_single_chat_and_swarm_bounds() {
        let single = validate_dual_lane_config(&DualLaneConfig::default()).unwrap();
        assert_eq!(single.lane, InferenceLane::FastSingleChat);
        assert_eq!(single.agent_count, 1);
        assert!(!single.default_enabled);
        assert!(!single.shared_prefix_active);
        assert!(!single.blood_companion_allowed);

        let bad_single_count = DualLaneConfig { agent_count: 4, ..DualLaneConfig::default() };
        assert_eq!(
            validate_dual_lane_config(&bad_single_count),
            Err(DualLaneError::FastSingleChatRequiresOneAgent { count: 4 })
        );

        let bad_single_companion = DualLaneConfig { enable_llama_blood_companion: true, ..DualLaneConfig::default() };
        assert_eq!(
            validate_dual_lane_config(&bad_single_companion),
            Err(DualLaneError::CompanionNotAllowedOnSingleChat)
        );

        // Swarm agent boundaries: 3 fails, 4 passes, 64 passes, 65 fails.
        for bad_count in [0_u16, 1, 3, 65, 128] {
            let cfg = DualLaneConfig { agent_count: bad_count, ..valid_swarm_config() };
            assert_eq!(
                validate_dual_lane_config(&cfg),
                Err(DualLaneError::SwarmAgentCountOutOfRange {
                    count: bad_count,
                    min: MIN_SWARM_AGENTS,
                    max: MAX_SWARM_AGENTS
                })
            );
        }

        for good_count in [4_u16, 8, 16, 32, 64] {
            for workload in [
                SwarmWorkload::WebBrowse,
                SwarmWorkload::WebCrawl,
                SwarmWorkload::VideoAnalysis,
                SwarmWorkload::TranscriptPull,
                SwarmWorkload::ParallelResearch,
                SwarmWorkload::DeveloperSwarm,
            ] {
                let cfg = DualLaneConfig { agent_count: good_count, workload: Some(workload), ..valid_swarm_config() };
                let report = validate_dual_lane_config(&cfg).unwrap();
                assert!(report.shared_prefix_active);
                assert!(!report.default_enabled);
                assert!(report.requires_loopback_auth);
                assert_eq!(report.workload.unwrap().as_str(), workload.as_str());
            }
        }

        // Missing workload, loopback auth, default_enabled, auto_offload fail closed.
        let no_workload = DualLaneConfig { workload: None, ..valid_swarm_config() };
        assert_eq!(validate_dual_lane_config(&no_workload), Err(DualLaneError::SwarmWorkloadRequired));

        let no_auth = DualLaneConfig { loopback_auth_enabled: false, ..valid_swarm_config() };
        assert_eq!(validate_dual_lane_config(&no_auth), Err(DualLaneError::LoopbackAuthRequired));

        let enabled_default = DualLaneConfig { default_enabled: true, ..valid_swarm_config() };
        assert_eq!(validate_dual_lane_config(&enabled_default), Err(DualLaneError::CompanionMustDefaultDisabled));

        let auto_offload = DualLaneConfig { auto_offload_enabled: true, ..valid_swarm_config() };
        assert_eq!(validate_dual_lane_config(&auto_offload), Err(DualLaneError::AutoOffloadNotYetEnabled));
    }

    #[test]
    fn dual_lane_enforces_blood_030_gate_and_k_pool_isolation() {
        let missing_ver = DualLaneConfig {
            enable_llama_blood_companion: true,
            blood_version: None,
            net_seal_enabled: true,
            ..valid_swarm_config()
        };
        assert_eq!(validate_dual_lane_config(&missing_ver), Err(DualLaneError::MissingBloodVersion));

        for old_ver in ["0.0.28", "v0.0.28", "0.0.29"] {
            let old = DualLaneConfig {
                enable_llama_blood_companion: true,
                blood_version: Some(old_ver.to_string()),
                net_seal_enabled: true,
                ..valid_swarm_config()
            };
            assert_eq!(validate_dual_lane_config(&old), Err(DualLaneError::BloodVersionBelowMinimum));
        }

        let no_seal = DualLaneConfig {
            enable_llama_blood_companion: true,
            blood_version: Some("0.0.30".to_string()),
            net_seal_enabled: false,
            ..valid_swarm_config()
        };
        assert_eq!(validate_dual_lane_config(&no_seal), Err(DualLaneError::NetSealRequired));

        let kv_dir = DualLaneConfig {
            enable_llama_blood_companion: true,
            blood_version: Some("0.0.30".to_string()),
            net_seal_enabled: true,
            kv_cache_dir_requested: true,
            ..valid_swarm_config()
        };
        assert_eq!(validate_dual_lane_config(&kv_dir), Err(DualLaneError::KvCacheDirRefusedOnWindowsCompanion));

        let ok_companion = DualLaneConfig {
            enable_llama_blood_companion: true,
            blood_version: Some("0.0.30".to_string()),
            net_seal_enabled: true,
            ..valid_swarm_config()
        };
        let rep = validate_dual_lane_config(&ok_companion).unwrap();
        assert!(rep.blood_companion_allowed);
        assert_eq!(rep.validated_blood_version, Some(BloodVersion { major: 0, minor: 0, patch: 30 }));
        assert!(rep.warnings.iter().any(|w| w.contains("0.0.30")));

        // Mixed Dory 2.0 k-pools rejected without isolation, warned when isolated.
        let mixed = DualLaneConfig { dory_loop_k_pools: vec![1, 4], k_pool_isolated: false, ..valid_swarm_config() };
        assert_eq!(validate_dual_lane_config(&mixed), Err(DualLaneError::MixedLoopKPoolsRejected));

        let zero_k = DualLaneConfig { dory_loop_k_pools: vec![0, 1], k_pool_isolated: true, ..valid_swarm_config() };
        assert_eq!(validate_dual_lane_config(&zero_k), Err(DualLaneError::InvalidLoopKValue));

        let isolated = DualLaneConfig { dory_loop_k_pools: vec![1, 4], k_pool_isolated: true, ..valid_swarm_config() };
        let iso_rep = validate_dual_lane_config(&isolated).unwrap();
        assert!(iso_rep.warnings.iter().any(|w| w.contains("173->67")));
    }

    #[test]
    fn dual_lane_crossover_checks_regression_and_auth() {
        let good = DualLaneCrossoverReceipt {
            agent_count: 16,
            cold_ttft_ms: 420,
            warm_ttft_ms: 275,
            single_chat_baseline_ttft_ms: 16,
            single_chat_regression_bps: 0,
            shared_prefix_kv_bytes: 3_900_000_000,
            unshared_prefix_kv_bytes: 9_800_000_000,
            loopback_auth_enforced: true,
        };
        assert_eq!(validate_dual_lane_crossover(&good), Ok(()));

        let regressed = DualLaneCrossoverReceipt { single_chat_regression_bps: 50, ..good.clone() };
        assert_eq!(
            validate_dual_lane_crossover(&regressed),
            Err(DualLaneError::SingleChatRegressionDetected { regression_bps: 50 })
        );

        let no_auth = DualLaneCrossoverReceipt { loopback_auth_enforced: false, ..good.clone() };
        assert_eq!(validate_dual_lane_crossover(&no_auth), Err(DualLaneError::LoopbackAuthRequired));

        let bad_agents = DualLaneCrossoverReceipt { agent_count: 2, ..good.clone() };
        assert_eq!(
            validate_dual_lane_crossover(&bad_agents),
            Err(DualLaneError::SwarmAgentCountOutOfRange { count: 2, min: 4, max: 64 })
        );

        let zero_metric = DualLaneCrossoverReceipt { warm_ttft_ms: 0, ..good };
        assert_eq!(validate_dual_lane_crossover(&zero_metric), Err(DualLaneError::InvalidCrossoverMetrics));
    }

    #[test]
    fn compression_eval_gate_accepts_paired_gains_and_rejects_savings_only_or_drops() {
        for pattern in [
            CompressionPatternKind::Caveman,
            CompressionPatternKind::Headroom,
            CompressionPatternKind::Graphify,
            CompressionPatternKind::UnderstandAnything,
            CompressionPatternKind::CustomCleanRoom,
        ] {
            let outcome = evaluate_compression_receipt(&valid_eval_receipt(pattern)).unwrap();
            assert_eq!(outcome.pattern, pattern);
            assert_eq!(outcome.status, CompressionEvalStatus::AdoptedCandidate);
            assert!(outcome.recommended_for_adoption);
            assert_eq!(outcome.token_savings_bps, 3_200);
            assert_eq!(outcome.token_delta_bps, -3_200);
            assert_eq!(outcome.pass_at_1_drop_bps, 100);
            assert_eq!(outcome.cold_latency_delta_ms, -300);
            assert_eq!(outcome.warm_latency_delta_ms, -400);
        }

        // Exact threshold drop passes; +1 bps fails closed.
        let at_cap = CompressionEvalReceipt {
            candidate_pass_at_1_bps: Some(8_200),
            ..valid_eval_receipt(CompressionPatternKind::Graphify)
        };
        assert!(evaluate_compression_receipt(&at_cap).unwrap().recommended_for_adoption);

        let over_cap = CompressionEvalReceipt {
            candidate_pass_at_1_bps: Some(8_199),
            ..valid_eval_receipt(CompressionPatternKind::Caveman)
        };
        assert_eq!(
            evaluate_compression_receipt(&over_cap),
            Err(CompressionEvalError::AccuracyDropExceedsThreshold { drop_bps: 201, max_allowed_bps: 200 })
        );

        // Savings-only claims without baseline or candidate pass@1 rejected.
        let no_base = CompressionEvalReceipt {
            baseline_pass_at_1_bps: None,
            ..valid_eval_receipt(CompressionPatternKind::Headroom)
        };
        assert_eq!(evaluate_compression_receipt(&no_base), Err(CompressionEvalError::MissingAccuracyBaseline));

        let no_cand = CompressionEvalReceipt {
            candidate_pass_at_1_bps: None,
            ..valid_eval_receipt(CompressionPatternKind::UnderstandAnything)
        };
        assert_eq!(evaluate_compression_receipt(&no_cand), Err(CompressionEvalError::MissingCandidateAccuracy));

        // Zero / negative token savings reports not adopted honestly.
        let bloated = CompressionEvalReceipt {
            candidate_input_tokens: 112_000,
            ..valid_eval_receipt(CompressionPatternKind::Headroom)
        };
        let bloat_out = evaluate_compression_receipt(&bloated).unwrap();
        assert_eq!(bloat_out.status, CompressionEvalStatus::RejectedNoTokenSavings);
        assert!(!bloat_out.recommended_for_adoption);
        assert_eq!(bloat_out.token_savings_bps, -1_200);
        assert_eq!(bloat_out.token_delta_bps, 1_200);

        // Extreme u64 values do not overflow.
        let extreme = CompressionEvalReceipt {
            baseline_input_tokens: 1,
            candidate_input_tokens: u64::MAX,
            ..valid_eval_receipt(CompressionPatternKind::CustomCleanRoom)
        };
        let extreme_out = evaluate_compression_receipt(&extreme).unwrap();
        assert!(!extreme_out.recommended_for_adoption);
        assert_eq!(extreme_out.token_savings_bps, i64::MIN);
    }

    #[test]
    fn compression_eval_json_enforces_size_schema_license_and_defaults() {
        let valid_json = serde_json::to_vec(&valid_eval_receipt(CompressionPatternKind::UnderstandAnything)).unwrap();
        assert!(validate_compression_eval_json(&valid_json).unwrap().recommended_for_adoption);

        assert_eq!(validate_compression_eval_json(b""), Err(CompressionEvalError::EmptyPayload));
        let huge = vec![b' '; MAX_EVAL_PAYLOAD_BYTES + 1];
        assert_eq!(validate_compression_eval_json(&huge), Err(CompressionEvalError::PayloadTooLarge));

        let mut extra: serde_json::Value = serde_json::from_slice(&valid_json).unwrap();
        extra["unexpected_field"] = serde_json::json!(true);
        assert_eq!(
            validate_compression_eval_json(&extra.to_string().into_bytes()),
            Err(CompressionEvalError::InvalidJson)
        );

        let bad_schema = CompressionEvalReceipt {
            schema: "nexus.eval.fake.v9".to_string(),
            ..valid_eval_receipt(CompressionPatternKind::Caveman)
        };
        assert_eq!(evaluate_compression_receipt(&bad_schema), Err(CompressionEvalError::InvalidSchema));

        let unverified = CompressionEvalReceipt {
            license_verified_on_disk: false,
            ..valid_eval_receipt(CompressionPatternKind::Graphify)
        };
        assert_eq!(evaluate_compression_receipt(&unverified), Err(CompressionEvalError::LicenseNotVerifiedOnDisk));

        for bad_lic in ["AGPL-3.0", "GPL-3.0-only", "MIT + No-Claude", "Fermion-Community", "non-commercial", "CC0-1.0"]
        {
            let r = CompressionEvalReceipt {
                spdx_license: bad_lic.to_string(),
                ..valid_eval_receipt(CompressionPatternKind::Caveman)
            };
            assert_eq!(
                evaluate_compression_receipt(&r),
                Err(CompressionEvalError::ForbiddenOrMissingLicense),
                "expected reject for {bad_lic}"
            );
        }

        let enabled =
            CompressionEvalReceipt { default_enabled: true, ..valid_eval_receipt(CompressionPatternKind::Caveman) };
        assert_eq!(evaluate_compression_receipt(&enabled), Err(CompressionEvalError::MustDefaultDisabled));
    }
}
