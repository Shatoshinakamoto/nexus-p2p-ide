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
//! - `NXH-W12-03`: Kai's 4-question Pre-Download Physics & `AirLLM`-trap evaluator
//!   (`T_tok >= active_stream_bytes / min(B_SSD, B_RAM, B_PCIe)`, `2x` split disk warning flagging
//!   `Llama-3.1-405B`, RAM-fit bypass skipping GPU streaming, offline `FlexGen` batch vs interactive
//!   chat; fails closed on non-positive or NaN/Inf inputs).
//! - `NXH-W12-02`: `Nexus-KV2` exact-span SHA-256 byte-anchor verifier (matching positive and
//!   failing negative control; zero `KVBits` code).
//! - `NTI-69`: bounded approval TTL (`<= 900 s`, rejecting `901 s` and `1095 d`) plus single-use
//!   nonce replay rejection (`CWE-294`, `CWE-400`).
//!
//! Security & Engineering controls:
//! - Pure in-memory computation: zero I/O, zero subprocesses, zero background polling (`CCR-5`).
//! - Zero `unsafe`, zero new dependencies, zero `AGPL-3.0`/`KVBits`/non-commercial code.
//! - `CWE-20`, `CWE-79` (plain text only), `CWE-190` (`i128`/checked math), `CWE-208`
//!   (constant-time digest compare), `CWE-294` (replay rejection), `CWE-400`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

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
// NXH-W12-03: Pre-Download Physics & AirLLM-Trap Evaluator (Kai's 4 Questions)
// ---------------------------------------------------------------------------

/// Default benchmark token count used for time-to-complete estimates (Kai's 500-token floor).
pub const PRE_DOWNLOAD_DEFAULT_TARGET_TOKENS: u32 = 500;
/// Maximum allowed target token count in one pre-download physics evaluation (`CWE-400`).
pub const MAX_PRE_DOWNLOAD_TARGET_TOKENS: u32 = 1_000_000;
/// Maximum allowed batch size in one pre-download physics evaluation (`CWE-400`).
pub const MAX_PRE_DOWNLOAD_BATCH_SIZE: u16 = 4_096;
/// Maximum byte length of a model identifier string (`CWE-400`).
pub const MAX_PRE_DOWNLOAD_MODEL_ID_BYTES: usize = 128;
/// Disk split multiplier required while converting/splitting safetensors (`2x` footprint).
pub const DISK_SPLIT_MULTIPLIER: f64 = 2.0;
/// Threshold (SI bytes = 100 GB) above which the `2x` split disk warning is always raised.
pub const LARGE_MODEL_DISK_WARN_BYTES: f64 = 100_000_000_000.0;
/// Streaming decode floor (`s/tok`) above which the `AirLLM` slow-decode trap is flagged.
pub const AIRLLM_SLOW_TOK_SECS_THRESHOLD: f64 = 10.0;

/// Intended execution mode for Kai's 4th question (offline `FlexGen` batch vs interactive chat).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadRunMode {
    InteractiveChat,
    OfflineFlexGenBatch,
}

/// Bottleneck bus selected by `min(B_SSD, B_RAM, B_PCIe)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicsBottleneckBus {
    Ssd,
    Ram,
    Pcie,
}

/// Runner recommendation emitted by [`evaluate_pre_download_physics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedDownloadRunner {
    DirectRamBypass,
    SparseMoeEngine,
    OfflineFlexGenBatch,
    StreamingWarnSlow,
    BlockedInsufficientDisk,
}

/// Strict input for Kai's 4-question Pre-Download Physics & `AirLLM`-trap evaluator (`NXH-W12-03`).
/// All sizes are SI bytes and bandwidths are SI bytes/second (`1 GB = 1_000_000_000 B`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreDownloadPhysicsInput {
    pub model_id: String,
    pub total_model_bytes: f64,
    pub active_stream_bytes: f64,
    pub free_ram_bytes: f64,
    pub free_disk_bytes: f64,
    pub b_ssd_bps: f64,
    pub b_ram_bps: f64,
    pub b_pcie_bps: f64,
    #[serde(default)]
    pub is_sparse_moe: bool,
    #[serde(default)]
    pub engine_supports_sparse_experts: bool,
    pub mode: DownloadRunMode,
    pub target_tokens: u32,
    pub batch_size: u16,
}

/// Evaluated 4-question Pre-Download Physics report (`NXH-W12-03`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreDownloadPhysicsReport {
    pub model_id: String,
    /// Q1: `true` when full weights fit in `free_ram_bytes` (`PR #324` bypass: skip GPU streaming).
    pub fits_in_free_ram: bool,
    pub skip_gpu_streaming: bool,
    /// Q2: effective bytes streamed per token (full weights if MoE lacks sparse-expert loading).
    pub effective_stream_bytes: f64,
    pub bottleneck_bus: PhysicsBottleneckBus,
    pub bottleneck_bandwidth_bps: f64,
    /// Theoretical floor `T_tok >= effective_stream_bytes / min(B_SSD, B_RAM, B_PCIe)` in seconds.
    pub t_tok_floor_secs: f64,
    /// Amortized `s/tok` across `batch_size` (only meaningful for `OfflineFlexGenBatch`).
    pub amortized_t_tok_secs: f64,
    /// Estimated total time in seconds for `target_tokens` at raw `t_tok_floor_secs`.
    pub total_time_secs: f64,
    /// `2x` split disk footprint required during safetensors conversion.
    pub required_split_disk_bytes: f64,
    pub disk_split_sufficient: bool,
    pub disk_split_warning: bool,
    /// Q3: `true` when sparse MoE model runs on an engine without per-expert loading.
    pub sparse_expert_warning: bool,
    /// Q4: `true` when `mode == OfflineFlexGenBatch` (strictly background, `CCR-1`).
    pub offline_batch_only: bool,
    pub flags_405b_trap: bool,
    pub airllm_trap_flagged: bool,
    pub recommended_runner: RecommendedDownloadRunner,
    pub warnings: Vec<String>,
}

/// Fail-closed validation errors for [`evaluate_pre_download_physics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreDownloadPhysicsError {
    InvalidModelId,
    NonPositiveOrNanInput,
    ActiveBytesExceedTotal,
    InvalidTargetTokens,
    InvalidBatchSize,
    NonFiniteDerivedMetric,
}

fn is_finite_positive(v: f64) -> bool {
    v.is_finite() && v > 0.0
}

fn is_finite_non_negative(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

/// Evaluates Kai's 4-question Pre-Download Physics & `AirLLM`-trap check (`NXH-W12-03`).
/// Fails closed on NaN, Inf, non-positive bytes/bandwidths, negative free memory/disk,
/// `active_stream_bytes > total_model_bytes`, or out-of-range token/batch counts.
pub fn evaluate_pre_download_physics(
    input: &PreDownloadPhysicsInput,
) -> Result<PreDownloadPhysicsReport, PreDownloadPhysicsError> {
    if !is_safe_bounded_text(&input.model_id, MAX_PRE_DOWNLOAD_MODEL_ID_BYTES) {
        return Err(PreDownloadPhysicsError::InvalidModelId);
    }
    if !is_finite_positive(input.total_model_bytes)
        || !is_finite_positive(input.active_stream_bytes)
        || !is_finite_positive(input.b_ssd_bps)
        || !is_finite_positive(input.b_ram_bps)
        || !is_finite_positive(input.b_pcie_bps)
        || !is_finite_non_negative(input.free_ram_bytes)
        || !is_finite_non_negative(input.free_disk_bytes)
    {
        return Err(PreDownloadPhysicsError::NonPositiveOrNanInput);
    }
    if input.active_stream_bytes > input.total_model_bytes {
        return Err(PreDownloadPhysicsError::ActiveBytesExceedTotal);
    }
    if input.target_tokens == 0 || input.target_tokens > MAX_PRE_DOWNLOAD_TARGET_TOKENS {
        return Err(PreDownloadPhysicsError::InvalidTargetTokens);
    }
    if input.batch_size == 0 || input.batch_size > MAX_PRE_DOWNLOAD_BATCH_SIZE {
        return Err(PreDownloadPhysicsError::InvalidBatchSize);
    }

    let fits_in_free_ram = input.total_model_bytes <= input.free_ram_bytes;
    let skip_gpu_streaming = fits_in_free_ram;
    // A model held in RAM is not streamed from disk, so the streaming trap does not apply to it.
    let sparse_expert_warning = !fits_in_free_ram && input.is_sparse_moe && !input.engine_supports_sparse_experts;
    let effective_stream_bytes =
        if sparse_expert_warning { input.total_model_bytes } else { input.active_stream_bytes };

    // Held in RAM: tokens are limited by RAM bandwidth, never by the disk or the GPU link.
    let (bottleneck_bus, bottleneck_bandwidth_bps) = if fits_in_free_ram {
        (PhysicsBottleneckBus::Ram, input.b_ram_bps)
    } else if input.b_ssd_bps <= input.b_ram_bps && input.b_ssd_bps <= input.b_pcie_bps {
        (PhysicsBottleneckBus::Ssd, input.b_ssd_bps)
    } else if input.b_pcie_bps <= input.b_ram_bps {
        (PhysicsBottleneckBus::Pcie, input.b_pcie_bps)
    } else {
        (PhysicsBottleneckBus::Ram, input.b_ram_bps)
    };

    let t_tok_floor_secs = effective_stream_bytes / bottleneck_bandwidth_bps;
    let required_split_disk_bytes = input.total_model_bytes * DISK_SPLIT_MULTIPLIER;
    let total_time_secs = t_tok_floor_secs * f64::from(input.target_tokens);
    let amortized_t_tok_secs = t_tok_floor_secs / f64::from(input.batch_size);

    if !t_tok_floor_secs.is_finite()
        || !required_split_disk_bytes.is_finite()
        || !total_time_secs.is_finite()
        || !amortized_t_tok_secs.is_finite()
    {
        return Err(PreDownloadPhysicsError::NonFiniteDerivedMetric);
    }

    let model_lower = input.model_id.to_ascii_lowercase();
    let is_405b = model_lower.contains("405b");
    let disk_split_sufficient = input.free_disk_bytes >= required_split_disk_bytes;
    // Only a model that has to be split for streaming needs twice its size; one that fits in RAM needs one copy.
    let download_fits = input.free_disk_bytes >= input.total_model_bytes;
    let disk_blocked = if fits_in_free_ram { !download_fits } else { !disk_split_sufficient };
    let disk_split_warning =
        disk_blocked || (!fits_in_free_ram && (input.total_model_bytes >= LARGE_MODEL_DISK_WARN_BYTES || is_405b));
    let offline_batch_only = matches!(input.mode, DownloadRunMode::OfflineFlexGenBatch);
    let flags_405b_trap = is_405b && !fits_in_free_ram;
    let airllm_trap_flagged = !fits_in_free_ram
        && (t_tok_floor_secs >= AIRLLM_SLOW_TOK_SECS_THRESHOLD
            || sparse_expert_warning
            || flags_405b_trap
            || !disk_split_sufficient);

    let recommended_runner = if disk_blocked {
        RecommendedDownloadRunner::BlockedInsufficientDisk
    } else if fits_in_free_ram {
        RecommendedDownloadRunner::DirectRamBypass
    } else if offline_batch_only {
        RecommendedDownloadRunner::OfflineFlexGenBatch
    } else if input.is_sparse_moe && input.engine_supports_sparse_experts {
        RecommendedDownloadRunner::SparseMoeEngine
    } else {
        RecommendedDownloadRunner::StreamingWarnSlow
    };

    let mut warnings: Vec<String> = Vec::new();
    if fits_in_free_ram {
        warnings.push(
            "Q1 RAM-fit bypass (PR #324): model fits free RAM; skip GPU/AirLLM streaming and run direct RAM / in-place CPU."
                .to_string(),
        );
    }
    if disk_split_warning && fits_in_free_ram {
        warnings.push("Q2 disk: not enough free disk to download one copy of the model.".to_string());
    } else if disk_split_warning {
        let req_tb = required_split_disk_bytes / 1_000_000_000_000.0;
        let free_tb = input.free_disk_bytes / 1_000_000_000_000.0;
        if flags_405b_trap {
            warnings.push(format!(
                "Q2 2x split disk warning (Llama-3.1-405B trap): requires ~{req_tb:.2} TB free disk during split ({free_tb:.2} TB available)."
            ));
        } else {
            warnings.push(format!(
                "Q2 2x split disk warning: requires ~{req_tb:.2} TB free disk during split ({free_tb:.2} TB available)."
            ));
        }
    }
    if flags_405b_trap || (!fits_in_free_ram && t_tok_floor_secs >= AIRLLM_SLOW_TOK_SECS_THRESHOLD) {
        let total_hrs = total_time_secs / 3_600.0;
        warnings.push(format!(
            "Q2 AirLLM-trap floor: {t_tok_floor_secs:.1} s/tok (~{total_hrs:.1} h for {} tokens) on bottleneck bus.",
            input.target_tokens
        ));
    }
    if sparse_expert_warning {
        warnings.push(
            "Q3 Sparse-MoE trap: engine lacks per-expert loading, so full weights stream every token; prefer sparse-expert runner."
                .to_string(),
        );
    }
    if offline_batch_only {
        warnings.push(format!(
            "Q4 Offline FlexGen batch mode (CCR-1 background only): amortized ~{amortized_t_tok_secs:.2} s/tok at B={}; never foreground interactive chat.",
            input.batch_size
        ));
    } else if !fits_in_free_ram && t_tok_floor_secs >= AIRLLM_SLOW_TOK_SECS_THRESHOLD {
        warnings.push(
            "Q4 Interactive chat discouraged at >=10 s/tok; switch to offline FlexGen batch (CCR-1) or a smaller RAM-fitting model."
                .to_string(),
        );
    }

    Ok(PreDownloadPhysicsReport {
        model_id: input.model_id.trim().to_string(),
        fits_in_free_ram,
        skip_gpu_streaming,
        effective_stream_bytes,
        bottleneck_bus,
        bottleneck_bandwidth_bps,
        t_tok_floor_secs,
        amortized_t_tok_secs,
        total_time_secs,
        required_split_disk_bytes,
        disk_split_sufficient,
        disk_split_warning,
        sparse_expert_warning,
        offline_batch_only,
        flags_405b_trap,
        airllm_trap_flagged,
        recommended_runner,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// NXH-W12-02: Nexus-KV2 Exact-Span SHA-256 Byte-Anchor Verifier
// ---------------------------------------------------------------------------

/// Canonical schema id for `Nexus-KV2` exact-span byte anchors.
pub const NEXUS_KV2_ANCHOR_SCHEMA: &str = "nexus.kv2_span_anchor.v1";
/// Maximum source buffer size accepted by the byte-anchor verifier (`1 MiB`, `CWE-400`).
pub const MAX_KV2_SPAN_SOURCE_BYTES: usize = 1_048_576;

/// Exact-span SHA-256 byte anchor pinning verbatim quotes/edits against lossy KV drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kv2SpanAnchor {
    pub schema: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub expected_sha256: String,
}

/// Verified positive match outcome returned by [`verify_kv2_span_anchor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kv2SpanVerification {
    pub start_byte: usize,
    pub end_byte: usize,
    pub verified_byte_len: usize,
    pub computed_sha256: String,
    pub exact_match: bool,
}

/// Fail-closed validation errors for [`create_kv2_span_anchor`] and [`verify_kv2_span_anchor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kv2AnchorError {
    InvalidSchema,
    SourceTooLarge,
    InvalidByteRange,
    EmptySpan,
    InvalidExpectedDigest,
    DigestMismatch,
}

fn sha256_lower_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn constant_time_equal_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Creates a `Nexus-KV2` exact-span SHA-256 byte anchor over `source_bytes[start_byte..end_byte]`.
pub fn create_kv2_span_anchor(
    source_bytes: &[u8],
    start_byte: usize,
    end_byte: usize,
) -> Result<Kv2SpanAnchor, Kv2AnchorError> {
    if source_bytes.len() > MAX_KV2_SPAN_SOURCE_BYTES {
        return Err(Kv2AnchorError::SourceTooLarge);
    }
    if start_byte > end_byte || end_byte > source_bytes.len() {
        return Err(Kv2AnchorError::InvalidByteRange);
    }
    if start_byte == end_byte {
        return Err(Kv2AnchorError::EmptySpan);
    }
    Ok(Kv2SpanAnchor {
        schema: NEXUS_KV2_ANCHOR_SCHEMA.to_string(),
        start_byte,
        end_byte,
        expected_sha256: sha256_lower_hex(&source_bytes[start_byte..end_byte]),
    })
}

/// Verifies a `Nexus-KV2` exact-span SHA-256 byte anchor in constant time (`CWE-208`).
pub fn verify_kv2_span_anchor(
    source_bytes: &[u8],
    anchor: &Kv2SpanAnchor,
) -> Result<Kv2SpanVerification, Kv2AnchorError> {
    if anchor.schema != NEXUS_KV2_ANCHOR_SCHEMA {
        return Err(Kv2AnchorError::InvalidSchema);
    }
    if source_bytes.len() > MAX_KV2_SPAN_SOURCE_BYTES {
        return Err(Kv2AnchorError::SourceTooLarge);
    }
    if anchor.start_byte > anchor.end_byte || anchor.end_byte > source_bytes.len() {
        return Err(Kv2AnchorError::InvalidByteRange);
    }
    if anchor.start_byte == anchor.end_byte {
        return Err(Kv2AnchorError::EmptySpan);
    }
    if !is_lower_sha256_hex(&anchor.expected_sha256) {
        return Err(Kv2AnchorError::InvalidExpectedDigest);
    }
    let span = &source_bytes[anchor.start_byte..anchor.end_byte];
    let computed_sha256 = sha256_lower_hex(span);
    if !constant_time_equal_bytes(computed_sha256.as_bytes(), anchor.expected_sha256.as_bytes()) {
        return Err(Kv2AnchorError::DigestMismatch);
    }
    Ok(Kv2SpanVerification {
        start_byte: anchor.start_byte,
        end_byte: anchor.end_byte,
        verified_byte_len: span.len(),
        computed_sha256,
        exact_match: true,
    })
}

// ---------------------------------------------------------------------------
// NTI-69: Bounded Approval TTL (<= 900 s) + Single-Use Nonce Replay Guard
// ---------------------------------------------------------------------------

/// Maximum allowed `NTI-69` approval TTL (15 minutes = `900 s`; rejects `901 s` and `1095 d`).
pub const MAX_NTI69_APPROVAL_TTL_SECS: i64 = 900;
/// Maximum byte length allowed for a single-use approval nonce (`CWE-400`).
pub const MAX_NTI69_NONCE_BYTES: usize = 128;
/// Maximum unexpired nonces tracked concurrently before failing closed (`CWE-400`).
pub const MAX_NTI69_CONSUMED_NONCES: usize = 4_096;

/// Validated bounded TTL verdict returned by [`validate_nti69_ttl_window`] and
/// [`Nti69NonceLedger::check_and_consume`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nti69TtlVerdict {
    pub nonce: String,
    pub ttl_secs: i64,
    pub remaining_secs: i64,
    pub expires_at_epoch_s: i64,
}

/// Fail-closed validation errors for `NTI-69` TTL and single-use nonce replay checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nti69TtlError {
    InvalidNonce,
    InvalidTimestamp,
    ApprovalExpired,
    TtlExceedsMax900s { ttl_secs: i64 },
    NonceReplayed,
    NonceCacheFull,
}

fn is_valid_nti69_nonce(nonce: &str) -> bool {
    !nonce.is_empty() && nonce.len() <= MAX_NTI69_NONCE_BYTES && nonce.bytes().all(|b| b.is_ascii_graphic())
}

/// Validates an `NTI-69` approval TTL window (`1..=900 s`, rejecting `901 s` and `1095 d`).
pub fn validate_nti69_ttl_window(
    issued_at_epoch_s: i64,
    expires_at_epoch_s: i64,
    now_epoch_s: i64,
) -> Result<(i64, i64), Nti69TtlError> {
    if issued_at_epoch_s < 0 || expires_at_epoch_s < 0 || now_epoch_s < 0 || issued_at_epoch_s > now_epoch_s {
        return Err(Nti69TtlError::InvalidTimestamp);
    }
    if expires_at_epoch_s <= now_epoch_s {
        return Err(Nti69TtlError::ApprovalExpired);
    }
    let issued_ttl = expires_at_epoch_s.checked_sub(issued_at_epoch_s).ok_or(Nti69TtlError::InvalidTimestamp)?;
    if issued_ttl <= 0 {
        return Err(Nti69TtlError::InvalidTimestamp);
    }
    if issued_ttl > MAX_NTI69_APPROVAL_TTL_SECS {
        return Err(Nti69TtlError::TtlExceedsMax900s { ttl_secs: issued_ttl });
    }
    let remaining_ttl = expires_at_epoch_s.checked_sub(now_epoch_s).ok_or(Nti69TtlError::InvalidTimestamp)?;
    if remaining_ttl > MAX_NTI69_APPROVAL_TTL_SECS {
        return Err(Nti69TtlError::TtlExceedsMax900s { ttl_secs: remaining_ttl });
    }
    Ok((issued_ttl, remaining_ttl))
}

/// Bounded in-memory single-use nonce replay ledger for `NTI-69` approvals (`CWE-294`, `CWE-400`).
#[derive(Debug, Default, Clone)]
pub struct Nti69NonceLedger {
    consumed: BTreeMap<String, i64>,
}

impl Nti69NonceLedger {
    #[must_use]
    pub fn new() -> Self {
        Self { consumed: BTreeMap::new() }
    }

    #[must_use]
    pub fn consumed_len(&self) -> usize {
        self.consumed.len()
    }

    /// Validates TTL (`<= 900 s`), prunes strictly expired nonces, rejects any replay of an
    /// active nonce, and atomically records the nonce as consumed.
    pub fn check_and_consume(
        &mut self,
        nonce: &str,
        issued_at_epoch_s: i64,
        expires_at_epoch_s: i64,
        now_epoch_s: i64,
    ) -> Result<Nti69TtlVerdict, Nti69TtlError> {
        if !is_valid_nti69_nonce(nonce) {
            return Err(Nti69TtlError::InvalidNonce);
        }
        let (ttl_secs, remaining_secs) = validate_nti69_ttl_window(issued_at_epoch_s, expires_at_epoch_s, now_epoch_s)?;

        // Prune strictly expired entries so the cache stays bounded without ever allowing active replay.
        self.consumed.retain(|_, exp| *exp > now_epoch_s);

        if self.consumed.contains_key(nonce) {
            return Err(Nti69TtlError::NonceReplayed);
        }
        if self.consumed.len() >= MAX_NTI69_CONSUMED_NONCES {
            return Err(Nti69TtlError::NonceCacheFull);
        }
        self.consumed.insert(nonce.to_string(), expires_at_epoch_s);
        Ok(Nti69TtlVerdict { nonce: nonce.to_string(), ttl_secs, remaining_secs, expires_at_epoch_s })
    }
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

    #[test]
    fn pre_download_physics_flags_405b_ram_bypass_moe_and_flexgen_batch() {
        // Llama-3.1-405B on PCIe 4.0 laptop (32 GB RAM, 1 TB disk): ~108.9 s/tok, 1.62 TB split blocked.
        let llama_405b = PreDownloadPhysicsInput {
            model_id: "Llama-3.1-405B-BF16".to_string(),
            total_model_bytes: 811_000_000_000.0,
            active_stream_bytes: 811_000_000_000.0,
            free_ram_bytes: 24_000_000_000.0,
            free_disk_bytes: 1_000_000_000_000.0,
            b_ssd_bps: 7_450_000_000.0,
            b_ram_bps: 89_600_000_000.0,
            b_pcie_bps: 15_750_000_000.0,
            is_sparse_moe: false,
            engine_supports_sparse_experts: false,
            mode: DownloadRunMode::InteractiveChat,
            target_tokens: 500,
            batch_size: 1,
        };
        let rep = evaluate_pre_download_physics(&llama_405b).unwrap();
        assert!(!rep.fits_in_free_ram);
        assert!(!rep.skip_gpu_streaming);
        assert!(rep.disk_split_warning);
        assert!(!rep.disk_split_sufficient);
        assert!(rep.flags_405b_trap);
        assert!(rep.airllm_trap_flagged);
        assert_eq!(rep.bottleneck_bus, PhysicsBottleneckBus::Ssd);
        assert_eq!(rep.recommended_runner, RecommendedDownloadRunner::BlockedInsufficientDisk);
        assert!((rep.t_tok_floor_secs - (811.0 / 7.45)).abs() < 1e-6);
        assert!(rep.warnings.iter().any(|w| w.contains("1.62 TB")));

        // RAM-fit bypass skips GPU streaming (PR #324).
        let ram_fit = PreDownloadPhysicsInput {
            model_id: "Qwen2.5-Coder-32B-Q4".to_string(),
            total_model_bytes: 17_600_000_000.0,
            active_stream_bytes: 17_600_000_000.0,
            free_ram_bytes: 24_000_000_000.0,
            free_disk_bytes: 500_000_000_000.0,
            b_ssd_bps: 7_450_000_000.0,
            b_ram_bps: 89_600_000_000.0,
            b_pcie_bps: 15_750_000_000.0,
            is_sparse_moe: false,
            engine_supports_sparse_experts: false,
            mode: DownloadRunMode::InteractiveChat,
            target_tokens: 500,
            batch_size: 1,
        };
        let ram_rep = evaluate_pre_download_physics(&ram_fit).unwrap();
        assert!(ram_rep.fits_in_free_ram);
        assert!(ram_rep.skip_gpu_streaming);
        assert!(!ram_rep.airllm_trap_flagged);
        assert_eq!(ram_rep.recommended_runner, RecommendedDownloadRunner::DirectRamBypass);

        // Sparse MoE without sparse support streams full 688 GB; with support streams 37 GB.
        let moe_no_sparse = PreDownloadPhysicsInput {
            model_id: "DeepSeek-V3-671B-FP8".to_string(),
            total_model_bytes: 688_000_000_000.0,
            active_stream_bytes: 37_000_000_000.0,
            free_ram_bytes: 52_000_000_000.0,
            free_disk_bytes: 2_000_000_000_000.0,
            b_ssd_bps: 7_450_000_000.0,
            b_ram_bps: 102_400_000_000.0,
            b_pcie_bps: 31_500_000_000.0,
            is_sparse_moe: true,
            engine_supports_sparse_experts: false,
            mode: DownloadRunMode::InteractiveChat,
            target_tokens: 500,
            batch_size: 1,
        };
        let moe_bad = evaluate_pre_download_physics(&moe_no_sparse).unwrap();
        assert!(moe_bad.sparse_expert_warning);
        assert!((moe_bad.effective_stream_bytes - 688_000_000_000.0).abs() < 1.0);

        let moe_good = evaluate_pre_download_physics(&PreDownloadPhysicsInput {
            engine_supports_sparse_experts: true,
            ..moe_no_sparse.clone()
        })
        .unwrap();
        assert!(!moe_good.sparse_expert_warning);
        assert!((moe_good.effective_stream_bytes - 37_000_000_000.0).abs() < 1.0);
        assert_eq!(moe_good.recommended_runner, RecommendedDownloadRunner::SparseMoeEngine);

        // Offline FlexGen batch mode amortizes across B=50 while marking offline-only (CCR-1).
        let flexgen = evaluate_pre_download_physics(&PreDownloadPhysicsInput {
            model_id: "CodeLlama-34B-BF16".to_string(),
            total_model_bytes: 68_000_000_000.0,
            active_stream_bytes: 68_000_000_000.0,
            free_ram_bytes: 16_000_000_000.0,
            free_disk_bytes: 500_000_000_000.0,
            b_ssd_bps: 3_500_000_000.0,
            b_ram_bps: 80_000_000_000.0,
            b_pcie_bps: 15_750_000_000.0,
            is_sparse_moe: false,
            engine_supports_sparse_experts: false,
            mode: DownloadRunMode::OfflineFlexGenBatch,
            target_tokens: 500,
            batch_size: 50,
        })
        .unwrap();
        assert!(flexgen.offline_batch_only);
        assert_eq!(flexgen.recommended_runner, RecommendedDownloadRunner::OfflineFlexGenBatch);
        assert!((flexgen.amortized_t_tok_secs - (flexgen.t_tok_floor_secs / 50.0)).abs() < 1e-9);

        // Fail closed on NaN, Inf, zero, negative, and active > total.
        for bad_val in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0] {
            let bad = PreDownloadPhysicsInput { b_ssd_bps: bad_val, ..ram_fit.clone() };
            assert_eq!(evaluate_pre_download_physics(&bad), Err(PreDownloadPhysicsError::NonPositiveOrNanInput));
        }
        let bad_active = PreDownloadPhysicsInput {
            active_stream_bytes: 20_000_000_000.0,
            total_model_bytes: 10_000_000_000.0,
            ..ram_fit.clone()
        };
        assert_eq!(evaluate_pre_download_physics(&bad_active), Err(PreDownloadPhysicsError::ActiveBytesExceedTotal));
        let bad_tokens = PreDownloadPhysicsInput { target_tokens: 0, ..ram_fit.clone() };
        assert_eq!(evaluate_pre_download_physics(&bad_tokens), Err(PreDownloadPhysicsError::InvalidTargetTokens));
        let bad_batch = PreDownloadPhysicsInput { batch_size: 0, ..ram_fit };
        assert_eq!(evaluate_pre_download_physics(&bad_batch), Err(PreDownloadPhysicsError::InvalidBatchSize));
    }

    #[test]
    fn kv2_span_anchor_verifies_positive_and_rejects_tampered_negative() {
        let source = b"prefix exact quote: \"SHA-256 verified\" suffix";
        let start = 21;
        let end = 37;
        assert_eq!(&source[start..end], b"SHA-256 verified");

        let anchor = create_kv2_span_anchor(source, start, end).unwrap();
        assert_eq!(anchor.schema, NEXUS_KV2_ANCHOR_SCHEMA);
        assert_eq!(anchor.expected_sha256.len(), 64);

        let ok = verify_kv2_span_anchor(source, &anchor).unwrap();
        assert!(ok.exact_match);
        assert_eq!(ok.verified_byte_len, end - start);
        assert_eq!(ok.computed_sha256, anchor.expected_sha256);

        // Negative control: 1-byte mutation must fail closed with DigestMismatch.
        let mut tampered = source.to_vec();
        tampered[start] = b's';
        assert_eq!(verify_kv2_span_anchor(&tampered, &anchor), Err(Kv2AnchorError::DigestMismatch));

        // Bounds, empty span, schema, and digest format checks.
        assert_eq!(create_kv2_span_anchor(source, 5, 5), Err(Kv2AnchorError::EmptySpan));
        assert_eq!(create_kv2_span_anchor(source, 10, 5), Err(Kv2AnchorError::InvalidByteRange));
        assert_eq!(create_kv2_span_anchor(source, 0, source.len() + 1), Err(Kv2AnchorError::InvalidByteRange));
        let bad_schema = Kv2SpanAnchor { schema: "wrong.v0".to_string(), ..anchor.clone() };
        assert_eq!(verify_kv2_span_anchor(source, &bad_schema), Err(Kv2AnchorError::InvalidSchema));
        let bad_digest = Kv2SpanAnchor { expected_sha256: "ABCD".to_string(), ..anchor };
        assert_eq!(verify_kv2_span_anchor(source, &bad_digest), Err(Kv2AnchorError::InvalidExpectedDigest));
        // Standard NIST vector parity check for "abc".
        let abc = create_kv2_span_anchor(b"abc", 0, 3).unwrap();
        assert_eq!(abc.expected_sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn nti69_ttl_and_nonce_ledger_enforce_900s_cap_and_reject_replays() {
        let now = 1_798_814_000_i64;
        let mut ledger = Nti69NonceLedger::new();

        // Exact 900 s boundary succeeds once, replay fails closed.
        let ok = ledger.check_and_consume("n-w11-0001", now, now + 900, now).unwrap();
        assert_eq!(ok.ttl_secs, 900);
        assert_eq!(ok.remaining_secs, 900);
        assert_eq!(ledger.consumed_len(), 1);
        assert_eq!(ledger.check_and_consume("n-w11-0001", now, now + 600, now), Err(Nti69TtlError::NonceReplayed));

        // 901 s and 1095 d (94_608_000 s) strictly rejected.
        assert_eq!(
            ledger.check_and_consume("n-w11-901", now, now + 901, now),
            Err(Nti69TtlError::TtlExceedsMax900s { ttl_secs: 901 })
        );
        let ttl_1095d = 1_095_i64 * 86_400;
        assert_eq!(
            ledger.check_and_consume("n-w11-1095d", now, now + ttl_1095d, now),
            Err(Nti69TtlError::TtlExceedsMax900s { ttl_secs: ttl_1095d })
        );
        // Backdated issued_at stretching total TTL to 901 s also rejected.
        assert_eq!(
            ledger.check_and_consume("n-w11-backdate", now - 1, now + 900, now),
            Err(Nti69TtlError::TtlExceedsMax900s { ttl_secs: 901 })
        );
        // Expired and invalid timestamps / nonces fail closed.
        assert_eq!(ledger.check_and_consume("n-w11-exp", now - 10, now, now), Err(Nti69TtlError::ApprovalExpired));
        assert_eq!(ledger.check_and_consume("n-w11-fut", now + 5, now + 60, now), Err(Nti69TtlError::InvalidTimestamp));
        assert_eq!(ledger.check_and_consume("", now, now + 60, now), Err(Nti69TtlError::InvalidNonce));
        assert_eq!(ledger.check_and_consume("bad nonce", now, now + 60, now), Err(Nti69TtlError::InvalidNonce));

        // Once expired past `expires_at`, pruning drops old entry to keep memory bounded (`CWE-400`).
        let ok2 = ledger.check_and_consume("n-w11-0002", now + 901, now + 1_200, now + 901).unwrap();
        assert_eq!(ok2.ttl_secs, 299);
        assert_eq!(ledger.consumed_len(), 1);
    }

    #[test]
    fn a_model_that_fits_in_ram_needs_one_copy_on_disk_and_is_limited_by_ram() {
        let input = PreDownloadPhysicsInput {
            model_id: "small-7b".into(),
            total_model_bytes: 8e9,
            active_stream_bytes: 8e9,
            free_ram_bytes: 32e9,
            free_disk_bytes: 12e9,
            b_ssd_bps: 3e9,
            b_ram_bps: 50e9,
            b_pcie_bps: 16e9,
            mode: DownloadRunMode::InteractiveChat,
            target_tokens: 500,
            batch_size: 1,
            is_sparse_moe: false,
            engine_supports_sparse_experts: false,
        };
        let out = evaluate_pre_download_physics(&input).unwrap();
        assert_eq!(out.recommended_runner, RecommendedDownloadRunner::DirectRamBypass);
        assert_eq!(out.bottleneck_bus, PhysicsBottleneckBus::Ram);
        assert!(!out.disk_split_warning);
        let full = evaluate_pre_download_physics(&PreDownloadPhysicsInput { free_disk_bytes: 7e9, ..input }).unwrap();
        assert_eq!(full.recommended_runner, RecommendedDownloadRunner::BlockedInsufficientDisk);
    }
}
