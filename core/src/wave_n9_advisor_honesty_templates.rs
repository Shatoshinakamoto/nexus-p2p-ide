//! `wave_n9_advisor_honesty_templates.rs` -- Wave N9 pure in-memory helpers for NEXUS P2P IDE:
//!
//! - `NXH-W8-03`: Fail-closed Route C `verification-handoff.json` honesty validation (`<= 64 KiB`,
//!   `#[serde(deny_unknown_fields)]`, strict anti-spoofing preventing `"sandbox_verified_only"` or
//!   unverified/failed compiler runs from claiming `"verified_native"`).
//! - `NXH-W9-02`: Hardware / model / KV advisor matrix (`8 / 16 / 24 / 48+ GB` tiers, `FLM-05`
//!   `1 GiB` free OS RAM floor, honest 4-bucket KV breakdown, non-QAT `Q4_0` refusal for
//!   `ExactQuoteRag`, Gemma 4 `Q8_0` `3x` drift, `LastKV` `1.81x-2.5x` TTFT/prefill slowdown,
//!   Agnes `CWE-94` GGUF-only + `39/44/17` factual hallucination rate, and lossy KV-helper
//!   `95%->45%` quote drop warnings).
//! - `NXH-W9-09`: Curated opt-in starter-pack prompt template registry (verified `MIT` upstream
//!   repos, `default_enabled: false`, `requires_nti69_approval: true`, `auto_download: false`) and
//!   strict fail-closed license gate (`validate_prompt_template_license`).
//!
//! Security & Engineering controls:
//! - Pure in-memory computation: zero I/O, zero subprocesses, zero background polling (`CCR-5`).
//! - Zero `unsafe`, zero new dependencies, zero `AGPL-3.0`/`KVBits`/non-commercial code.
//! - `CWE-20`, `CWE-79` (plain text only), `CWE-94`, `CWE-190` (saturating math), `CWE-400`.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// NXH-W8-03: Route C handoff honesty & anti-spoofing
// ---------------------------------------------------------------------------

/// Canonical schema id for Route C verification handoff records.
pub const ROUTE_C_HANDOFF_SCHEMA: &str = "nexus.route_c.verification_handoff.v1";
/// Maximum accepted JSON payload size for Route C handoff validation (`64 KiB`, `CWE-400`).
pub const MAX_ROUTE_C_HANDOFF_BYTES: usize = 64 * 1024;
/// Maximum allowed count of check entries in `checks_passed`.
pub const MAX_ROUTE_C_CHECKS: usize = 128;
/// Maximum byte length of metadata identifier strings (`run_id`, `repo_name`, `compiler_id`).
pub const MAX_ROUTE_C_ID_BYTES: usize = 128;

/// Distinct honesty badges separating sandbox-only runs from native compiler runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCBadge {
    SandboxVerifiedOnly,
    VerifiedNative,
}

impl RouteCBadge {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SandboxVerifiedOnly => "sandbox_verified_only",
            Self::VerifiedNative => "verified_native",
        }
    }

    #[must_use]
    pub fn display_label(self) -> &'static str {
        match self {
            Self::SandboxVerifiedOnly => "Sandbox Verified Only (not native)",
            Self::VerifiedNative => "Verified Native",
        }
    }

    #[must_use]
    pub fn is_native_verified(self) -> bool {
        matches!(self, Self::VerifiedNative)
    }
}

/// Strict Route C handoff payload (`#[serde(deny_unknown_fields)]`, `CWE-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteCHandoffHonesty {
    pub schema: String,
    pub verification_status: String,
    pub sandbox_only: bool,
    pub compiler_id: String,
    #[serde(default)]
    pub native_compiler_exit_code: Option<i32>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub repo_name: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub checks_passed: Vec<String>,
}

/// Validated Route C handoff result combining the parsed record and authoritative badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedRouteCHandoff {
    pub badge: RouteCBadge,
    pub display_label: &'static str,
    pub native_verified: bool,
    pub handoff: RouteCHandoffHonesty,
}

/// Fail-closed validation errors for [`validate_route_c_handoff_honesty`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCHandoffError {
    EmptyPayload,
    PayloadTooLarge,
    InvalidJson,
    InvalidSchema,
    UnknownVerificationStatus,
    InvalidMetadataField,
    InvalidArtifactDigest,
    TooManyChecks,
    SandboxCannotClaimNative,
    MissingCompilerId,
    NativeCompilerDidNotSucceed,
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_safe_bounded_text(s: &str, max_bytes: usize) -> bool {
    s.len() <= max_bytes && !s.chars().any(char::is_control)
}

fn validate_optional_id(value: Option<&str>) -> Result<(), RouteCHandoffError> {
    if let Some(s) = value {
        if s.trim().is_empty() || !is_safe_bounded_text(s, MAX_ROUTE_C_ID_BYTES) {
            return Err(RouteCHandoffError::InvalidMetadataField);
        }
    }
    Ok(())
}

/// Validates raw `verification-handoff.json` bytes with bounded size, strict schema,
/// `#[serde(deny_unknown_fields)]`, and fail-closed anti-spoofing rules (`NXH-W8-03`).
pub fn validate_route_c_handoff_honesty(json_bytes: &[u8]) -> Result<ValidatedRouteCHandoff, RouteCHandoffError> {
    if json_bytes.is_empty() {
        return Err(RouteCHandoffError::EmptyPayload);
    }
    if json_bytes.len() > MAX_ROUTE_C_HANDOFF_BYTES {
        return Err(RouteCHandoffError::PayloadTooLarge);
    }
    let handoff: RouteCHandoffHonesty =
        serde_json::from_slice(json_bytes).map_err(|_| RouteCHandoffError::InvalidJson)?;

    if handoff.schema != ROUTE_C_HANDOFF_SCHEMA {
        return Err(RouteCHandoffError::InvalidSchema);
    }
    if !is_safe_bounded_text(&handoff.compiler_id, MAX_ROUTE_C_ID_BYTES) {
        return Err(RouteCHandoffError::InvalidMetadataField);
    }
    validate_optional_id(handoff.run_id.as_deref())?;
    validate_optional_id(handoff.repo_name.as_deref())?;

    if let Some(digest) = &handoff.artifact_sha256 {
        if !is_lower_hex_sha256(digest) {
            return Err(RouteCHandoffError::InvalidArtifactDigest);
        }
    }
    if handoff.checks_passed.len() > MAX_ROUTE_C_CHECKS {
        return Err(RouteCHandoffError::TooManyChecks);
    }
    for check in &handoff.checks_passed {
        if check.trim().is_empty() || !is_safe_bounded_text(check, MAX_ROUTE_C_ID_BYTES) {
            return Err(RouteCHandoffError::InvalidMetadataField);
        }
    }

    let badge = match handoff.verification_status.as_str() {
        "sandbox_verified_only" => RouteCBadge::SandboxVerifiedOnly,
        "verified_native" => {
            if handoff.sandbox_only {
                return Err(RouteCHandoffError::SandboxCannotClaimNative);
            }
            if handoff.compiler_id.trim().is_empty() {
                return Err(RouteCHandoffError::MissingCompilerId);
            }
            if handoff.native_compiler_exit_code != Some(0) {
                return Err(RouteCHandoffError::NativeCompilerDidNotSucceed);
            }
            RouteCBadge::VerifiedNative
        }
        _ => return Err(RouteCHandoffError::UnknownVerificationStatus),
    };

    Ok(ValidatedRouteCHandoff {
        badge,
        display_label: badge.display_label(),
        native_verified: badge.is_native_verified(),
        handoff,
    })
}

// ---------------------------------------------------------------------------
// NXH-W9-02: Hardware / Model / KV Advisor Matrix
// ---------------------------------------------------------------------------

/// `FLM-05` minimum free OS RAM floor (MiB).
pub const FLM05_MIN_FREE_OS_RAM_MIB: u64 = 1024;
/// `FLM-05` minimum free OS RAM floor (bytes, `1 GiB`).
pub const FLM05_MIN_FREE_OS_RAM_BYTES: u64 = 1024 * 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

/// Target IDE workload selected via picker (`CCR-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdeWorkload {
    Chat,
    Coding,
    MultiAgent,
    LongContextRag,
    ExactQuoteRag,
    FactualQa,
}

/// KV-cache quantization / retention strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KvQuantChoice {
    Fp16,
    Bf16,
    Q8_0,
    Q4_0NonQat,
    Q4_0Qat,
    LastKvOptIn,
}

/// Hardware memory tier derived from primary accelerator VRAM (or system RAM on CPU/iGPU hosts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryTier {
    Below8Gb,
    Tier8Gb,
    Tier16Gb,
    Tier24Gb,
    Tier48GbPlus,
}

/// Honest 4-bucket KV memory accounting (`ashhart/HKV/issues/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FourBucketKvBudget {
    pub weights_bytes: u64,
    pub ssm_bytes: u64,
    pub hot_kv_bytes: u64,
    pub cold_ssd_bytes: u64,
}

impl FourBucketKvBudget {
    #[must_use]
    pub fn total_live_ram_vram_bytes(&self) -> u64 {
        self.weights_bytes.saturating_add(self.ssm_bytes).saturating_add(self.hot_kv_bytes)
    }

    pub fn validate_honest(&self) -> Result<(), IdeKvAdviceError> {
        if self.weights_bytes == 0 || self.hot_kv_bytes == 0 {
            return Err(IdeKvAdviceError::DishonestKvBudget);
        }
        Ok(())
    }
}

/// Host hardware and task inputs for [`advise_local_hardware_kv`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdeHardwareProfile {
    /// Dedicated VRAM in MiB (`0` for CPU/iGPU-only laptops).
    pub vram_mib: u64,
    /// Total system RAM in MiB.
    pub system_ram_mib: u64,
    /// Currently free OS RAM in MiB (enforces `FLM-05` >= `1024 MiB`).
    pub free_os_ram_mib: u64,
    /// Available fast NVMe bytes for cold SSD KV tiering (`0` if unavailable).
    #[serde(default)]
    pub nvme_free_bytes: u64,
    /// Primary task selected by the user.
    pub workload: IdeWorkload,
    /// Optional explicit KV quant requested by the user.
    #[serde(default)]
    pub requested_kv_quant: Option<KvQuantChoice>,
    /// Optional model family hint (e.g. `"gemma-4"`, `"agnes-3.1-flash"`, `"qwen-4"`).
    #[serde(default)]
    pub model_family_hint: Option<String>,
    /// Opt-in flag for clean-room `LastKV` (`MIT` ref); defaults to `false`.
    #[serde(default)]
    pub enable_last_kv_opt_in: bool,
    /// Whether caller attempted to enable a lossy KV-helper sidecar (`KVBits`-class, quarantined).
    #[serde(default)]
    pub enable_lossy_kv_helper: bool,
    /// Whether caller attempted to load a custom Python plugin (`trust_remote_code`, `CWE-94`).
    #[serde(default)]
    pub request_custom_python_plugin: bool,
    /// Optional desired context window in tokens (`0` uses tier default).
    #[serde(default)]
    pub target_context_tokens: u32,
}

/// Read-only recommendation produced by [`advise_local_hardware_kv`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdeKvAdvice {
    pub tier: MemoryTier,
    pub workload: IdeWorkload,
    pub flm05_ram_floor_ok: bool,
    pub os_ram_floor_bytes: u64,
    pub recommended_model: String,
    pub recommended_kv_quant: KvQuantChoice,
    pub recommended_offload_flags: Vec<String>,
    pub recommended_max_context_tokens: u32,
    pub four_bucket_kv: FourBucketKvBudget,
    pub last_kv_opt_in_default_off: bool,
    pub lossy_kv_helper_blocked: bool,
    pub refuses_custom_python_plugin: bool,
    pub warnings: Vec<String>,
    pub advice_is_read_only: bool,
}

/// Fail-closed refusal errors for [`advise_local_hardware_kv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdeKvAdviceError {
    InvalidMemoryProfile,
    Flm05RamFloorViolated { free_os_ram_mib: u64, required_mib: u64 },
    NonQatQ4RefusedForExactQuoteRag,
    DishonestKvBudget,
}

fn classify_memory_tier(profile: &IdeHardwareProfile) -> MemoryTier {
    let primary_mib = if profile.vram_mib > 0 { profile.vram_mib } else { profile.system_ram_mib };
    if primary_mib >= 46_080 {
        MemoryTier::Tier48GbPlus
    } else if primary_mib >= 22_528 {
        MemoryTier::Tier24Gb
    } else if primary_mib >= 14_336 {
        MemoryTier::Tier16Gb
    } else if primary_mib >= 7_168 {
        MemoryTier::Tier8Gb
    } else {
        MemoryTier::Below8Gb
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_ascii_lowercase().contains(needle)
}

/// Produces a read-only hardware/model/KV recommendation enforcing `FLM-05` (`1 GiB` free OS RAM),
/// honest 4-bucket KV accounting, and Video 34-39 safety/accuracy warnings (`NXH-W9-02`).
pub fn advise_local_hardware_kv(profile: &IdeHardwareProfile) -> Result<IdeKvAdvice, IdeKvAdviceError> {
    if profile.system_ram_mib == 0 && profile.vram_mib == 0 {
        return Err(IdeKvAdviceError::InvalidMemoryProfile);
    }
    if profile.free_os_ram_mib < FLM05_MIN_FREE_OS_RAM_MIB {
        return Err(IdeKvAdviceError::Flm05RamFloorViolated {
            free_os_ram_mib: profile.free_os_ram_mib,
            required_mib: FLM05_MIN_FREE_OS_RAM_MIB,
        });
    }
    if profile.workload == IdeWorkload::ExactQuoteRag && profile.requested_kv_quant == Some(KvQuantChoice::Q4_0NonQat) {
        return Err(IdeKvAdviceError::NonQatQ4RefusedForExactQuoteRag);
    }

    let tier = classify_memory_tier(profile);
    let hint = profile.model_family_hint.as_deref().unwrap_or("");
    let hint_is_gemma4 = contains_ci(hint, "gemma-4") || contains_ci(hint, "gemma4") || contains_ci(hint, "gemma 4");
    let hint_is_agnes = contains_ci(hint, "agnes");

    let mut warnings: Vec<String> = Vec::new();
    let mut offload_flags: Vec<String> = Vec::new();
    let mut refuses_custom_python_plugin = false;
    let mut lossy_kv_helper_blocked = false;

    let (recommended_model, mut recommended_kv_quant, recommended_max_context_tokens, mut four_bucket_kv) = match tier {
        MemoryTier::Below8Gb => {
            offload_flags.push("--load-run-unload".to_string());
            warnings.push(
                "Host memory is below the 8 GB tier: keep models <= 3B Q4_K_M and cap context <= 8K to preserve FLM-05 1 GiB free OS RAM."
                    .to_string(),
            );
            (
                "<= 3B Q4_K_M (CPU/iGPU, load->run->unload)".to_string(),
                KvQuantChoice::Fp16,
                8_192,
                FourBucketKvBudget {
                    weights_bytes: 2 * GIB,
                    ssm_bytes: 128 * MIB,
                    hot_kv_bytes: 256 * MIB,
                    cold_ssd_bytes: 0,
                },
            )
        }
        MemoryTier::Tier8Gb => {
            offload_flags.push("--load-run-unload".to_string());
            warnings.push(
                "8 GB tier: do NOT attach a 0.4-0.8 GB lossy KV-helper sidecar (net memory loss below ~3,100 tokens on small 4-bit models)."
                    .to_string(),
            );
            (
                "<= 4B Q4_K_M or small Dory 2.0-class looped model".to_string(),
                KvQuantChoice::Fp16,
                16_384,
                FourBucketKvBudget {
                    weights_bytes: 2_600 * MIB,
                    ssm_bytes: 256 * MIB,
                    hot_kv_bytes: 512 * MIB,
                    cold_ssd_bytes: 0,
                },
            )
        }
        MemoryTier::Tier16Gb => {
            let can_offload_moe = profile.system_ram_mib >= 24_576;
            if can_offload_moe {
                offload_flags.push("--n-cpu-moe 30".to_string());
                offload_flags.push("per_layer_token_embd.weight=CPU".to_string());
            }
            let model = if can_offload_moe {
                if hint_is_agnes && !matches!(profile.workload, IdeWorkload::ExactQuoteRag | IdeWorkload::FactualQa) {
                    "Agnes 3.1 Flash GGUF (MoE CPU offload; CWE-94 GGUF-only)".to_string()
                } else {
                    "Qwen 4 35B-A3B class (Q4_K_M, MoE CPU offload)".to_string()
                }
            } else {
                "<= 8B Q4_K_M (single-GPU/unified safe fit)".to_string()
            };
            let weights_bytes = if can_offload_moe { 20 * GIB } else { 5 * GIB };
            let cold_ssd_bytes = if matches!(profile.workload, IdeWorkload::LongContextRag | IdeWorkload::ExactQuoteRag)
            {
                profile.nvme_free_bytes.min(4 * GIB)
            } else {
                0
            };
            (
                model,
                KvQuantChoice::Q8_0,
                if matches!(profile.workload, IdeWorkload::LongContextRag | IdeWorkload::ExactQuoteRag) {
                    100_000
                } else {
                    65_536
                },
                FourBucketKvBudget { weights_bytes, ssm_bytes: 512 * MIB, hot_kv_bytes: 2 * GIB, cold_ssd_bytes },
            )
        }
        MemoryTier::Tier24Gb => {
            let (model, kv_q, max_ctx) = match profile.workload {
                IdeWorkload::Coding if hint_is_agnes => {
                    offload_flags.push("--n-cpu-moe 10".to_string());
                    offload_flags.push("per_layer_token_embd.weight=CPU".to_string());
                    ("Agnes 3.1 Flash GGUF (--n-cpu-moe 10, GGUF-only)".to_string(), KvQuantChoice::Q8_0, 100_000)
                }
                IdeWorkload::LongContextRag => {
                    ("Glimmer 1.5 / Qwen 4 35B-A3B (sparse/GQA KV)".to_string(), KvQuantChoice::Bf16, 131_072)
                }
                IdeWorkload::ExactQuoteRag | IdeWorkload::FactualQa => {
                    ("Qwen 4 35B-A3B (calibrated abstention 18/16/65)".to_string(), KvQuantChoice::Bf16, 131_072)
                }
                _ => ("Qwen 4 35B-A3B class (FP16/Q8_0 KV)".to_string(), KvQuantChoice::Q8_0, 100_000),
            };
            let cold_ssd_bytes = if matches!(profile.workload, IdeWorkload::LongContextRag | IdeWorkload::ExactQuoteRag)
            {
                profile.nvme_free_bytes.min(8 * GIB)
            } else {
                0
            };
            (
                model,
                kv_q,
                max_ctx,
                FourBucketKvBudget { weights_bytes: 20 * GIB, ssm_bytes: GIB, hot_kv_bytes: 2 * GIB, cold_ssd_bytes },
            )
        }
        MemoryTier::Tier48GbPlus => {
            let (model, kv_q, max_ctx) = match profile.workload {
                IdeWorkload::MultiAgent => {
                    offload_flags.push("--shared-prefix-gqa".to_string());
                    offload_flags.push("--k-pool-isolated".to_string());
                    warnings.push(
                        "Multi-agent server tier: isolate Dory 2.0 loop-count k-pools (never mix k=1 and k=4: 173->67 tok/s) and report StrideKV s=2 realistically (+34%-66% vs ShadowKV)."
                            .to_string(),
                    );
                    ("Qwen 4 35B-A3B / shared-prefix GQA batch pool".to_string(), KvQuantChoice::Bf16, 262_144)
                }
                IdeWorkload::ExactQuoteRag | IdeWorkload::FactualQa => {
                    ("Qwen 4 35B-A3B (BF16 KV, calibrated abstention)".to_string(), KvQuantChoice::Bf16, 262_144)
                }
                _ => ("Qwen 4 35B-A3B / llama.cpp-compatible GQA server".to_string(), KvQuantChoice::Bf16, 262_144),
            };
            let cold_ssd_bytes = if matches!(
                profile.workload,
                IdeWorkload::LongContextRag | IdeWorkload::ExactQuoteRag | IdeWorkload::MultiAgent
            ) {
                profile.nvme_free_bytes.min(16 * GIB)
            } else {
                0
            };
            (
                model,
                kv_q,
                max_ctx,
                FourBucketKvBudget {
                    weights_bytes: 20 * GIB,
                    ssm_bytes: 2 * GIB,
                    hot_kv_bytes: 4 * GIB,
                    cold_ssd_bytes,
                },
            )
        }
    };

    // Never allow ExactQuoteRag to fall back to quantized KV unless explicitly verified FP16/BF16.
    if profile.workload == IdeWorkload::ExactQuoteRag {
        recommended_kv_quant = KvQuantChoice::Bf16;
        warnings.push(
            "ExactQuoteRag: disable lossy KV helpers (95%->45% verbatim quote drop) and non-QAT Q4_0 KV (0/10 needles)."
                .to_string(),
        );
    }

    // Honor explicit safe KV request where compatible, or warn on known regressions.
    if let Some(req) = profile.requested_kv_quant {
        match req {
            KvQuantChoice::Q4_0NonQat => {
                warnings.push(
                    "Non-QAT Q4_0 KV warned: dropped to 0/10 needles in Video 38 testing and lagged Qwen 4 (99->51 tok/s); preferring higher precision."
                        .to_string(),
                );
            }
            KvQuantChoice::Q8_0 if hint_is_gemma4 => {
                recommended_kv_quant = KvQuantChoice::Bf16;
                warnings.push(
                    "Gemma 4 Q8_0 KV warning: 3x drift reported; falling back to BF16/FP16 KV until verified."
                        .to_string(),
                );
            }
            KvQuantChoice::Fp16 | KvQuantChoice::Bf16 | KvQuantChoice::Q8_0 | KvQuantChoice::Q4_0Qat => {
                recommended_kv_quant = req;
            }
            KvQuantChoice::LastKvOptIn => {}
        }
    }

    // Always surface Gemma 4 Q8_0 3x drift warning when Gemma 4 is selected or hinted with Q8_0.
    if hint_is_gemma4
        && (recommended_kv_quant == KvQuantChoice::Q8_0 || profile.requested_kv_quant == Some(KvQuantChoice::Q8_0))
    {
        recommended_kv_quant = KvQuantChoice::Bf16;
        if !warnings.iter().any(|w| w.contains("Gemma 4 Q8_0")) {
            warnings.push("Gemma 4 Q8_0 KV warning: 3x drift reported; use BF16/FP16 KV instead.".to_string());
        }
    }

    // LastKV opt-in warning (always default OFF).
    let wants_last_kv = profile.enable_last_kv_opt_in || profile.requested_kv_quant == Some(KvQuantChoice::LastKvOptIn);
    if wants_last_kv {
        recommended_kv_quant = KvQuantChoice::LastKvOptIn;
        four_bucket_kv.hot_kv_bytes = (four_bucket_kv.hot_kv_bytes / 8).max(128 * MIB);
        warnings.push(
            "LastKV opt-in (MIT ref, default OFF): adds 1.81x-2.5x TTFT/prefill slowdown (3.14->5.69 s @ 1x H100 B=1 128K; 2.3x-2.5x video-cited prefill penalty) and suite_d_kl drift caveat on 1/15 agent_vision."
                .to_string(),
        );
        if profile.target_context_tokens < 100_000 {
            warnings.push(
                "LastKV is intended only when 100K-1M context exceeds VRAM; prefer switching to a GQA/sparse-KV model first."
                    .to_string(),
            );
        }
    }

    // Agnes 3.1 Flash CWE-94 GGUF-only & 39/44/17 factual hallucination warning.
    if hint_is_agnes || contains_ci(&recommended_model, "agnes") || profile.request_custom_python_plugin {
        refuses_custom_python_plugin = true;
        warnings.push(
            "Agnes / custom plugin safety (CWE-94): GGUF-only execution allowed (custom trust_remote_code Python plugins refused). Agnes 3.1 Flash shows 39/44/17 factual hallucination rate (2.75x more wrong answers vs Qwen 4 18/16/65)."
                .to_string(),
        );
    }

    // Lossy KV-helper quarantine warning (KVBits-class).
    if profile.enable_lossy_kv_helper {
        lossy_kv_helper_blocked = true;
        warnings.push(
            "Lossy KV-helper blocked (KVBits-class, quarantined non-OSI MIT + No-Claude): 95%->45% verbatim quote drop and 0.4-0.8 GB helper overhead."
                .to_string(),
        );
    }

    four_bucket_kv.validate_honest()?;

    Ok(IdeKvAdvice {
        tier,
        workload: profile.workload,
        flm05_ram_floor_ok: true,
        os_ram_floor_bytes: FLM05_MIN_FREE_OS_RAM_BYTES,
        recommended_model,
        recommended_kv_quant,
        recommended_offload_flags: offload_flags,
        recommended_max_context_tokens,
        four_bucket_kv,
        last_kv_opt_in_default_off: true,
        lossy_kv_helper_blocked,
        refuses_custom_python_plugin,
        warnings,
        advice_is_read_only: true,
    })
}

// ---------------------------------------------------------------------------
// NXH-W9-09: Curated opt-in starter-pack templates & license gate
// ---------------------------------------------------------------------------

/// Verified opt-in prompt-pack template descriptor (`NXH-W9-09`, `CCR-2`, `CCR-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterPackTemplate {
    pub id: String,
    pub repo_slug: String,
    pub title: String,
    pub category: String,
    pub spdx_license: String,
    pub upstream_url: String,
    pub prompt_summary: String,
    /// Must always remain `false` (opt-in only, zero silent installs).
    pub default_enabled: bool,
    /// Must always remain `true` (`NTI-69` human approval gate before use/install).
    pub requires_nti69_approval: bool,
    /// Must always remain `false` (zero silent network downloads).
    pub auto_download: bool,
}

/// Fail-closed license and safety errors for [`validate_prompt_template_license`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateLicenseError {
    CopyleftOrAgplRejected,
    UnlicensedTemplateRejected,
    NonCommercialRejected,
    DiscriminatoryLicenseRejected,
    MissingSpdxLicense,
    UnsupportedSpdxLicense,
    InvalidUpstreamUrl,
    MustDefaultDisabled,
    MustRequireNti69Approval,
    AutoDownloadForbidden,
}

/// Returns the curated Wave N9 starter-pack prompt template registry.
/// All entries reference verified on-disk `MIT` repos from Video 34 (`Of4xDlQJ5_4`),
/// with `default_enabled: false`, `requires_nti69_approval: true`, and `auto_download: false`.
#[must_use]
pub fn starter_pack_template_registry() -> Vec<StarterPackTemplate> {
    vec![
        StarterPackTemplate {
            id: "superpowers".to_string(),
            repo_slug: "obra/superpowers".to_string(),
            title: "Superpowers Workflow Pattern".to_string(),
            category: "coding".to_string(),
            spdx_license: "MIT".to_string(),
            upstream_url: "https://github.com/obra/superpowers".to_string(),
            prompt_summary: "Opt-in structured planning, TDD, and subagent verification prompt checklist.".to_string(),
            default_enabled: false,
            requires_nti69_approval: true,
            auto_download: false,
        },
        StarterPackTemplate {
            id: "agent-skills".to_string(),
            repo_slug: "addyosmani/agent-skills".to_string(),
            title: "Agent Engineering Skills".to_string(),
            category: "coding".to_string(),
            spdx_license: "MIT".to_string(),
            upstream_url: "https://github.com/addyosmani/agent-skills".to_string(),
            prompt_summary: "Opt-in concise engineering review and quality-checklist prompt patterns.".to_string(),
            default_enabled: false,
            requires_nti69_approval: true,
            auto_download: false,
        },
        StarterPackTemplate {
            id: "diagram-design".to_string(),
            repo_slug: "cathrynlavery/diagram-design".to_string(),
            title: "Diagram Design Pattern".to_string(),
            category: "design".to_string(),
            spdx_license: "MIT".to_string(),
            upstream_url: "https://github.com/cathrynlavery/diagram-design".to_string(),
            prompt_summary: "Opt-in architecture and flow-diagram clarity prompt pattern.".to_string(),
            default_enabled: false,
            requires_nti69_approval: true,
            auto_download: false,
        },
        StarterPackTemplate {
            id: "ui-ux-pro-max-skill".to_string(),
            repo_slug: "nextlevelbuilder/ui-ux-pro-max-skill".to_string(),
            title: "UI/UX Pro Max Review".to_string(),
            category: "design".to_string(),
            spdx_license: "MIT".to_string(),
            upstream_url: "https://github.com/nextlevelbuilder/ui-ux-pro-max-skill".to_string(),
            prompt_summary: "Opt-in accessibility, contrast, and layout critique prompt pattern.".to_string(),
            default_enabled: false,
            requires_nti69_approval: true,
            auto_download: false,
        },
        StarterPackTemplate {
            id: "humanizer".to_string(),
            repo_slug: "blader/humanizer".to_string(),
            title: "Humanizer Writing Pass".to_string(),
            category: "writing".to_string(),
            spdx_license: "MIT".to_string(),
            upstream_url: "https://github.com/blader/humanizer".to_string(),
            prompt_summary: "Opt-in editing pass removing boilerplate prose and clarifying tone.".to_string(),
            default_enabled: false,
            requires_nti69_approval: true,
            auto_download: false,
        },
        StarterPackTemplate {
            id: "i-have-adhd".to_string(),
            repo_slug: "ayghri/i-have-adhd".to_string(),
            title: "Focused Digest Format".to_string(),
            category: "writing".to_string(),
            spdx_license: "MIT".to_string(),
            upstream_url: "https://github.com/ayghri/i-have-adhd".to_string(),
            prompt_summary: "Opt-in scannable action-first summary prompt format.".to_string(),
            default_enabled: false,
            requires_nti69_approval: true,
            auto_download: false,
        },
    ]
}

fn is_allowed_permissive_spdx(spdx_trimmed: &str) -> bool {
    matches!(spdx_trimmed, "MIT" | "Apache-2.0" | "MIT OR Apache-2.0" | "Apache-2.0 OR MIT")
}

fn is_valid_https_upstream_url(url: &str) -> bool {
    if !url.starts_with("https://") || url.len() > 256 {
        return false;
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    if url.contains("..") || url.contains('@') {
        return false;
    }
    let rest = &url["https://".len()..];
    match rest.split_once('/') {
        Some((host, path)) => !host.is_empty() && host.contains('.') && !path.is_empty(),
        None => false,
    }
}

/// Strictly validates license, provenance URL, and `NTI-69` opt-in guardrails for a
/// starter-pack prompt template (`NXH-W9-09`).
///
/// Hard-rejects:
/// - `AGPL-3.0`, `GPL`, `LGPL`, `SSPL`, `OpenMontage`
/// - missing/unlicensed entries (including `doc-coauthoring`)
/// - `non-commercial`, `LittleBit`, `Fermion-Community`
/// - `MIT + No-Claude`, `KVBits` (`arXiv:2612.40502`)
pub fn validate_prompt_template_license(template: &StarterPackTemplate) -> Result<(), TemplateLicenseError> {
    let combined = format!(
        "{} {} {} {} {} {}",
        template.id,
        template.repo_slug,
        template.title,
        template.spdx_license,
        template.upstream_url,
        template.prompt_summary
    )
    .to_ascii_lowercase();

    for token in ["agpl", "gpl", "lgpl", "sspl", "openmontage"] {
        if combined.contains(token) {
            return Err(TemplateLicenseError::CopyleftOrAgplRejected);
        }
    }
    for token in ["doc-coauthoring", "doc_coauthoring"] {
        if combined.contains(token) {
            return Err(TemplateLicenseError::UnlicensedTemplateRejected);
        }
    }
    for token in [
        "non-commercial",
        "noncommercial",
        "cc-by-nc",
        "littlebit",
        "fermion-community",
        "fermion community",
        "closed-source",
        "proprietary",
    ] {
        if combined.contains(token) {
            return Err(TemplateLicenseError::NonCommercialRejected);
        }
    }
    for token in ["no-claude", "no claude", "kvbits", "2612.40502"] {
        if combined.contains(token) {
            return Err(TemplateLicenseError::DiscriminatoryLicenseRejected);
        }
    }

    let spdx = template.spdx_license.trim();
    if spdx.is_empty()
        || matches!(spdx.to_ascii_lowercase().as_str(), "none" | "null" | "unlicensed" | "noassertion" | "unknown")
    {
        return Err(TemplateLicenseError::MissingSpdxLicense);
    }
    if !is_allowed_permissive_spdx(spdx) {
        return Err(TemplateLicenseError::UnsupportedSpdxLicense);
    }

    if !is_valid_https_upstream_url(&template.upstream_url) {
        return Err(TemplateLicenseError::InvalidUpstreamUrl);
    }
    if template.default_enabled {
        return Err(TemplateLicenseError::MustDefaultDisabled);
    }
    if !template.requires_nti69_approval {
        return Err(TemplateLicenseError::MustRequireNti69Approval);
    }
    if template.auto_download {
        return Err(TemplateLicenseError::AutoDownloadForbidden);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_sandbox_handoff_json() -> String {
        serde_json::json!({
            "schema": ROUTE_C_HANDOFF_SCHEMA,
            "verification_status": "sandbox_verified_only",
            "sandbox_only": true,
            "compiler_id": "blood-sandbox-0.0.28",
            "native_compiler_exit_code": null,
            "run_id": "run-w9-01",
            "repo_name": "nexus-p2p-ide",
            "artifact_sha256": "a".repeat(64),
            "checks_passed": ["syntax_check"]
        })
        .to_string()
    }

    fn valid_native_handoff_json() -> String {
        serde_json::json!({
            "schema": ROUTE_C_HANDOFF_SCHEMA,
            "verification_status": "verified_native",
            "sandbox_only": false,
            "compiler_id": "rustc-1.99.1",
            "native_compiler_exit_code": 0,
            "run_id": "run-w9-native-01",
            "repo_name": "nexus-p2p-ide",
            "artifact_sha256": "b".repeat(64),
            "checks_passed": ["cargo_test", "cargo_clippy"]
        })
        .to_string()
    }

    fn base_profile(vram_mib: u64, system_ram_mib: u64, workload: IdeWorkload) -> IdeHardwareProfile {
        IdeHardwareProfile {
            vram_mib,
            system_ram_mib,
            free_os_ram_mib: 4096,
            nvme_free_bytes: 64 * GIB,
            workload,
            requested_kv_quant: None,
            model_family_hint: None,
            enable_last_kv_opt_in: false,
            enable_lossy_kv_helper: false,
            request_custom_python_plugin: false,
            target_context_tokens: 0,
        }
    }

    #[test]
    fn route_c_handoff_maps_distinct_badges_and_rejects_spoofing() {
        let sandbox = validate_route_c_handoff_honesty(valid_sandbox_handoff_json().as_bytes()).unwrap();
        assert_eq!(sandbox.badge, RouteCBadge::SandboxVerifiedOnly);
        assert!(!sandbox.native_verified);
        assert_eq!(sandbox.badge.as_str(), "sandbox_verified_only");

        let native = validate_route_c_handoff_honesty(valid_native_handoff_json().as_bytes()).unwrap();
        assert_eq!(native.badge, RouteCBadge::VerifiedNative);
        assert!(native.native_verified);
        assert_eq!(native.badge.as_str(), "verified_native");
        assert_ne!(sandbox.badge, native.badge);

        // Empty and oversized (> 64 KiB) rejected.
        assert_eq!(validate_route_c_handoff_honesty(b""), Err(RouteCHandoffError::EmptyPayload));
        let huge = vec![b' '; MAX_ROUTE_C_HANDOFF_BYTES + 1];
        assert_eq!(validate_route_c_handoff_honesty(&huge), Err(RouteCHandoffError::PayloadTooLarge));

        // Unknown field rejected (`deny_unknown_fields`).
        let mut with_extra: serde_json::Value = serde_json::from_str(&valid_native_handoff_json()).unwrap();
        with_extra["evil_extra"] = serde_json::json!(true);
        assert_eq!(
            validate_route_c_handoff_honesty(with_extra.to_string().as_bytes()),
            Err(RouteCHandoffError::InvalidJson)
        );

        // Wrong schema rejected.
        let mut bad_schema: serde_json::Value = serde_json::from_str(&valid_native_handoff_json()).unwrap();
        bad_schema["schema"] = serde_json::json!("nexus.route_c.fake.v9");
        assert_eq!(
            validate_route_c_handoff_honesty(bad_schema.to_string().as_bytes()),
            Err(RouteCHandoffError::InvalidSchema)
        );

        // Spoof 1: sandbox_only == true claiming verified_native.
        let mut spoof_sandbox: serde_json::Value = serde_json::from_str(&valid_native_handoff_json()).unwrap();
        spoof_sandbox["sandbox_only"] = serde_json::json!(true);
        assert_eq!(
            validate_route_c_handoff_honesty(spoof_sandbox.to_string().as_bytes()),
            Err(RouteCHandoffError::SandboxCannotClaimNative)
        );

        // Spoof 2: empty / whitespace compiler_id claiming verified_native.
        let mut spoof_compiler: serde_json::Value = serde_json::from_str(&valid_native_handoff_json()).unwrap();
        spoof_compiler["compiler_id"] = serde_json::json!("   ");
        assert_eq!(
            validate_route_c_handoff_honesty(spoof_compiler.to_string().as_bytes()),
            Err(RouteCHandoffError::MissingCompilerId)
        );

        // Spoof 3: missing / non-zero exit code claiming verified_native.
        let mut spoof_none_exit: serde_json::Value = serde_json::from_str(&valid_native_handoff_json()).unwrap();
        spoof_none_exit["native_compiler_exit_code"] = serde_json::Value::Null;
        assert_eq!(
            validate_route_c_handoff_honesty(spoof_none_exit.to_string().as_bytes()),
            Err(RouteCHandoffError::NativeCompilerDidNotSucceed)
        );
        let mut spoof_bad_exit: serde_json::Value = serde_json::from_str(&valid_native_handoff_json()).unwrap();
        spoof_bad_exit["native_compiler_exit_code"] = serde_json::json!(1);
        assert_eq!(
            validate_route_c_handoff_honesty(spoof_bad_exit.to_string().as_bytes()),
            Err(RouteCHandoffError::NativeCompilerDidNotSucceed)
        );

        // Uppercase or invalid digest rejected.
        let mut bad_sha: serde_json::Value = serde_json::from_str(&valid_native_handoff_json()).unwrap();
        bad_sha["artifact_sha256"] = serde_json::json!("A".repeat(64));
        assert_eq!(
            validate_route_c_handoff_honesty(bad_sha.to_string().as_bytes()),
            Err(RouteCHandoffError::InvalidArtifactDigest)
        );

        // Unknown verification_status rejected.
        let mut bad_status: serde_json::Value = serde_json::from_str(&valid_sandbox_handoff_json()).unwrap();
        bad_status["verification_status"] = serde_json::json!("almost_native");
        assert_eq!(
            validate_route_c_handoff_honesty(bad_status.to_string().as_bytes()),
            Err(RouteCHandoffError::UnknownVerificationStatus)
        );
    }

    #[test]
    fn hardware_kv_advisor_covers_all_tiers_floor_and_honest_buckets() {
        let low_ram = IdeHardwareProfile { free_os_ram_mib: 1023, ..base_profile(0, 8192, IdeWorkload::Chat) };
        assert_eq!(
            advise_local_hardware_kv(&low_ram),
            Err(IdeKvAdviceError::Flm05RamFloorViolated { free_os_ram_mib: 1023, required_mib: 1024 })
        );

        let zero_mem = IdeHardwareProfile { free_os_ram_mib: 2048, ..base_profile(0, 0, IdeWorkload::Chat) };
        assert_eq!(advise_local_hardware_kv(&zero_mem), Err(IdeKvAdviceError::InvalidMemoryProfile));

        let t8 = advise_local_hardware_kv(&base_profile(0, 8192, IdeWorkload::Chat)).unwrap();
        assert_eq!(t8.tier, MemoryTier::Tier8Gb);
        assert!(t8.flm05_ram_floor_ok);
        assert!(t8.four_bucket_kv.validate_honest().is_ok());
        assert!(t8.advice_is_read_only);
        assert!(t8.last_kv_opt_in_default_off);

        let t16 = advise_local_hardware_kv(&base_profile(16_384, 32_768, IdeWorkload::Coding)).unwrap();
        assert_eq!(t16.tier, MemoryTier::Tier16Gb);
        assert!(t16.recommended_offload_flags.iter().any(|f| f == "--n-cpu-moe 30"));
        assert!(t16.four_bucket_kv.weights_bytes > 0 && t16.four_bucket_kv.hot_kv_bytes > 0);

        let t24 = advise_local_hardware_kv(&base_profile(24_576, 65_536, IdeWorkload::LongContextRag)).unwrap();
        assert_eq!(t24.tier, MemoryTier::Tier24Gb);
        assert!(t24.four_bucket_kv.cold_ssd_bytes > 0);

        let t48 = advise_local_hardware_kv(&base_profile(49_152, 131_072, IdeWorkload::MultiAgent)).unwrap();
        assert_eq!(t48.tier, MemoryTier::Tier48GbPlus);
        assert!(t48.recommended_offload_flags.iter().any(|f| f == "--k-pool-isolated"));
        assert!(t48.warnings.iter().any(|w| w.contains("173->67")));
    }

    #[test]
    fn hardware_kv_advisor_refuses_q4_exact_quote_and_emits_all_caveat_warnings() {
        let bad_rag = IdeHardwareProfile {
            requested_kv_quant: Some(KvQuantChoice::Q4_0NonQat),
            ..base_profile(24_576, 65_536, IdeWorkload::ExactQuoteRag)
        };
        assert_eq!(advise_local_hardware_kv(&bad_rag), Err(IdeKvAdviceError::NonQatQ4RefusedForExactQuoteRag));

        let all_warnings = IdeHardwareProfile {
            requested_kv_quant: Some(KvQuantChoice::Q8_0),
            model_family_hint: Some("gemma-4 + agnes-3.1-flash".to_string()),
            enable_last_kv_opt_in: true,
            enable_lossy_kv_helper: true,
            request_custom_python_plugin: true,
            target_context_tokens: 131_072,
            ..base_profile(24_576, 65_536, IdeWorkload::ExactQuoteRag)
        };
        let advice = advise_local_hardware_kv(&all_warnings).unwrap();
        assert!(advice.refuses_custom_python_plugin);
        assert!(advice.lossy_kv_helper_blocked);
        assert!(advice.warnings.iter().any(|w| w.contains("Gemma 4 Q8_0") && w.contains("3x")));
        assert!(advice.warnings.iter().any(|w| w.contains("LastKV") && w.contains("1.81x-2.5x")));
        assert!(advice.warnings.iter().any(|w| w.contains("CWE-94") && w.contains("39/44/17")));
        assert!(advice.warnings.iter().any(|w| w.contains("95%->45%")));
    }

    #[test]
    fn starter_pack_registry_is_clean_and_license_gate_rejects_bad_entries() {
        let reg = starter_pack_template_registry();
        assert_eq!(reg.len(), 6);
        let ids: Vec<&str> = reg.iter().map(|t| t.id.as_str()).collect();
        for expected in
            ["superpowers", "agent-skills", "diagram-design", "ui-ux-pro-max-skill", "humanizer", "i-have-adhd"]
        {
            assert!(ids.contains(&expected), "missing {expected}");
        }
        for tmpl in &reg {
            assert!(!tmpl.default_enabled);
            assert!(tmpl.requires_nti69_approval);
            assert!(!tmpl.auto_download);
            assert!(validate_prompt_template_license(tmpl).is_ok(), "failed on {}", tmpl.id);
        }

        let mut agpl = reg[0].clone();
        agpl.spdx_license = "AGPL-3.0".to_string();
        assert_eq!(validate_prompt_template_license(&agpl), Err(TemplateLicenseError::CopyleftOrAgplRejected));

        let mut gpl = reg[0].clone();
        gpl.spdx_license = "GPL-3.0-only".to_string();
        assert_eq!(validate_prompt_template_license(&gpl), Err(TemplateLicenseError::CopyleftOrAgplRejected));

        let mut open_montage = reg[0].clone();
        open_montage.repo_slug = "OpenMontageInc/OpenMontage".to_string();
        assert_eq!(validate_prompt_template_license(&open_montage), Err(TemplateLicenseError::CopyleftOrAgplRejected));

        let mut missing_spdx = reg[0].clone();
        missing_spdx.spdx_license = "   ".to_string();
        assert_eq!(validate_prompt_template_license(&missing_spdx), Err(TemplateLicenseError::MissingSpdxLicense));

        let mut doc_co = reg[0].clone();
        doc_co.id = "doc-coauthoring".to_string();
        assert_eq!(validate_prompt_template_license(&doc_co), Err(TemplateLicenseError::UnlicensedTemplateRejected));

        let mut non_comm = reg[0].clone();
        non_comm.spdx_license = "MIT non-commercial".to_string();
        assert_eq!(validate_prompt_template_license(&non_comm), Err(TemplateLicenseError::NonCommercialRejected));

        let mut little_bit = reg[0].clone();
        little_bit.repo_slug = "samsung/LittleBit".to_string();
        assert_eq!(validate_prompt_template_license(&little_bit), Err(TemplateLicenseError::NonCommercialRejected));

        let mut fermion = reg[0].clone();
        fermion.spdx_license = "Fermion-Community-1.1".to_string();
        assert_eq!(validate_prompt_template_license(&fermion), Err(TemplateLicenseError::NonCommercialRejected));

        let mut no_claude = reg[0].clone();
        no_claude.spdx_license = "MIT + No-Claude".to_string();
        assert_eq!(
            validate_prompt_template_license(&no_claude),
            Err(TemplateLicenseError::DiscriminatoryLicenseRejected)
        );

        let mut kvbits = reg[0].clone();
        kvbits.repo_slug = "example/KVBits".to_string();
        assert_eq!(validate_prompt_template_license(&kvbits), Err(TemplateLicenseError::DiscriminatoryLicenseRejected));

        let mut bad_url = reg[0].clone();
        bad_url.upstream_url = "http://github.com/obra/superpowers".to_string();
        assert_eq!(validate_prompt_template_license(&bad_url), Err(TemplateLicenseError::InvalidUpstreamUrl));

        let mut enabled = reg[0].clone();
        enabled.default_enabled = true;
        assert_eq!(validate_prompt_template_license(&enabled), Err(TemplateLicenseError::MustDefaultDisabled));

        let mut no_nti69 = reg[0].clone();
        no_nti69.requires_nti69_approval = false;
        assert_eq!(validate_prompt_template_license(&no_nti69), Err(TemplateLicenseError::MustRequireNti69Approval));

        let mut auto_dl = reg[0].clone();
        auto_dl.auto_download = true;
        assert_eq!(validate_prompt_template_license(&auto_dl), Err(TemplateLicenseError::AutoDownloadForbidden));
    }
}
