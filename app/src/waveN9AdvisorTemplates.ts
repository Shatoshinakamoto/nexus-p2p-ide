/**
 * waveN9AdvisorTemplates.ts -- pure UI view-model helpers and strict validators
 * mirroring `core/src/wave_n9_advisor_honesty_templates.rs`:
 *   - NXH-W8-03: Fail-closed Route C `verification-handoff.json` honesty validation
 *   - NXH-W9-02: Hardware / model / KV advisor matrix (`FLM-05` 1 GiB floor, 4-bucket KV)
 *   - NXH-W9-09: Curated opt-in starter-pack prompt templates & license gate
 *
 * Security: hints/view-model only. `p2p-ide-core` remains authoritative (CWE-20, CWE-602).
 * Everything returned is plain text for React text nodes (CWE-79). Zero background timers (CCR-5).
 * Zero external dependencies, zero `AGPL-3.0`/`KVBits`/non-commercial code.
 */

export const ROUTE_C_HANDOFF_SCHEMA = "nexus.route_c.verification_handoff.v1";
export const MAX_ROUTE_C_HANDOFF_BYTES = 65_536;
export const MAX_ROUTE_C_CHECKS = 128;
export const MAX_ROUTE_C_ID_BYTES = 128;
export const FLM05_MIN_FREE_OS_RAM_MIB = 1024;
export const FLM05_MIN_FREE_OS_RAM_BYTES = 1024 * 1024 * 1024;

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

const utf8Encoder = new TextEncoder();
const LOWER_SHA256_RE = /^[0-9a-f]{64}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const ALLOWED_HANDOFF_KEYS = new Set([
  "schema",
  "verification_status",
  "sandbox_only",
  "compiler_id",
  "native_compiler_exit_code",
  "run_id",
  "repo_name",
  "artifact_sha256",
  "checks_passed",
]);

export type RouteCBadge = "sandbox_verified_only" | "verified_native";

export interface RouteCHandoffHonesty {
  schema: string;
  verification_status: string;
  sandbox_only: boolean;
  compiler_id: string;
  native_compiler_exit_code?: number | null;
  run_id?: string | null;
  repo_name?: string | null;
  artifact_sha256?: string | null;
  checks_passed?: string[];
}

export interface ValidatedRouteCHandoff {
  badge: RouteCBadge;
  display_label: string;
  native_verified: boolean;
  handoff: RouteCHandoffHonesty;
}

export type RouteCHandoffError =
  | "empty_payload"
  | "payload_too_large"
  | "invalid_json"
  | "invalid_schema"
  | "unknown_verification_status"
  | "invalid_metadata_field"
  | "invalid_artifact_digest"
  | "too_many_checks"
  | "sandbox_cannot_claim_native"
  | "missing_compiler_id"
  | "native_compiler_did_not_succeed";

export type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };

/** Plain-text label distinguishing sandbox-only checks from native compiler runs. */
export function routeCBadgeLabel(badge: RouteCBadge): string {
  return badge === "verified_native"
    ? "Verified Native"
    : "Sandbox Verified Only (not native)";
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSafeBoundedText(value: string, maxBytes: number): boolean {
  return utf8Encoder.encode(value).byteLength <= maxBytes && !CONTROL_CHAR_RE.test(value);
}

function isValidOptionalId(value: unknown): boolean {
  if (value === undefined || value === null) return true;
  return typeof value === "string" && value.trim().length > 0 && isSafeBoundedText(value, MAX_ROUTE_C_ID_BYTES);
}

/** Validates raw `verification-handoff.json` text with fail-closed anti-spoofing (NXH-W8-03). */
export function validateRouteCHandoffHonesty(
  rawJson: string,
): Result<ValidatedRouteCHandoff, RouteCHandoffError> {
  const byteLen = utf8Encoder.encode(rawJson).byteLength;
  if (byteLen === 0) return { ok: false, error: "empty_payload" };
  if (byteLen > MAX_ROUTE_C_HANDOFF_BYTES) return { ok: false, error: "payload_too_large" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: "invalid_json" };
  }
  if (!isPlainRecord(parsed)) return { ok: false, error: "invalid_json" };

  for (const key of Object.keys(parsed)) {
    if (!ALLOWED_HANDOFF_KEYS.has(key)) {
      return { ok: false, error: "invalid_json" };
    }
  }

  const schema = parsed.schema;
  const verificationStatus = parsed.verification_status;
  const sandboxOnly = parsed.sandbox_only;
  const compilerId = parsed.compiler_id;
  const exitCode = parsed.native_compiler_exit_code;

  if (
    typeof schema !== "string" ||
    typeof verificationStatus !== "string" ||
    typeof sandboxOnly !== "boolean" ||
    typeof compilerId !== "string"
  ) {
    return { ok: false, error: "invalid_json" };
  }
  if (
    exitCode !== undefined &&
    exitCode !== null &&
    (typeof exitCode !== "number" ||
      !Number.isInteger(exitCode) ||
      exitCode < -2_147_483_648 ||
      exitCode > 2_147_483_647)
  ) {
    return { ok: false, error: "invalid_json" };
  }

  if (schema !== ROUTE_C_HANDOFF_SCHEMA) {
    return { ok: false, error: "invalid_schema" };
  }
  if (!isSafeBoundedText(compilerId, MAX_ROUTE_C_ID_BYTES)) {
    return { ok: false, error: "invalid_metadata_field" };
  }
  if (!isValidOptionalId(parsed.run_id) || !isValidOptionalId(parsed.repo_name)) {
    return { ok: false, error: "invalid_metadata_field" };
  }

  const artifactSha = parsed.artifact_sha256;
  if (artifactSha !== undefined && artifactSha !== null) {
    if (typeof artifactSha !== "string" || !LOWER_SHA256_RE.test(artifactSha)) {
      return { ok: false, error: "invalid_artifact_digest" };
    }
  }

  const rawChecks = parsed.checks_passed;
  let checksPassed: string[] = [];
  if (rawChecks !== undefined) {
    if (!Array.isArray(rawChecks)) return { ok: false, error: "invalid_json" };
    if (rawChecks.length > MAX_ROUTE_C_CHECKS) return { ok: false, error: "too_many_checks" };
    for (const item of rawChecks) {
      if (
        typeof item !== "string" ||
        item.trim().length === 0 ||
        !isSafeBoundedText(item, MAX_ROUTE_C_ID_BYTES)
      ) {
        return { ok: false, error: "invalid_metadata_field" };
      }
    }
    checksPassed = rawChecks;
  }

  let badge: RouteCBadge;
  if (verificationStatus === "sandbox_verified_only") {
    badge = "sandbox_verified_only";
  } else if (verificationStatus === "verified_native") {
    if (sandboxOnly) return { ok: false, error: "sandbox_cannot_claim_native" };
    if (compilerId.trim().length === 0) return { ok: false, error: "missing_compiler_id" };
    if (exitCode !== 0) return { ok: false, error: "native_compiler_did_not_succeed" };
    badge = "verified_native";
  } else {
    return { ok: false, error: "unknown_verification_status" };
  }

  return {
    ok: true,
    value: {
      badge,
      display_label: routeCBadgeLabel(badge),
      native_verified: badge === "verified_native",
      handoff: {
        schema,
        verification_status: verificationStatus,
        sandbox_only: sandboxOnly,
        compiler_id: compilerId,
        native_compiler_exit_code: exitCode ?? null,
        run_id: (parsed.run_id as string | null | undefined) ?? null,
        repo_name: (parsed.repo_name as string | null | undefined) ?? null,
        artifact_sha256: (artifactSha as string | null | undefined) ?? null,
        checks_passed: checksPassed,
      },
    },
  };
}

// ---------------------------------------------------------------------------
// NXH-W9-02: Hardware / Model / KV Advisor Matrix
// ---------------------------------------------------------------------------

export type IdeWorkload =
  | "chat"
  | "coding"
  | "multi_agent"
  | "long_context_rag"
  | "exact_quote_rag"
  | "factual_qa";

export type KvQuantChoice =
  | "fp16"
  | "bf16"
  | "q8_0"
  | "q4_0_non_qat"
  | "q4_0_qat"
  | "last_kv_opt_in";

export type MemoryTier =
  | "below_8_gb"
  | "tier_8_gb"
  | "tier_16_gb"
  | "tier_24_gb"
  | "tier_48_gb_plus";

export interface FourBucketKvBudget {
  weights_bytes: number;
  ssm_bytes: number;
  hot_kv_bytes: number;
  cold_ssd_bytes: number;
}

export interface IdeHardwareProfile {
  vram_mib: number;
  system_ram_mib: number;
  free_os_ram_mib: number;
  nvme_free_bytes?: number;
  workload: IdeWorkload;
  requested_kv_quant?: KvQuantChoice | null;
  model_family_hint?: string | null;
  enable_last_kv_opt_in?: boolean;
  enable_lossy_kv_helper?: boolean;
  request_custom_python_plugin?: boolean;
  target_context_tokens?: number;
}

export interface IdeKvAdvice {
  tier: MemoryTier;
  workload: IdeWorkload;
  flm05_ram_floor_ok: true;
  os_ram_floor_bytes: number;
  recommended_model: string;
  recommended_kv_quant: KvQuantChoice;
  recommended_offload_flags: string[];
  recommended_max_context_tokens: number;
  four_bucket_kv: FourBucketKvBudget;
  last_kv_opt_in_default_off: true;
  lossy_kv_helper_blocked: boolean;
  refuses_custom_python_plugin: boolean;
  warnings: string[];
  advice_is_read_only: true;
}

export type IdeKvAdviceError =
  | "invalid_memory_profile"
  | "flm05_ram_floor_violated"
  | "non_qat_q4_refused_for_exact_quote_rag"
  | "dishonest_kv_budget";

function isNonNegativeFinite(value: number): boolean {
  return Number.isFinite(value) && value >= 0;
}

function classifyMemoryTier(profile: IdeHardwareProfile): MemoryTier {
  const primaryMib = profile.vram_mib > 0 ? profile.vram_mib : profile.system_ram_mib;
  if (primaryMib >= 46_080) return "tier_48_gb_plus";
  if (primaryMib >= 22_528) return "tier_24_gb";
  if (primaryMib >= 14_336) return "tier_16_gb";
  if (primaryMib >= 7_168) return "tier_8_gb";
  return "below_8_gb";
}

/** Pure read-only hardware/model/KV advisor enforcing FLM-05 and Video 34-39 caveats (NXH-W9-02). */
export function adviseLocalHardwareKv(
  profile: IdeHardwareProfile,
): Result<IdeKvAdvice, IdeKvAdviceError> {
  const nvmeFree = profile.nvme_free_bytes ?? 0;
  if (
    !isNonNegativeFinite(profile.vram_mib) ||
    !isNonNegativeFinite(profile.system_ram_mib) ||
    !isNonNegativeFinite(profile.free_os_ram_mib) ||
    !isNonNegativeFinite(nvmeFree) ||
    (profile.system_ram_mib === 0 && profile.vram_mib === 0)
  ) {
    return { ok: false, error: "invalid_memory_profile" };
  }
  if (profile.free_os_ram_mib < FLM05_MIN_FREE_OS_RAM_MIB) {
    return { ok: false, error: "flm05_ram_floor_violated" };
  }
  if (
    profile.workload === "exact_quote_rag" &&
    profile.requested_kv_quant === "q4_0_non_qat"
  ) {
    return { ok: false, error: "non_qat_q4_refused_for_exact_quote_rag" };
  }

  const tier = classifyMemoryTier(profile);
  const hint = (profile.model_family_hint ?? "").toLowerCase();
  const hintIsGemma4 =
    hint.includes("gemma-4") || hint.includes("gemma4") || hint.includes("gemma 4");
  const hintIsAgnes = hint.includes("agnes");

  const warnings: string[] = [];
  const offloadFlags: string[] = [];
  let refusesCustomPythonPlugin = false;
  let lossyKvHelperBlocked = false;

  let recommendedModel: string;
  let recommendedKvQuant: KvQuantChoice;
  let recommendedMaxContextTokens: number;
  let fourBucketKv: FourBucketKvBudget;

  if (tier === "below_8_gb") {
    offloadFlags.push("--load-run-unload");
    warnings.push(
      "Host memory is below the 8 GB tier: keep models <= 3B Q4_K_M and cap context <= 8K to preserve FLM-05 1 GiB free OS RAM.",
    );
    recommendedModel = "<= 3B Q4_K_M (CPU/iGPU, load->run->unload)";
    recommendedKvQuant = "fp16";
    recommendedMaxContextTokens = 8_192;
    fourBucketKv = {
      weights_bytes: 2 * GIB,
      ssm_bytes: 128 * MIB,
      hot_kv_bytes: 256 * MIB,
      cold_ssd_bytes: 0,
    };
  } else if (tier === "tier_8_gb") {
    offloadFlags.push("--load-run-unload");
    warnings.push(
      "8 GB tier: do NOT attach a 0.4-0.8 GB lossy KV-helper sidecar (net memory loss below ~3,100 tokens on small 4-bit models).",
    );
    recommendedModel = "<= 4B Q4_K_M or small Dory 2.0-class looped model";
    recommendedKvQuant = "fp16";
    recommendedMaxContextTokens = 16_384;
    fourBucketKv = {
      weights_bytes: 2_600 * MIB,
      ssm_bytes: 256 * MIB,
      hot_kv_bytes: 512 * MIB,
      cold_ssd_bytes: 0,
    };
  } else if (tier === "tier_16_gb") {
    const canOffloadMoe = profile.system_ram_mib >= 24_576;
    if (canOffloadMoe) {
      offloadFlags.push("--n-cpu-moe 30", "per_layer_token_embd.weight=CPU");
    }
    recommendedModel = canOffloadMoe
      ? hintIsAgnes &&
        profile.workload !== "exact_quote_rag" &&
        profile.workload !== "factual_qa"
        ? "Agnes 3.1 Flash GGUF (MoE CPU offload; CWE-94 GGUF-only)"
        : "Qwen 4 35B-A3B class (Q4_K_M, MoE CPU offload)"
      : "<= 8B Q4_K_M (single-GPU/unified safe fit)";
    recommendedKvQuant = "q8_0";
    const isLong =
      profile.workload === "long_context_rag" || profile.workload === "exact_quote_rag";
    recommendedMaxContextTokens = isLong ? 100_000 : 65_536;
    fourBucketKv = {
      weights_bytes: canOffloadMoe ? 20 * GIB : 5 * GIB,
      ssm_bytes: 512 * MIB,
      hot_kv_bytes: 2 * GIB,
      cold_ssd_bytes: isLong ? Math.min(nvmeFree, 4 * GIB) : 0,
    };
  } else if (tier === "tier_24_gb") {
    const isLong =
      profile.workload === "long_context_rag" || profile.workload === "exact_quote_rag";
    if (profile.workload === "coding" && hintIsAgnes) {
      offloadFlags.push("--n-cpu-moe 10", "per_layer_token_embd.weight=CPU");
      recommendedModel = "Agnes 3.1 Flash GGUF (--n-cpu-moe 10, GGUF-only)";
      recommendedKvQuant = "q8_0";
      recommendedMaxContextTokens = 100_000;
    } else if (profile.workload === "long_context_rag") {
      recommendedModel = "Glimmer 1.5 / Qwen 4 35B-A3B (sparse/GQA KV)";
      recommendedKvQuant = "bf16";
      recommendedMaxContextTokens = 131_072;
    } else if (
      profile.workload === "exact_quote_rag" ||
      profile.workload === "factual_qa"
    ) {
      recommendedModel = "Qwen 4 35B-A3B (calibrated abstention 18/16/65)";
      recommendedKvQuant = "bf16";
      recommendedMaxContextTokens = 131_072;
    } else {
      recommendedModel = "Qwen 4 35B-A3B class (FP16/Q8_0 KV)";
      recommendedKvQuant = "q8_0";
      recommendedMaxContextTokens = 100_000;
    }
    fourBucketKv = {
      weights_bytes: 20 * GIB,
      ssm_bytes: 1 * GIB,
      hot_kv_bytes: 2 * GIB,
      cold_ssd_bytes: isLong ? Math.min(nvmeFree, 8 * GIB) : 0,
    };
  } else {
    if (profile.workload === "multi_agent") {
      offloadFlags.push("--shared-prefix-gqa", "--k-pool-isolated");
      warnings.push(
        "Multi-agent server tier: isolate Dory 2.0 loop-count k-pools (never mix k=1 and k=4: 173->67 tok/s) and report StrideKV s=2 realistically (+34%-66% vs ShadowKV).",
      );
      recommendedModel = "Qwen 4 35B-A3B / shared-prefix GQA batch pool";
    } else if (
      profile.workload === "exact_quote_rag" ||
      profile.workload === "factual_qa"
    ) {
      recommendedModel = "Qwen 4 35B-A3B (BF16 KV, calibrated abstention)";
    } else {
      recommendedModel = "Qwen 4 35B-A3B / llama.cpp-compatible GQA server";
    }
    recommendedKvQuant = "bf16";
    recommendedMaxContextTokens = 262_144;
    const usesCold =
      profile.workload === "long_context_rag" ||
      profile.workload === "exact_quote_rag" ||
      profile.workload === "multi_agent";
    fourBucketKv = {
      weights_bytes: 20 * GIB,
      ssm_bytes: 2 * GIB,
      hot_kv_bytes: 4 * GIB,
      cold_ssd_bytes: usesCold ? Math.min(nvmeFree, 16 * GIB) : 0,
    };
  }

  if (profile.workload === "exact_quote_rag") {
    recommendedKvQuant = "bf16";
    warnings.push(
      "ExactQuoteRag: disable lossy KV helpers (95%->45% verbatim quote drop) and non-QAT Q4_0 KV (0/10 needles).",
    );
  }

  const req = profile.requested_kv_quant;
  if (req === "q4_0_non_qat") {
    warnings.push(
      "Non-QAT Q4_0 KV warned: dropped to 0/10 needles in Video 38 testing and lagged Qwen 4 (99->51 tok/s); preferring higher precision.",
    );
  } else if (req === "q8_0" && hintIsGemma4) {
    recommendedKvQuant = "bf16";
    warnings.push(
      "Gemma 4 Q8_0 KV warning: 3x drift reported; falling back to BF16/FP16 KV until verified.",
    );
  } else if (
    req === "fp16" ||
    req === "bf16" ||
    req === "q8_0" ||
    req === "q4_0_qat"
  ) {
    recommendedKvQuant = req;
  }

  if (hintIsGemma4 && (recommendedKvQuant === "q8_0" || req === "q8_0")) {
    recommendedKvQuant = "bf16";
    if (!warnings.some((w) => w.includes("Gemma 4 Q8_0"))) {
      warnings.push(
        "Gemma 4 Q8_0 KV warning: 3x drift reported; use BF16/FP16 KV instead.",
      );
    }
  }

  const wantsLastKv =
    profile.enable_last_kv_opt_in === true || req === "last_kv_opt_in";
  if (wantsLastKv) {
    recommendedKvQuant = "last_kv_opt_in";
    fourBucketKv.hot_kv_bytes = Math.max(
      Math.floor(fourBucketKv.hot_kv_bytes / 8),
      128 * MIB,
    );
    warnings.push(
      "LastKV opt-in (MIT ref, default OFF): adds 1.81x-2.5x TTFT/prefill slowdown (3.14->5.69 s @ 1x H100 B=1 128K; 2.3x-2.5x video-cited prefill penalty) and suite_d_kl drift caveat on 1/15 agent_vision.",
    );
    if ((profile.target_context_tokens ?? 0) < 100_000) {
      warnings.push(
        "LastKV is intended only when 100K-1M context exceeds VRAM; prefer switching to a GQA/sparse-KV model first.",
      );
    }
  }

  if (
    hintIsAgnes ||
    recommendedModel.toLowerCase().includes("agnes") ||
    profile.request_custom_python_plugin === true
  ) {
    refusesCustomPythonPlugin = true;
    warnings.push(
      "Agnes / custom plugin safety (CWE-94): GGUF-only execution allowed (custom trust_remote_code Python plugins refused). Agnes 3.1 Flash shows 39/44/17 factual hallucination rate (2.75x more wrong answers vs Qwen 4 18/16/65).",
    );
  }

  if (profile.enable_lossy_kv_helper === true) {
    lossyKvHelperBlocked = true;
    warnings.push(
      "Lossy KV-helper blocked (KVBits-class, quarantined non-OSI MIT + No-Claude): 95%->45% verbatim quote drop and 0.4-0.8 GB helper overhead.",
    );
  }

  if (fourBucketKv.weights_bytes <= 0 || fourBucketKv.hot_kv_bytes <= 0) {
    return { ok: false, error: "dishonest_kv_budget" };
  }

  return {
    ok: true,
    value: {
      tier,
      workload: profile.workload,
      flm05_ram_floor_ok: true,
      os_ram_floor_bytes: FLM05_MIN_FREE_OS_RAM_BYTES,
      recommended_model: recommendedModel,
      recommended_kv_quant: recommendedKvQuant,
      recommended_offload_flags: offloadFlags,
      recommended_max_context_tokens: recommendedMaxContextTokens,
      four_bucket_kv: fourBucketKv,
      last_kv_opt_in_default_off: true,
      lossy_kv_helper_blocked: lossyKvHelperBlocked,
      refuses_custom_python_plugin: refusesCustomPythonPlugin,
      warnings,
      advice_is_read_only: true,
    },
  };
}

// ---------------------------------------------------------------------------
// NXH-W9-09: Curated opt-in starter-pack templates & license gate
// ---------------------------------------------------------------------------

export interface StarterPackTemplate {
  id: string;
  repo_slug: string;
  title: string;
  category: string;
  spdx_license: string;
  upstream_url: string;
  prompt_summary: string;
  default_enabled: boolean;
  requires_nti69_approval: boolean;
  auto_download: boolean;
}

export type TemplateLicenseError =
  | "copyleft_or_agpl_rejected"
  | "unlicensed_template_rejected"
  | "non_commercial_rejected"
  | "discriminatory_license_rejected"
  | "missing_spdx_license"
  | "unsupported_spdx_license"
  | "invalid_upstream_url"
  | "must_default_disabled"
  | "must_require_nti69_approval"
  | "auto_download_forbidden";

const ALLOWED_SPDX = new Set([
  "MIT",
  "Apache-2.0",
  "MIT OR Apache-2.0",
  "Apache-2.0 OR MIT",
]);

const MISSING_SPDX_TOKENS = new Set([
  "none",
  "null",
  "unlicensed",
  "noassertion",
  "unknown",
]);

export const STARTER_PACK_TEMPLATE_REGISTRY: readonly StarterPackTemplate[] = [
  {
    id: "superpowers",
    repo_slug: "obra/superpowers",
    title: "Superpowers Workflow Pattern",
    category: "coding",
    spdx_license: "MIT",
    upstream_url: "https://github.com/obra/superpowers",
    prompt_summary:
      "Opt-in structured planning, TDD, and subagent verification prompt checklist.",
    default_enabled: false,
    requires_nti69_approval: true,
    auto_download: false,
  },
  {
    id: "agent-skills",
    repo_slug: "addyosmani/agent-skills",
    title: "Agent Engineering Skills",
    category: "coding",
    spdx_license: "MIT",
    upstream_url: "https://github.com/addyosmani/agent-skills",
    prompt_summary:
      "Opt-in concise engineering review and quality-checklist prompt patterns.",
    default_enabled: false,
    requires_nti69_approval: true,
    auto_download: false,
  },
  {
    id: "diagram-design",
    repo_slug: "cathrynlavery/diagram-design",
    title: "Diagram Design Pattern",
    category: "design",
    spdx_license: "MIT",
    upstream_url: "https://github.com/cathrynlavery/diagram-design",
    prompt_summary: "Opt-in architecture and flow-diagram clarity prompt pattern.",
    default_enabled: false,
    requires_nti69_approval: true,
    auto_download: false,
  },
  {
    id: "ui-ux-pro-max-skill",
    repo_slug: "nextlevelbuilder/ui-ux-pro-max-skill",
    title: "UI/UX Pro Max Review",
    category: "design",
    spdx_license: "MIT",
    upstream_url: "https://github.com/nextlevelbuilder/ui-ux-pro-max-skill",
    prompt_summary:
      "Opt-in accessibility, contrast, and layout critique prompt pattern.",
    default_enabled: false,
    requires_nti69_approval: true,
    auto_download: false,
  },
  {
    id: "humanizer",
    repo_slug: "blader/humanizer",
    title: "Humanizer Writing Pass",
    category: "writing",
    spdx_license: "MIT",
    upstream_url: "https://github.com/blader/humanizer",
    prompt_summary:
      "Opt-in editing pass removing boilerplate prose and clarifying tone.",
    default_enabled: false,
    requires_nti69_approval: true,
    auto_download: false,
  },
  {
    id: "i-have-adhd",
    repo_slug: "ayghri/i-have-adhd",
    title: "Focused Digest Format",
    category: "writing",
    spdx_license: "MIT",
    upstream_url: "https://github.com/ayghri/i-have-adhd",
    prompt_summary: "Opt-in scannable action-first summary prompt format.",
    default_enabled: false,
    requires_nti69_approval: true,
    auto_download: false,
  },
];

/** Returns a fresh shallow-cloned array of curated opt-in starter-pack templates. */
export function starterPackTemplateRegistry(): StarterPackTemplate[] {
  return STARTER_PACK_TEMPLATE_REGISTRY.map((entry) => ({ ...entry }));
}

function isValidHttpsUpstreamUrl(url: string): boolean {
  if (!url.startsWith("https://") || url.length > 256) return false;
  if (CONTROL_CHAR_RE.test(url) || /\s/.test(url)) return false;
  if (url.includes("..") || url.includes("@")) return false;
  const rest = url.slice("https://".length);
  const slashIdx = rest.indexOf("/");
  if (slashIdx <= 0 || slashIdx === rest.length - 1) return false;
  const host = rest.slice(0, slashIdx);
  return host.includes(".");
}

/** Fail-closed license, provenance, and NTI-69 opt-in gate for prompt templates (NXH-W9-09). */
export function validatePromptTemplateLicense(
  template: StarterPackTemplate,
): Result<true, TemplateLicenseError> {
  const combined = [
    template.id,
    template.repo_slug,
    template.title,
    template.spdx_license,
    template.upstream_url,
    template.prompt_summary,
  ]
    .join(" ")
    .toLowerCase();

  for (const token of ["agpl", "gpl", "lgpl", "sspl", "openmontage"]) {
    if (combined.includes(token)) {
      return { ok: false, error: "copyleft_or_agpl_rejected" };
    }
  }
  for (const token of ["doc-coauthoring", "doc_coauthoring"]) {
    if (combined.includes(token)) {
      return { ok: false, error: "unlicensed_template_rejected" };
    }
  }
  for (const token of [
    "non-commercial",
    "noncommercial",
    "cc-by-nc",
    "littlebit",
    "fermion-community",
    "fermion community",
    "closed-source",
    "proprietary",
  ]) {
    if (combined.includes(token)) {
      return { ok: false, error: "non_commercial_rejected" };
    }
  }
  for (const token of ["no-claude", "no claude", "kvbits", "2612.40502"]) {
    if (combined.includes(token)) {
      return { ok: false, error: "discriminatory_license_rejected" };
    }
  }

  const spdx = template.spdx_license.trim();
  if (spdx.length === 0 || MISSING_SPDX_TOKENS.has(spdx.toLowerCase())) {
    return { ok: false, error: "missing_spdx_license" };
  }
  if (!ALLOWED_SPDX.has(spdx)) {
    return { ok: false, error: "unsupported_spdx_license" };
  }
  if (!isValidHttpsUpstreamUrl(template.upstream_url)) {
    return { ok: false, error: "invalid_upstream_url" };
  }
  if (template.default_enabled) {
    return { ok: false, error: "must_default_disabled" };
  }
  if (!template.requires_nti69_approval) {
    return { ok: false, error: "must_require_nti69_approval" };
  }
  if (template.auto_download) {
    return { ok: false, error: "auto_download_forbidden" };
  }
  return { ok: true, value: true };
}
