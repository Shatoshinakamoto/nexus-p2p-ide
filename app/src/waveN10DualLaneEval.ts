/**
 * waveN10DualLaneEval.ts -- pure UI view-model helpers and strict validators mirroring
 * `core/src/wave_n10_dual_lane_compression_eval.rs` and reusing `waveN9AdvisorTemplates.ts`:
 *   - NXH-W9-01: Dual-Lane routing (`fast_single_chat` + `shared_prefix_multi_agent_swarm`,
 *     4..64 agents, `Blood >= 0.0.30` companion gate, `default_enabled: false`).
 *   - NXH-W9-05: Token-compression & code-graph evaluation gate (`caveman`, `headroom`,
 *     `graphify`, `understand_anything`, paired `pass@1` retention alongside token delta).
 *   - NXH-W8-03 / NXH-W9-02 / NXH-W9-09 view helpers for `WaitDagWizardLedgerPanel.tsx`.
 *
 * Security: hints/view-model only. `p2p-ide-core` remains authoritative (CWE-20, CWE-602).
 * Everything returned is plain text for React text nodes (CWE-79). Zero background timers (CCR-5).
 * Zero external dependencies, zero `AGPL-3.0`/`KVBits`/non-commercial code.
 */

import {
  adviseLocalHardwareKv,
  routeCBadgeLabel,
  starterPackTemplateRegistry,
  validatePromptTemplateLicense,
  validateRouteCHandoffHonesty,
  type FourBucketKvBudget,
  type IdeHardwareProfile,
  type IdeKvAdvice,
  type IdeKvAdviceError,
  type IdeWorkload,
  type KvQuantChoice,
  type Result,
  type RouteCBadge,
  type StarterPackTemplate,
} from "./waveN9AdvisorTemplates.ts";

export const MIN_SWARM_AGENTS = 4;
export const MAX_SWARM_AGENTS = 64;
export const MIN_BLOOD_VERSION = "0.0.30";
export const MAX_BLOOD_VERSION_BYTES = 24;

export const COMPRESSION_EVAL_SCHEMA = "nexus.compression_eval.v1";
export const MAX_EVAL_PAYLOAD_BYTES = 65_536;
export const MAX_EVAL_ID_BYTES = 128;
export const MAX_EVAL_PAIRED_TASKS = 10_000;
export const BPS_SCALE = 10_000;
export const DEFAULT_MAX_PASS_AT_1_DROP_BPS = 200;

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;
const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;
const U32_MAX = 4_294_967_295;

const utf8Encoder = new TextEncoder();
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const DIGITS_RE = /^[0-9]+$/;

const ALLOWED_DUAL_LANE_KEYS = new Set([
  "lane",
  "agent_count",
  "workload",
  "default_enabled",
  "enable_llama_blood_companion",
  "blood_version",
  "net_seal_enabled",
  "loopback_auth_enabled",
  "kv_cache_dir_requested",
  "auto_offload_enabled",
  "dory_loop_k_pools",
  "k_pool_isolated",
]);

const ALLOWED_EVAL_KEYS = new Set([
  "schema",
  "pattern",
  "task_suite_id",
  "spdx_license",
  "license_verified_on_disk",
  "paired_task_count",
  "baseline_input_tokens",
  "candidate_input_tokens",
  "baseline_pass_at_1_bps",
  "candidate_pass_at_1_bps",
  "max_allowed_pass_drop_bps",
  "baseline_cold_ms",
  "candidate_cold_ms",
  "baseline_warm_ms",
  "candidate_warm_ms",
  "default_enabled",
]);

const ALLOWED_SPDX = new Set([
  "MIT",
  "Apache-2.0",
  "MIT OR Apache-2.0",
  "Apache-2.0 OR MIT",
]);

const FORBIDDEN_LICENSE_TOKENS = [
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
] as const;

// ---------------------------------------------------------------------------
// NXH-W9-01: Dual-Lane Fast Single-Chat + Shared-Prefix Multi-Agent Swarm
// ---------------------------------------------------------------------------

export type InferenceLane = "fast_single_chat" | "shared_prefix_multi_agent_swarm";

export type SwarmWorkload =
  | "web_browse"
  | "web_crawl"
  | "video_analysis"
  | "transcript_pull"
  | "parallel_research"
  | "developer_swarm";

export interface BloodVersion {
  major: number;
  minor: number;
  patch: number;
}

export interface DualLaneConfig {
  lane: InferenceLane;
  agent_count: number;
  workload?: SwarmWorkload | null;
  default_enabled?: boolean;
  enable_llama_blood_companion?: boolean;
  blood_version?: string | null;
  net_seal_enabled?: boolean;
  loopback_auth_enabled?: boolean;
  kv_cache_dir_requested?: boolean;
  auto_offload_enabled?: boolean;
  dory_loop_k_pools?: number[];
  k_pool_isolated?: boolean;
}

export interface DualLaneValidationReport {
  lane: InferenceLane;
  agent_count: number;
  workload: SwarmWorkload | null;
  default_enabled: false;
  shared_prefix_active: boolean;
  blood_companion_allowed: boolean;
  validated_blood_version: BloodVersion | null;
  requires_loopback_auth: boolean;
  warnings: string[];
}

export interface DualLaneCrossoverReceipt {
  agent_count: number;
  cold_ttft_ms: number;
  warm_ttft_ms: number;
  single_chat_baseline_ttft_ms: number;
  single_chat_regression_bps: number;
  shared_prefix_kv_bytes: number;
  unshared_prefix_kv_bytes: number;
  loopback_auth_enforced: boolean;
}

export type DualLaneError =
  | "fast_single_chat_requires_one_agent"
  | "swarm_agent_count_out_of_range"
  | "swarm_workload_required"
  | "companion_not_allowed_on_single_chat"
  | "companion_must_default_disabled"
  | "auto_offload_not_yet_enabled"
  | "missing_blood_version"
  | "invalid_blood_version"
  | "blood_version_below_minimum"
  | "loopback_auth_required"
  | "net_seal_required"
  | "kv_cache_dir_refused_on_windows_companion"
  | "too_many_loop_k_pools"
  | "invalid_loop_k_value"
  | "mixed_loop_k_pools_rejected"
  | "invalid_crossover_metrics"
  | "single_chat_regression_detected";

/** Strictly parses `major.minor.patch` (optional leading `v`/`V`), rejecting pre-release/build tags. */
export function parseBloodVersion(raw: string): Result<BloodVersion, DualLaneError> {
  if (raw.length === 0 || utf8Encoder.encode(raw).byteLength > MAX_BLOOD_VERSION_BYTES) {
    return { ok: false, error: "invalid_blood_version" };
  }
  const stripped = raw.startsWith("v") || raw.startsWith("V") ? raw.slice(1) : raw;
  const parts = stripped.split(".");
  if (parts.length !== 3) return { ok: false, error: "invalid_blood_version" };

  const nums: number[] = [];
  for (const part of parts) {
    if (part.length === 0 || !DIGITS_RE.test(part)) {
      return { ok: false, error: "invalid_blood_version" };
    }
    if (part.length > 1 && part.startsWith("0")) {
      return { ok: false, error: "invalid_blood_version" };
    }
    const parsed = Number(part);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > U32_MAX) {
      return { ok: false, error: "invalid_blood_version" };
    }
    nums.push(parsed);
  }
  return { ok: true, value: { major: nums[0], minor: nums[1], patch: nums[2] } };
}

function meetsMinBloodVersion(v: BloodVersion): boolean {
  if (v.major !== 0) return v.major > 0;
  if (v.minor !== 0) return v.minor > 0;
  return v.patch >= 30;
}

/** Validates Dual-Lane route config mirroring `core/src/wave_n10_dual_lane_compression_eval.rs`. */
export function validateDualLaneConfig(
  config: DualLaneConfig,
): Result<DualLaneValidationReport, DualLaneError> {
  if (config.default_enabled === true) {
    return { ok: false, error: "companion_must_default_disabled" };
  }
  if (config.auto_offload_enabled === true) {
    return { ok: false, error: "auto_offload_not_yet_enabled" };
  }

  const kPools = config.dory_loop_k_pools ?? [];
  if (kPools.length > MAX_SWARM_AGENTS) {
    return { ok: false, error: "too_many_loop_k_pools" };
  }
  const distinctK = new Set<number>();
  for (const k of kPools) {
    if (!Number.isInteger(k) || k <= 0 || k > 65_535) {
      return { ok: false, error: "invalid_loop_k_value" };
    }
    distinctK.add(k);
  }
  if (distinctK.size > 1 && config.k_pool_isolated !== true) {
    return { ok: false, error: "mixed_loop_k_pools_rejected" };
  }

  const warnings: string[] = [];
  if (distinctK.size > 1 && config.k_pool_isolated === true) {
    warnings.push(
      "Dory 2.0 loop-count k-pools are marked isolated: keep k=1 and k=4 pools strictly separated (mixing drops 173->67 tok/s).",
    );
  }

  if (config.lane === "fast_single_chat") {
    if (!Number.isInteger(config.agent_count) || config.agent_count !== 1) {
      return { ok: false, error: "fast_single_chat_requires_one_agent" };
    }
    if (config.enable_llama_blood_companion === true) {
      return { ok: false, error: "companion_not_allowed_on_single_chat" };
    }
    return {
      ok: true,
      value: {
        lane: "fast_single_chat",
        agent_count: 1,
        workload: config.workload ?? null,
        default_enabled: false,
        shared_prefix_active: false,
        blood_companion_allowed: false,
        validated_blood_version: null,
        requires_loopback_auth: false,
        warnings,
      },
    };
  }

  if (config.lane !== "shared_prefix_multi_agent_swarm") {
    return { ok: false, error: "swarm_workload_required" };
  }
  if (
    !Number.isInteger(config.agent_count) ||
    config.agent_count < MIN_SWARM_AGENTS ||
    config.agent_count > MAX_SWARM_AGENTS
  ) {
    return { ok: false, error: "swarm_agent_count_out_of_range" };
  }
  if (config.workload === undefined || config.workload === null) {
    return { ok: false, error: "swarm_workload_required" };
  }
  if (config.loopback_auth_enabled !== true) {
    return { ok: false, error: "loopback_auth_required" };
  }

  let validatedBloodVersion: BloodVersion | null = null;
  let bloodCompanionAllowed = false;
  if (config.enable_llama_blood_companion === true) {
    if (typeof config.blood_version !== "string") {
      return { ok: false, error: "missing_blood_version" };
    }
    const ver = parseBloodVersion(config.blood_version);
    if (!ver.ok) return ver;
    if (!meetsMinBloodVersion(ver.value)) {
      return { ok: false, error: "blood_version_below_minimum" };
    }
    if (config.net_seal_enabled !== true) {
      return { ok: false, error: "net_seal_required" };
    }
    if (config.kv_cache_dir_requested === true) {
      return { ok: false, error: "kv_cache_dir_refused_on_windows_companion" };
    }
    validatedBloodVersion = ver.value;
    bloodCompanionAllowed = true;
    warnings.push(
      "llama.blood companion (MIT ref, opt-in, default OFF): requires Blood >= 0.0.30 (15 GHSAs affect <= 0.0.28); Windows build is experimental CUDA-only.",
    );
  } else {
    warnings.push(
      "Shared-prefix swarm uses native shared_prefix_gqa path; optional llama.blood companion remains disabled until Blood >= 0.0.30 is verified.",
    );
  }

  return {
    ok: true,
    value: {
      lane: "shared_prefix_multi_agent_swarm",
      agent_count: config.agent_count,
      workload: config.workload,
      default_enabled: false,
      shared_prefix_active: true,
      blood_companion_allowed: bloodCompanionAllowed,
      validated_blood_version: validatedBloodVersion,
      requires_loopback_auth: true,
      warnings,
    },
  };
}

/** Validates a cold/warm Dual-Lane crossover receipt (NXH-W9-01). */
export function validateDualLaneCrossover(
  receipt: DualLaneCrossoverReceipt,
): Result<true, DualLaneError> {
  const validCount =
    Number.isInteger(receipt.agent_count) &&
    (receipt.agent_count === 1 ||
      (receipt.agent_count >= MIN_SWARM_AGENTS && receipt.agent_count <= MAX_SWARM_AGENTS));
  if (!validCount) return { ok: false, error: "swarm_agent_count_out_of_range" };
  if (
    !Number.isInteger(receipt.cold_ttft_ms) ||
    receipt.cold_ttft_ms <= 0 ||
    !Number.isInteger(receipt.warm_ttft_ms) ||
    receipt.warm_ttft_ms <= 0 ||
    !Number.isInteger(receipt.single_chat_baseline_ttft_ms) ||
    receipt.single_chat_baseline_ttft_ms <= 0 ||
    !Number.isInteger(receipt.shared_prefix_kv_bytes) ||
    receipt.shared_prefix_kv_bytes <= 0 ||
    !Number.isInteger(receipt.unshared_prefix_kv_bytes) ||
    receipt.unshared_prefix_kv_bytes <= 0
  ) {
    return { ok: false, error: "invalid_crossover_metrics" };
  }
  if (!Number.isInteger(receipt.single_chat_regression_bps) || receipt.single_chat_regression_bps < 0) {
    return { ok: false, error: "invalid_crossover_metrics" };
  }
  if (receipt.single_chat_regression_bps > 0) {
    return { ok: false, error: "single_chat_regression_detected" };
  }
  if (receipt.agent_count > 1 && receipt.loopback_auth_enforced !== true) {
    return { ok: false, error: "loopback_auth_required" };
  }
  return { ok: true, value: true };
}

/** Concise plain-text message for Dual-Lane validation errors (CWE-79 safe). */
export function dualLaneErrorMessage(error: DualLaneError): string {
  switch (error) {
    case "fast_single_chat_requires_one_agent":
      return "Fast Single-Chat lane requires exactly 1 agent.";
    case "swarm_agent_count_out_of_range":
      return `Swarm lane requires ${MIN_SWARM_AGENTS}-${MAX_SWARM_AGENTS} agents.`;
    case "swarm_workload_required":
      return "Select a swarm workload (browse/crawl/video/transcript/research/developer).";
    case "companion_not_allowed_on_single_chat":
      return "llama.blood companion is restricted to the Shared-Prefix Swarm lane.";
    case "companion_must_default_disabled":
      return "Swarm/companion opt-in must remain default_enabled: false.";
    case "auto_offload_not_yet_enabled":
      return "Auto-offload router (NXH-W9-12) is scoped out of Wave N10.";
    case "missing_blood_version":
      return `Provide a Blood compiler version (>= ${MIN_BLOOD_VERSION}) for llama.blood.`;
    case "invalid_blood_version":
      return "Blood compiler version must be strict major.minor.patch.";
    case "blood_version_below_minimum":
      return `Blocked: llama.blood companion requires Blood >= ${MIN_BLOOD_VERSION} (15 GHSAs affect <= 0.0.28).`;
    case "loopback_auth_required":
      return "Swarm lane requires mandatory loopback auth proxy protection.";
    case "net_seal_required":
      return "llama.blood companion requires .Net worker sealing.";
    case "kv_cache_dir_refused_on_windows_companion":
      return "--kv-cache-dir is refused on the experimental Windows llama.blood companion.";
    case "too_many_loop_k_pools":
      return `Dory 2.0 loop k-pool list exceeds ${MAX_SWARM_AGENTS} entries.`;
    case "invalid_loop_k_value":
      return "Dory 2.0 loop k values must be positive integers.";
    case "mixed_loop_k_pools_rejected":
      return "Mixed Dory 2.0 loop-count k-pools refused without isolation (173->67 tok/s drop).";
    case "invalid_crossover_metrics":
      return "Crossover receipt metrics must be positive integers.";
    case "single_chat_regression_detected":
      return "Fast Single-Chat regression detected; Dual-Lane gate failed.";
  }
}

// ---------------------------------------------------------------------------
// NXH-W9-05: Token-Compression & Code-Graph Evaluation Gate
// ---------------------------------------------------------------------------

export type CompressionPatternKind =
  | "caveman"
  | "headroom"
  | "graphify"
  | "understand_anything"
  | "custom_clean_room";

export interface CompressionEvalReceipt {
  schema: string;
  pattern: CompressionPatternKind;
  task_suite_id: string;
  spdx_license: string;
  license_verified_on_disk: boolean;
  paired_task_count: number;
  baseline_input_tokens: number;
  candidate_input_tokens: number;
  baseline_pass_at_1_bps?: number | null;
  candidate_pass_at_1_bps?: number | null;
  max_allowed_pass_drop_bps: number;
  baseline_cold_ms: number;
  candidate_cold_ms: number;
  baseline_warm_ms: number;
  candidate_warm_ms: number;
  default_enabled?: boolean;
}

export type CompressionEvalStatus = "adopted_candidate" | "rejected_no_token_savings";

export interface CompressionEvalOutcome {
  pattern: CompressionPatternKind;
  status: CompressionEvalStatus;
  recommended_for_adoption: boolean;
  token_savings_bps: number;
  token_delta_bps: number;
  pass_at_1_drop_bps: number;
  cold_latency_delta_ms: number;
  warm_latency_delta_ms: number;
  summary_line: string;
}

export type CompressionEvalError =
  | "empty_payload"
  | "payload_too_large"
  | "invalid_json"
  | "invalid_schema"
  | "invalid_metadata_field"
  | "license_not_verified_on_disk"
  | "forbidden_or_missing_license"
  | "must_default_disabled"
  | "invalid_baseline_metrics"
  | "missing_accuracy_baseline"
  | "missing_candidate_accuracy"
  | "invalid_bps_value"
  | "accuracy_drop_exceeds_threshold";

const VALID_PATTERNS = new Set<CompressionPatternKind>([
  "caveman",
  "headroom",
  "graphify",
  "understand_anything",
  "custom_clean_room",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSafeNonEmptyText(value: string, maxBytes: number): boolean {
  return (
    value.trim().length > 0 &&
    utf8Encoder.encode(value).byteLength <= maxBytes &&
    !CONTROL_CHAR_RE.test(value)
  );
}

function isNonNegSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function hasForbiddenLicenseToken(spdx: string): boolean {
  const lower = spdx.toLowerCase();
  return FORBIDDEN_LICENSE_TOKENS.some((tok) => lower.includes(tok));
}

function clampI64Number(val: bigint): number {
  if (val < I64_MIN) return Number(I64_MIN);
  if (val > I64_MAX) return Number(I64_MAX);
  return Number(val);
}

/** Evaluates a paired token-compression / code-graph receipt (NXH-W9-05). */
export function evaluateCompressionReceipt(
  receipt: CompressionEvalReceipt,
): Result<CompressionEvalOutcome, CompressionEvalError> {
  if (receipt.schema !== COMPRESSION_EVAL_SCHEMA) {
    return { ok: false, error: "invalid_schema" };
  }
  if (!VALID_PATTERNS.has(receipt.pattern)) {
    return { ok: false, error: "invalid_json" };
  }
  if (
    !isSafeNonEmptyText(receipt.task_suite_id, MAX_EVAL_ID_BYTES) ||
    !isSafeNonEmptyText(receipt.spdx_license, MAX_EVAL_ID_BYTES)
  ) {
    return { ok: false, error: "invalid_metadata_field" };
  }
  if (receipt.default_enabled === true) {
    return { ok: false, error: "must_default_disabled" };
  }
  if (receipt.license_verified_on_disk !== true) {
    return { ok: false, error: "license_not_verified_on_disk" };
  }
  const spdx = receipt.spdx_license.trim();
  if (hasForbiddenLicenseToken(spdx) || !ALLOWED_SPDX.has(spdx)) {
    return { ok: false, error: "forbidden_or_missing_license" };
  }
  if (
    !isNonNegSafeInt(receipt.paired_task_count) ||
    receipt.paired_task_count === 0 ||
    receipt.paired_task_count > MAX_EVAL_PAIRED_TASKS ||
    !isNonNegSafeInt(receipt.baseline_input_tokens) ||
    receipt.baseline_input_tokens === 0 ||
    !isNonNegSafeInt(receipt.candidate_input_tokens) ||
    !isNonNegSafeInt(receipt.baseline_cold_ms) ||
    receipt.baseline_cold_ms === 0 ||
    !isNonNegSafeInt(receipt.candidate_cold_ms) ||
    !isNonNegSafeInt(receipt.baseline_warm_ms) ||
    receipt.baseline_warm_ms === 0 ||
    !isNonNegSafeInt(receipt.candidate_warm_ms)
  ) {
    return { ok: false, error: "invalid_baseline_metrics" };
  }
  if (!isNonNegSafeInt(receipt.max_allowed_pass_drop_bps) || receipt.max_allowed_pass_drop_bps > BPS_SCALE) {
    return { ok: false, error: "invalid_bps_value" };
  }

  if (receipt.baseline_pass_at_1_bps === undefined || receipt.baseline_pass_at_1_bps === null) {
    return { ok: false, error: "missing_accuracy_baseline" };
  }
  if (receipt.candidate_pass_at_1_bps === undefined || receipt.candidate_pass_at_1_bps === null) {
    return { ok: false, error: "missing_candidate_accuracy" };
  }
  if (
    !isNonNegSafeInt(receipt.baseline_pass_at_1_bps) ||
    !isNonNegSafeInt(receipt.candidate_pass_at_1_bps) ||
    receipt.baseline_pass_at_1_bps > BPS_SCALE ||
    receipt.candidate_pass_at_1_bps > BPS_SCALE
  ) {
    return { ok: false, error: "invalid_bps_value" };
  }

  const passDropBps = receipt.baseline_pass_at_1_bps - receipt.candidate_pass_at_1_bps;
  if (passDropBps > receipt.max_allowed_pass_drop_bps) {
    return { ok: false, error: "accuracy_drop_exceeds_threshold" };
  }

  const baseTok = BigInt(receipt.baseline_input_tokens);
  const candTok = BigInt(receipt.candidate_input_tokens);
  const savingsBig = ((baseTok - candTok) * BigInt(BPS_SCALE)) / baseTok;
  const tokenSavingsBps = clampI64Number(savingsBig);
  const tokenDeltaBps = -tokenSavingsBps;

  const coldLatencyDeltaMs = receipt.candidate_cold_ms - receipt.baseline_cold_ms;
  const warmLatencyDeltaMs = receipt.candidate_warm_ms - receipt.baseline_warm_ms;

  const adopted = tokenSavingsBps > 0;
  const status: CompressionEvalStatus = adopted
    ? "adopted_candidate"
    : "rejected_no_token_savings";
  const summaryLine = adopted
    ? `${receipt.pattern}: ${tokenSavingsBps} bps token savings, ${-passDropBps} bps pass@1 delta (within ${receipt.max_allowed_pass_drop_bps} bps cap)`
    : `${receipt.pattern}: no net token savings (${tokenDeltaBps} bps delta); not adopted`;

  return {
    ok: true,
    value: {
      pattern: receipt.pattern,
      status,
      recommended_for_adoption: adopted,
      token_savings_bps: tokenSavingsBps,
      token_delta_bps: tokenDeltaBps,
      pass_at_1_drop_bps: passDropBps,
      cold_latency_delta_ms: coldLatencyDeltaMs,
      warm_latency_delta_ms: warmLatencyDeltaMs,
      summary_line: summaryLine,
    },
  };
}

/** Validates raw JSON text for a compression eval receipt (`<= 64 KiB`, strict keys). */
export function validateCompressionEvalJson(
  rawJson: string,
): Result<CompressionEvalOutcome, CompressionEvalError> {
  const byteLen = utf8Encoder.encode(rawJson).byteLength;
  if (byteLen === 0) return { ok: false, error: "empty_payload" };
  if (byteLen > MAX_EVAL_PAYLOAD_BYTES) return { ok: false, error: "payload_too_large" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: "invalid_json" };
  }
  if (!isPlainRecord(parsed)) return { ok: false, error: "invalid_json" };

  for (const key of Object.keys(parsed)) {
    if (!ALLOWED_EVAL_KEYS.has(key)) {
      return { ok: false, error: "invalid_json" };
    }
  }
  if (
    typeof parsed.schema !== "string" ||
    typeof parsed.pattern !== "string" ||
    typeof parsed.task_suite_id !== "string" ||
    typeof parsed.spdx_license !== "string" ||
    typeof parsed.license_verified_on_disk !== "boolean" ||
    typeof parsed.paired_task_count !== "number" ||
    typeof parsed.baseline_input_tokens !== "number" ||
    typeof parsed.candidate_input_tokens !== "number" ||
    typeof parsed.max_allowed_pass_drop_bps !== "number" ||
    typeof parsed.baseline_cold_ms !== "number" ||
    typeof parsed.candidate_cold_ms !== "number" ||
    typeof parsed.baseline_warm_ms !== "number" ||
    typeof parsed.candidate_warm_ms !== "number"
  ) {
    return { ok: false, error: "invalid_json" };
  }
  if (
    parsed.baseline_pass_at_1_bps !== undefined &&
    parsed.baseline_pass_at_1_bps !== null &&
    typeof parsed.baseline_pass_at_1_bps !== "number"
  ) {
    return { ok: false, error: "invalid_json" };
  }
  if (
    parsed.candidate_pass_at_1_bps !== undefined &&
    parsed.candidate_pass_at_1_bps !== null &&
    typeof parsed.candidate_pass_at_1_bps !== "number"
  ) {
    return { ok: false, error: "invalid_json" };
  }
  if (parsed.default_enabled !== undefined && typeof parsed.default_enabled !== "boolean") {
    return { ok: false, error: "invalid_json" };
  }

  return evaluateCompressionReceipt({
    schema: parsed.schema,
    pattern: parsed.pattern as CompressionPatternKind,
    task_suite_id: parsed.task_suite_id,
    spdx_license: parsed.spdx_license,
    license_verified_on_disk: parsed.license_verified_on_disk,
    paired_task_count: parsed.paired_task_count,
    baseline_input_tokens: parsed.baseline_input_tokens,
    candidate_input_tokens: parsed.candidate_input_tokens,
    baseline_pass_at_1_bps: (parsed.baseline_pass_at_1_bps as number | null | undefined) ?? null,
    candidate_pass_at_1_bps: (parsed.candidate_pass_at_1_bps as number | null | undefined) ?? null,
    max_allowed_pass_drop_bps: parsed.max_allowed_pass_drop_bps,
    baseline_cold_ms: parsed.baseline_cold_ms,
    candidate_cold_ms: parsed.candidate_cold_ms,
    baseline_warm_ms: parsed.baseline_warm_ms,
    candidate_warm_ms: parsed.candidate_warm_ms,
    default_enabled: (parsed.default_enabled as boolean | undefined) ?? false,
  });
}

// ---------------------------------------------------------------------------
// WaitDagWizardLedgerPanel view helpers (CCR-3 picker-first, CWE-79 plain text)
// ---------------------------------------------------------------------------

export type RamTierPresetId = "below_8_gb" | "tier_8_gb" | "tier_16_gb" | "tier_24_gb" | "tier_48_gb_plus";

export interface RamTierPresetOption {
  readonly id: RamTierPresetId;
  readonly label: string;
  readonly vram_mib: number;
  readonly system_ram_mib: number;
  readonly free_os_ram_mib: number;
  readonly nvme_free_bytes: number;
}

export const RAM_TIER_PICKER_OPTIONS: readonly RamTierPresetOption[] = [
  { id: "below_8_gb", label: "<8 GB (CPU/iGPU)", vram_mib: 0, system_ram_mib: 6_144, free_os_ram_mib: 2_048, nvme_free_bytes: 0 },
  { id: "tier_8_gb", label: "8 GB", vram_mib: 0, system_ram_mib: 8_192, free_os_ram_mib: 2_048, nvme_free_bytes: 0 },
  { id: "tier_16_gb", label: "16 GB", vram_mib: 16_384, system_ram_mib: 32_768, free_os_ram_mib: 4_096, nvme_free_bytes: 32 * GIB },
  { id: "tier_24_gb", label: "24 GB", vram_mib: 24_576, system_ram_mib: 65_536, free_os_ram_mib: 8_192, nvme_free_bytes: 64 * GIB },
  { id: "tier_48_gb_plus", label: "48+ GB", vram_mib: 49_152, system_ram_mib: 131_072, free_os_ram_mib: 16_384, nvme_free_bytes: 128 * GIB },
];

export const LANE_PICKER_OPTIONS: readonly { readonly id: InferenceLane; readonly label: string }[] = [
  { id: "fast_single_chat", label: "Fast Single-Chat (B=1 / dense)" },
  { id: "shared_prefix_multi_agent_swarm", label: "Shared-Prefix Swarm (4-64 agents)" },
];

export const WORKLOAD_PICKER_OPTIONS: readonly { readonly id: IdeWorkload; readonly label: string }[] = [
  { id: "chat", label: "Chat" },
  { id: "coding", label: "Coding" },
  { id: "multi_agent", label: "Multi-Agent" },
  { id: "long_context_rag", label: "Long-Context RAG (100K+)" },
  { id: "exact_quote_rag", label: "Exact-Quote RAG" },
  { id: "factual_qa", label: "Factual QA" },
];

export const SWARM_WORKLOAD_PICKER_OPTIONS: readonly { readonly id: SwarmWorkload; readonly label: string }[] = [
  { id: "web_browse", label: "Web Browse" },
  { id: "web_crawl", label: "Web Crawl" },
  { id: "video_analysis", label: "Video Analysis" },
  { id: "transcript_pull", label: "Transcript Pull" },
  { id: "parallel_research", label: "Parallel Research" },
  { id: "developer_swarm", label: "Developer Swarm" },
];

export const SWARM_AGENT_COUNT_OPTIONS: readonly number[] = [4, 8, 16, 32, 64];

export const MODEL_HINT_OPTIONS: readonly { readonly id: string; readonly label: string }[] = [
  { id: "", label: "Default model family" },
  { id: "gemma-4", label: "Gemma 4 (Q8_0 3x drift check)" },
  { id: "agnes-3.1-flash", label: "Agnes 3.1 Flash (GGUF-only, CWE-94)" },
  { id: "qwen-4", label: "Qwen 4 35B-A3B" },
];

export const KV_QUANT_PICKER_OPTIONS: readonly { readonly id: "auto" | KvQuantChoice; readonly label: string }[] = [
  { id: "auto", label: "Auto (tier recommended)" },
  { id: "fp16", label: "FP16" },
  { id: "bf16", label: "BF16" },
  { id: "q8_0", label: "Q8_0" },
  { id: "q4_0_non_qat", label: "Q4_0 non-QAT (0/10 needles risk)" },
  { id: "q4_0_qat", label: "Q4_0 QAT" },
  { id: "last_kv_opt_in", label: "LastKV opt-in (1.81, 2.50 penalty)" },
];

export const BLOOD_VERSION_PICKER_OPTIONS: readonly { readonly id: string; readonly label: string }[] = [
  { id: "0.0.28", label: "0.0.28 (pinned seed, 15 GHSAs)" },
  { id: "0.0.29", label: "0.0.29 (4 GHSAs unpatched)" },
  { id: "0.0.30", label: "0.0.30 (minimum patched)" },
  { id: "0.0.31", label: "0.0.31 (patched)" },
];

export interface ResolvedRouteCBadge {
  badge: RouteCBadge | null;
  label: string;
  nativeVerified: boolean;
  downgradedWarning: string | null;
}

/** Fail-closed Route C honesty badge resolver; never upgrades sandbox-only to verified-native. */
export function resolveRouteCHonestyBadge(
  summary: { verification_badge: RouteCBadge; native_ready: boolean } | null,
  routeCHandoffJson?: string,
): ResolvedRouteCBadge {
  let handoffBadge: RouteCBadge | null = null;
  let warning: string | null = null;

  if (routeCHandoffJson !== undefined) {
    const check = validateRouteCHandoffHonesty(routeCHandoffJson);
    if (!check.ok) {
      return {
        badge: "sandbox_verified_only",
        label: routeCBadgeLabel("sandbox_verified_only"),
        nativeVerified: false,
        downgradedWarning: `Route C handoff rejected (${check.error}); displaying sandbox_verified_only.`,
      };
    }
    handoffBadge = check.value.badge;
  }

  let summaryBadge: RouteCBadge | null = null;
  if (summary !== null) {
    if (summary.verification_badge === "verified_native" && summary.native_ready === true) {
      summaryBadge = "verified_native";
    } else {
      summaryBadge = "sandbox_verified_only";
      if (summary.verification_badge === "verified_native" && summary.native_ready !== true) {
        warning = "Summary claimed verified_native while native_ready is false; kept sandbox_verified_only.";
      } else if (summary.verification_badge === "sandbox_verified_only" && summary.native_ready === true) {
        warning = "Summary marked sandbox_verified_only with native_ready=true; kept sandbox_verified_only.";
      }
    }
  }

  if (handoffBadge === null && summaryBadge === null) {
    return { badge: null, label: "No Route C handoff", nativeVerified: false, downgradedWarning: null };
  }
  if (handoffBadge === "sandbox_verified_only" || summaryBadge === "sandbox_verified_only") {
    return {
      badge: "sandbox_verified_only",
      label: routeCBadgeLabel("sandbox_verified_only"),
      nativeVerified: false,
      downgradedWarning:
        warning ??
        (handoffBadge === "sandbox_verified_only" && summaryBadge === "verified_native"
          ? "Route C handoff is sandbox_verified_only; summary cannot upgrade to verified_native."
          : null),
    };
  }
  return {
    badge: "verified_native",
    label: routeCBadgeLabel("verified_native"),
    nativeVerified: true,
    downgradedWarning: null,
  };
}

/** Formats byte counts into compact plain-text GiB / MiB / B labels for the 4-bucket readout. */
export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes >= GIB) return `${(bytes / GIB).toFixed(1)} GiB`;
  if (bytes >= MIB) return `${Math.round(bytes / MIB)} MiB`;
  return `${Math.round(bytes)} B`;
}

/** Builds a concrete `IdeHardwareProfile` from picker state (`CCR-3`). */
export function buildHardwareProfileFromPicker(input: {
  tierId: RamTierPresetId;
  workload: IdeWorkload;
  modelHint: string;
  kvQuant: "auto" | KvQuantChoice;
  enableLastKvOptIn: boolean;
  enableLossyKvHelper: boolean;
  requestCustomPythonPlugin?: boolean;
}): IdeHardwareProfile {
  const tier =
    RAM_TIER_PICKER_OPTIONS.find((item) => item.id === input.tierId) ?? RAM_TIER_PICKER_OPTIONS[1];
  return {
    vram_mib: tier.vram_mib,
    system_ram_mib: tier.system_ram_mib,
    free_os_ram_mib: tier.free_os_ram_mib,
    nvme_free_bytes: tier.nvme_free_bytes,
    workload: input.workload,
    requested_kv_quant: input.kvQuant === "auto" ? null : input.kvQuant,
    model_family_hint: input.modelHint.length > 0 ? input.modelHint : null,
    enable_last_kv_opt_in: input.enableLastKvOptIn,
    enable_lossy_kv_helper: input.enableLossyKvHelper,
    request_custom_python_plugin: input.requestCustomPythonPlugin ?? false,
    target_context_tokens: input.workload === "long_context_rag" ? 131_072 : 32_768,
  };
}

export interface DualLaneAdvisorSelection {
  lane: InferenceLane;
  tierId: RamTierPresetId;
  workload: IdeWorkload;
  swarmWorkload: SwarmWorkload;
  swarmAgentCount: number;
  modelHint: string;
  kvQuant: "auto" | KvQuantChoice;
  enableLastKvOptIn: boolean;
  enableLossyKvHelper: boolean;
  enableLlamaBloodCompanion: boolean;
  bloodVersion: string;
  netSealEnabled: boolean;
  loopbackAuthEnabled: boolean;
  kvCacheDirRequested?: boolean;
}

export interface DualLaneAdvisorViewModel {
  kvAdvice: IdeKvAdvice | null;
  kvError: IdeKvAdviceError | null;
  laneReport: DualLaneValidationReport | null;
  laneError: DualLaneError | null;
  laneErrorText: string | null;
  warnings: string[];
  fourBucketSummary: {
    weights: string;
    ssm: string;
    hotKv: string;
    coldSsd: string;
  } | null;
}

function formatFourBuckets(b: FourBucketKvBudget) {
  return {
    weights: formatBytesCompact(b.weights_bytes),
    ssm: formatBytesCompact(b.ssm_bytes),
    hotKv: formatBytesCompact(b.hot_kv_bytes),
    coldSsd: formatBytesCompact(b.cold_ssd_bytes),
  };
}

/** Combined pure view-model evaluation for the Dual-Lane & Hardware/KV Advisor picker. */
export function buildDualLaneAdvisorView(
  selection: DualLaneAdvisorSelection,
): DualLaneAdvisorViewModel {
  const kvRes = adviseLocalHardwareKv(buildHardwareProfileFromPicker(selection));
  const laneRes = validateDualLaneConfig({
    lane: selection.lane,
    agent_count: selection.lane === "fast_single_chat" ? 1 : selection.swarmAgentCount,
    workload: selection.lane === "shared_prefix_multi_agent_swarm" ? selection.swarmWorkload : null,
    default_enabled: false,
    enable_llama_blood_companion: selection.enableLlamaBloodCompanion,
    blood_version: selection.enableLlamaBloodCompanion ? selection.bloodVersion : null,
    net_seal_enabled: selection.netSealEnabled,
    loopback_auth_enabled: selection.loopbackAuthEnabled,
    kv_cache_dir_requested: selection.kvCacheDirRequested ?? false,
    auto_offload_enabled: false,
  });

  const warnings: string[] = [];
  if (kvRes.ok) {
    warnings.push(...kvRes.value.warnings);
    if (selection.enableLastKvOptIn || selection.kvQuant === "last_kv_opt_in") {
      warnings.push("LastKV opt-in penalty range: (1.81, 2.50)x TTFT/prefill slowdown.");
    }
  } else if (kvRes.error === "non_qat_q4_refused_for_exact_quote_rag") {
    warnings.push(
      "Refused: non-QAT Q4_0 KV drops to 0/10 needles and cannot be used for Exact-Quote RAG.",
    );
  }
  if (laneRes.ok) {
    warnings.push(...laneRes.value.warnings);
  } else {
    warnings.push(dualLaneErrorMessage(laneRes.error));
  }

  return {
    kvAdvice: kvRes.ok ? kvRes.value : null,
    kvError: kvRes.ok ? null : kvRes.error,
    laneReport: laneRes.ok ? laneRes.value : null,
    laneError: laneRes.ok ? null : laneRes.error,
    laneErrorText: laneRes.ok ? null : dualLaneErrorMessage(laneRes.error),
    warnings: Array.from(new Set(warnings)),
    fourBucketSummary: kvRes.ok ? formatFourBuckets(kvRes.value.four_bucket_kv) : null,
  };
}

/** Returns only license-verified opt-in MIT/Apache starter-pack templates (`default_enabled: false`). */
export function verifiedStarterPackCatalog(): StarterPackTemplate[] {
  return starterPackTemplateRegistry().filter(
    (entry) => validatePromptTemplateLicense(entry).ok,
  );
}

// ---------------------------------------------------------------------------
// NXH-W12-03: Pre-Download Physics & AirLLM-Trap Evaluator (Kai's 4 Questions)
// ---------------------------------------------------------------------------

export const PRE_DOWNLOAD_DEFAULT_TARGET_TOKENS = 500;
export const MAX_PRE_DOWNLOAD_TARGET_TOKENS = 1_000_000;
export const MAX_PRE_DOWNLOAD_BATCH_SIZE = 4_096;
export const MAX_PRE_DOWNLOAD_MODEL_ID_BYTES = 128;
export const DISK_SPLIT_MULTIPLIER = 2;
export const LARGE_MODEL_DISK_WARN_BYTES = 100_000_000_000;
export const AIRLLM_SLOW_TOK_SECS_THRESHOLD = 10;

export type DownloadRunMode = "interactive_chat" | "offline_flexgen_batch";
export type PhysicsBottleneckBus = "ssd" | "ram" | "pcie";
export type RecommendedDownloadRunner =
  | "direct_ram_bypass"
  | "sparse_moe_engine"
  | "offline_flexgen_batch"
  | "streaming_warn_slow"
  | "blocked_insufficient_disk";

export interface PreDownloadPhysicsInput {
  model_id: string;
  total_model_bytes: number;
  active_stream_bytes: number;
  free_ram_bytes: number;
  free_disk_bytes: number;
  b_ssd_bps: number;
  b_ram_bps: number;
  b_pcie_bps: number;
  is_sparse_moe?: boolean;
  engine_supports_sparse_experts?: boolean;
  mode: DownloadRunMode;
  target_tokens: number;
  batch_size: number;
}

export interface PreDownloadPhysicsReport {
  model_id: string;
  fits_in_free_ram: boolean;
  skip_gpu_streaming: boolean;
  effective_stream_bytes: number;
  bottleneck_bus: PhysicsBottleneckBus;
  bottleneck_bandwidth_bps: number;
  t_tok_floor_secs: number;
  amortized_t_tok_secs: number;
  total_time_secs: number;
  required_split_disk_bytes: number;
  disk_split_sufficient: boolean;
  disk_split_warning: boolean;
  sparse_expert_warning: boolean;
  offline_batch_only: boolean;
  flags_405b_trap: boolean;
  airllm_trap_flagged: boolean;
  recommended_runner: RecommendedDownloadRunner;
  warnings: string[];
}

export type PreDownloadPhysicsError =
  | "invalid_model_id"
  | "non_positive_or_nan_input"
  | "active_bytes_exceed_total"
  | "invalid_target_tokens"
  | "invalid_batch_size"
  | "non_finite_derived_metric";

function isFinitePositive(v: number): boolean {
  return typeof v === "number" && Number.isFinite(v) && v > 0;
}

function isFiniteNonNegative(v: number): boolean {
  return typeof v === "number" && Number.isFinite(v) && v >= 0;
}

/** Evaluates Kai's 4-question Pre-Download Physics & AirLLM-trap check mirroring Rust. */
export function evaluatePreDownloadPhysics(
  input: PreDownloadPhysicsInput,
): Result<PreDownloadPhysicsReport, PreDownloadPhysicsError> {
  if (!isSafeNonEmptyText(input.model_id, MAX_PRE_DOWNLOAD_MODEL_ID_BYTES)) {
    return { ok: false, error: "invalid_model_id" };
  }
  if (
    !isFinitePositive(input.total_model_bytes) ||
    !isFinitePositive(input.active_stream_bytes) ||
    !isFinitePositive(input.b_ssd_bps) ||
    !isFinitePositive(input.b_ram_bps) ||
    !isFinitePositive(input.b_pcie_bps) ||
    !isFiniteNonNegative(input.free_ram_bytes) ||
    !isFiniteNonNegative(input.free_disk_bytes)
  ) {
    return { ok: false, error: "non_positive_or_nan_input" };
  }
  if (input.active_stream_bytes > input.total_model_bytes) {
    return { ok: false, error: "active_bytes_exceed_total" };
  }
  if (
    !Number.isInteger(input.target_tokens) ||
    input.target_tokens <= 0 ||
    input.target_tokens > MAX_PRE_DOWNLOAD_TARGET_TOKENS
  ) {
    return { ok: false, error: "invalid_target_tokens" };
  }
  if (
    !Number.isInteger(input.batch_size) ||
    input.batch_size <= 0 ||
    input.batch_size > MAX_PRE_DOWNLOAD_BATCH_SIZE
  ) {
    return { ok: false, error: "invalid_batch_size" };
  }

  const isSparseMoe = input.is_sparse_moe === true;
  const engineSupportsSparse = input.engine_supports_sparse_experts === true;
  const fitsInFreeRam = input.total_model_bytes <= input.free_ram_bytes;
  const skipGpuStreaming = fitsInFreeRam;
  // A model held in RAM is not streamed from disk, so the streaming trap does not apply to it.
  const sparseExpertWarning = !fitsInFreeRam && isSparseMoe && !engineSupportsSparse;
  const effectiveStreamBytes = sparseExpertWarning
    ? input.total_model_bytes
    : input.active_stream_bytes;

  let bottleneckBus: PhysicsBottleneckBus;
  let bottleneckBandwidthBps: number;
  // Held in RAM: tokens are limited by RAM bandwidth, never by the disk or the GPU link.
  if (fitsInFreeRam) {
    bottleneckBus = "ram";
    bottleneckBandwidthBps = input.b_ram_bps;
  } else if (input.b_ssd_bps <= input.b_ram_bps && input.b_ssd_bps <= input.b_pcie_bps) {
    bottleneckBus = "ssd";
    bottleneckBandwidthBps = input.b_ssd_bps;
  } else if (input.b_pcie_bps <= input.b_ram_bps) {
    bottleneckBus = "pcie";
    bottleneckBandwidthBps = input.b_pcie_bps;
  } else {
    bottleneckBus = "ram";
    bottleneckBandwidthBps = input.b_ram_bps;
  }

  const tTokFloorSecs = effectiveStreamBytes / bottleneckBandwidthBps;
  const requiredSplitDiskBytes = input.total_model_bytes * DISK_SPLIT_MULTIPLIER;
  const totalTimeSecs = tTokFloorSecs * input.target_tokens;
  const amortizedTTokSecs = tTokFloorSecs / input.batch_size;

  if (
    !Number.isFinite(tTokFloorSecs) ||
    !Number.isFinite(requiredSplitDiskBytes) ||
    !Number.isFinite(totalTimeSecs) ||
    !Number.isFinite(amortizedTTokSecs)
  ) {
    return { ok: false, error: "non_finite_derived_metric" };
  }

  const is405b = input.model_id.toLowerCase().includes("405b");
  const diskSplitSufficient = input.free_disk_bytes >= requiredSplitDiskBytes;
  // Only a model that has to be split for streaming needs twice its size; one that fits in RAM needs one copy.
  const downloadFits = input.free_disk_bytes >= input.total_model_bytes;
  const diskBlocked = fitsInFreeRam ? !downloadFits : !diskSplitSufficient;
  const diskSplitWarning =
    diskBlocked || (!fitsInFreeRam && (input.total_model_bytes >= LARGE_MODEL_DISK_WARN_BYTES || is405b));
  const offlineBatchOnly = input.mode === "offline_flexgen_batch";
  const flags405bTrap = is405b && !fitsInFreeRam;
  const airllmTrapFlagged =
    !fitsInFreeRam &&
    (tTokFloorSecs >= AIRLLM_SLOW_TOK_SECS_THRESHOLD ||
      sparseExpertWarning ||
      flags405bTrap ||
      !diskSplitSufficient);

  let recommendedRunner: RecommendedDownloadRunner;
  if (diskBlocked) {
    recommendedRunner = "blocked_insufficient_disk";
  } else if (fitsInFreeRam) {
    recommendedRunner = "direct_ram_bypass";
  } else if (offlineBatchOnly) {
    recommendedRunner = "offline_flexgen_batch";
  } else if (isSparseMoe && engineSupportsSparse) {
    recommendedRunner = "sparse_moe_engine";
  } else {
    recommendedRunner = "streaming_warn_slow";
  }

  const warnings: string[] = [];
  if (fitsInFreeRam) {
    warnings.push(
      "Q1 RAM-fit bypass (PR #324): model fits free RAM; skip GPU/AirLLM streaming and run direct RAM / in-place CPU.",
    );
  }
  if (diskSplitWarning && fitsInFreeRam) {
    warnings.push("Q2 disk: not enough free disk to download one copy of the model.");
  } else if (diskSplitWarning) {
    const reqTb = (requiredSplitDiskBytes / 1_000_000_000_000).toFixed(2);
    const freeTb = (input.free_disk_bytes / 1_000_000_000_000).toFixed(2);
    warnings.push(
      flags405bTrap
        ? `Q2 2x split disk warning (Llama-3.1-405B trap): requires ~${reqTb} TB free disk during split (${freeTb} TB available).`
        : `Q2 2x split disk warning: requires ~${reqTb} TB free disk during split (${freeTb} TB available).`,
    );
  }
  if (flags405bTrap || (!fitsInFreeRam && tTokFloorSecs >= AIRLLM_SLOW_TOK_SECS_THRESHOLD)) {
    const totalHrs = (totalTimeSecs / 3_600).toFixed(1);
    warnings.push(
      `Q2 AirLLM-trap floor: ${tTokFloorSecs.toFixed(1)} s/tok (~${totalHrs} h for ${input.target_tokens} tokens) on bottleneck bus.`,
    );
  }
  if (sparseExpertWarning) {
    warnings.push(
      "Q3 Sparse-MoE trap: engine lacks per-expert loading, so full weights stream every token; prefer sparse-expert runner.",
    );
  }
  if (offlineBatchOnly) {
    warnings.push(
      `Q4 Offline FlexGen batch mode (CCR-1 background only): amortized ~${amortizedTTokSecs.toFixed(2)} s/tok at B=${input.batch_size}; never foreground interactive chat.`,
    );
  } else if (!fitsInFreeRam && tTokFloorSecs >= AIRLLM_SLOW_TOK_SECS_THRESHOLD) {
    warnings.push(
      "Q4 Interactive chat discouraged at >=10 s/tok; switch to offline FlexGen batch (CCR-1) or a smaller RAM-fitting model.",
    );
  }

  return {
    ok: true,
    value: {
      model_id: input.model_id.trim(),
      fits_in_free_ram: fitsInFreeRam,
      skip_gpu_streaming: skipGpuStreaming,
      effective_stream_bytes: effectiveStreamBytes,
      bottleneck_bus: bottleneckBus,
      bottleneck_bandwidth_bps: bottleneckBandwidthBps,
      t_tok_floor_secs: tTokFloorSecs,
      amortized_t_tok_secs: amortizedTTokSecs,
      total_time_secs: totalTimeSecs,
      required_split_disk_bytes: requiredSplitDiskBytes,
      disk_split_sufficient: diskSplitSufficient,
      disk_split_warning: diskSplitWarning,
      sparse_expert_warning: sparseExpertWarning,
      offline_batch_only: offlineBatchOnly,
      flags_405b_trap: flags405bTrap,
      airllm_trap_flagged: airllmTrapFlagged,
      recommended_runner: recommendedRunner,
      warnings,
    },
  };
}

export type PreDownloadModelPresetId =
  | "qwen_2_5_coder_7b_q4"
  | "qwen_2_5_coder_32b_q4"
  | "llama_3_1_70b_q4"
  | "llama_3_1_405b_bf16"
  | "deepseek_v3_671b_fp8"
  | "kimi_k3_2_8t_mxfp4";

export interface PreDownloadModelPreset {
  readonly id: PreDownloadModelPresetId;
  readonly model_id: string;
  readonly label: string;
  readonly total_model_bytes: number;
  readonly active_stream_bytes: number;
  readonly is_sparse_moe: boolean;
}

export const PRE_DOWNLOAD_MODEL_PRESETS: readonly PreDownloadModelPreset[] = [
  {
    id: "qwen_2_5_coder_7b_q4",
    model_id: "Qwen2.5-Coder-7B-Q4",
    label: "Qwen2.5-Coder-7B (Q4, 4.7 GB)",
    total_model_bytes: 4_700_000_000,
    active_stream_bytes: 4_700_000_000,
    is_sparse_moe: false,
  },
  {
    id: "qwen_2_5_coder_32b_q4",
    model_id: "Qwen2.5-Coder-32B-Q4",
    label: "Qwen2.5-Coder-32B (Q4, 17.6 GB)",
    total_model_bytes: 17_600_000_000,
    active_stream_bytes: 17_600_000_000,
    is_sparse_moe: false,
  },
  {
    id: "llama_3_1_70b_q4",
    model_id: "Llama-3.1-70B-Q4",
    label: "Llama-3.1-70B (Q4, 42 GB)",
    total_model_bytes: 42_000_000_000,
    active_stream_bytes: 42_000_000_000,
    is_sparse_moe: false,
  },
  {
    id: "llama_3_1_405b_bf16",
    model_id: "Llama-3.1-405B-BF16",
    label: "Llama-3.1-405B (BF16, 811 GB / 1.62 TB split)",
    total_model_bytes: 811_000_000_000,
    active_stream_bytes: 811_000_000_000,
    is_sparse_moe: false,
  },
  {
    id: "deepseek_v3_671b_fp8",
    model_id: "DeepSeek-V3-671B-FP8",
    label: "DeepSeek-V3-671B (FP8 MoE, 688 GB / 37 GB active)",
    total_model_bytes: 688_000_000_000,
    active_stream_bytes: 37_000_000_000,
    is_sparse_moe: true,
  },
  {
    id: "kimi_k3_2_8t_mxfp4",
    model_id: "Kimi-K3-2.8T-MXFP4",
    label: "Kimi-K3-2.8T (MXFP4 MoE, 1.56 TB / 93 GB active)",
    total_model_bytes: 1_560_000_000_000,
    active_stream_bytes: 93_000_000_000,
    is_sparse_moe: true,
  },
];

export type PreDownloadHwPresetId =
  | "laptop_8gb_pcie3"
  | "laptop_32gb_pcie4"
  | "workstation_64gb_pcie5"
  | "workstation_128gb_pcie5";

export interface PreDownloadHwPreset {
  readonly id: PreDownloadHwPresetId;
  readonly label: string;
  readonly free_ram_bytes: number;
  readonly free_disk_bytes: number;
  readonly b_ssd_bps: number;
  readonly b_ram_bps: number;
  readonly b_pcie_bps: number;
}

export const PRE_DOWNLOAD_HW_PRESETS: readonly PreDownloadHwPreset[] = [
  {
    id: "laptop_8gb_pcie3",
    label: "Laptop 8 GB RAM · PCIe 3.0 NVMe (3.5 GB/s)",
    free_ram_bytes: 6_000_000_000,
    free_disk_bytes: 250_000_000_000,
    b_ssd_bps: 3_500_000_000,
    b_ram_bps: 40_000_000_000,
    b_pcie_bps: 7_880_000_000,
  },
  {
    id: "laptop_32gb_pcie4",
    label: "Laptop 32 GB RAM · PCIe 4.0 NVMe (7.45 GB/s)",
    free_ram_bytes: 24_000_000_000,
    free_disk_bytes: 1_000_000_000_000,
    b_ssd_bps: 7_450_000_000,
    b_ram_bps: 89_600_000_000,
    b_pcie_bps: 15_750_000_000,
  },
  {
    id: "workstation_64gb_pcie5",
    label: "Workstation 64 GB RAM · PCIe 5.0 NVMe (14.7 GB/s)",
    free_ram_bytes: 52_000_000_000,
    free_disk_bytes: 2_000_000_000_000,
    b_ssd_bps: 14_700_000_000,
    b_ram_bps: 102_400_000_000,
    b_pcie_bps: 31_500_000_000,
  },
  {
    id: "workstation_128gb_pcie5",
    label: "Workstation 128 GB RAM · PCIe 5.0 NVMe (14.7 GB/s)",
    free_ram_bytes: 112_000_000_000,
    free_disk_bytes: 4_000_000_000_000,
    b_ssd_bps: 14_700_000_000,
    b_ram_bps: 179_200_000_000,
    b_pcie_bps: 63_000_000_000,
  },
];

export const PRE_DOWNLOAD_MODE_OPTIONS: readonly { readonly id: DownloadRunMode; readonly label: string }[] = [
  { id: "interactive_chat", label: "Interactive Chat (foreground, CCR-1)" },
  { id: "offline_flexgen_batch", label: "Offline FlexGen Batch (background only)" },
];

export const PRE_DOWNLOAD_BATCH_SIZE_OPTIONS: readonly number[] = [1, 8, 16, 32, 50];

/** Formats SI bytes (TB/GB) and durations for the Pre-Download Physics card (plain text, CWE-79). */
export function formatSiBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 GB";
  if (bytes >= 1_000_000_000_000) return `${(bytes / 1_000_000_000_000).toFixed(2)} TB`;
  return `${(bytes / 1_000_000_000).toFixed(1)} GB`;
}

export function formatDurationCompact(secs: number): string {
  if (!Number.isFinite(secs) || secs < 0) return "n/a";
  if (secs >= 3_600) return `${(secs / 3_600).toFixed(1)} h`;
  if (secs >= 60) return `${(secs / 60).toFixed(1)} min`;
  return `${secs.toFixed(1)} s`;
}

/** Builds a concrete physics check from CCR-3 picker preset IDs. */
export function evaluatePreDownloadFromPresets(input: {
  modelPresetId: PreDownloadModelPresetId;
  hwPresetId: PreDownloadHwPresetId;
  mode: DownloadRunMode;
  batchSize: number;
  engineSupportsSparseExperts: boolean;
  targetTokens?: number;
}): Result<PreDownloadPhysicsReport, PreDownloadPhysicsError> {
  const model =
    PRE_DOWNLOAD_MODEL_PRESETS.find((item) => item.id === input.modelPresetId) ??
    PRE_DOWNLOAD_MODEL_PRESETS[0];
  const hw =
    PRE_DOWNLOAD_HW_PRESETS.find((item) => item.id === input.hwPresetId) ??
    PRE_DOWNLOAD_HW_PRESETS[1];
  return evaluatePreDownloadPhysics({
    model_id: model.model_id,
    total_model_bytes: model.total_model_bytes,
    active_stream_bytes: model.active_stream_bytes,
    free_ram_bytes: hw.free_ram_bytes,
    free_disk_bytes: hw.free_disk_bytes,
    b_ssd_bps: hw.b_ssd_bps,
    b_ram_bps: hw.b_ram_bps,
    b_pcie_bps: hw.b_pcie_bps,
    is_sparse_moe: model.is_sparse_moe,
    engine_supports_sparse_experts: input.engineSupportsSparseExperts,
    mode: input.mode,
    target_tokens: input.targetTokens ?? PRE_DOWNLOAD_DEFAULT_TARGET_TOKENS,
    batch_size: input.batchSize,
  });
}

// ---------------------------------------------------------------------------
// NXH-W12-02: Nexus-KV2 Exact-Span SHA-256 Byte-Anchor Verifier (pure FIPS 180-4)
// ---------------------------------------------------------------------------

export const NEXUS_KV2_ANCHOR_SCHEMA = "nexus.kv2_span_anchor.v1";
export const MAX_KV2_SPAN_SOURCE_BYTES = 1_048_576;

const LOWER_SHA256_RE = /^[0-9a-f]{64}$/;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/** Synchronous zero-dependency FIPS 180-4 SHA-256 returning lowercase 64-char hex. */
export function sha256Hex(bytes: Uint8Array): string {
  const len = bytes.length;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes, 0);
  buf[len] = 0x80;
  const bitLen = BigInt(len) * 8n;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  view.setUint32(paddedLen - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, "0"))
    .join("");
}

function constantTimeEqualAscii(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export interface Kv2SpanAnchor {
  schema: string;
  start_byte: number;
  end_byte: number;
  expected_sha256: string;
}

export interface Kv2SpanVerification {
  start_byte: number;
  end_byte: number;
  verified_byte_len: number;
  computed_sha256: string;
  exact_match: true;
}

export type Kv2AnchorError =
  | "invalid_schema"
  | "source_too_large"
  | "invalid_byte_range"
  | "empty_span"
  | "invalid_expected_digest"
  | "digest_mismatch";

/** Creates a Nexus-KV2 exact-span SHA-256 byte anchor mirroring Rust. */
export function createKv2SpanAnchor(
  sourceBytes: Uint8Array,
  startByte: number,
  endByte: number,
): Result<Kv2SpanAnchor, Kv2AnchorError> {
  if (sourceBytes.length > MAX_KV2_SPAN_SOURCE_BYTES) {
    return { ok: false, error: "source_too_large" };
  }
  if (
    !Number.isSafeInteger(startByte) ||
    !Number.isSafeInteger(endByte) ||
    startByte < 0 ||
    startByte > endByte ||
    endByte > sourceBytes.length
  ) {
    return { ok: false, error: "invalid_byte_range" };
  }
  if (startByte === endByte) {
    return { ok: false, error: "empty_span" };
  }
  return {
    ok: true,
    value: {
      schema: NEXUS_KV2_ANCHOR_SCHEMA,
      start_byte: startByte,
      end_byte: endByte,
      expected_sha256: sha256Hex(sourceBytes.subarray(startByte, endByte)),
    },
  };
}

/** Verifies a Nexus-KV2 exact-span SHA-256 byte anchor in constant time (CWE-208). */
export function verifyKv2SpanAnchor(
  sourceBytes: Uint8Array,
  anchor: Kv2SpanAnchor,
): Result<Kv2SpanVerification, Kv2AnchorError> {
  if (anchor.schema !== NEXUS_KV2_ANCHOR_SCHEMA) {
    return { ok: false, error: "invalid_schema" };
  }
  if (sourceBytes.length > MAX_KV2_SPAN_SOURCE_BYTES) {
    return { ok: false, error: "source_too_large" };
  }
  if (
    !Number.isSafeInteger(anchor.start_byte) ||
    !Number.isSafeInteger(anchor.end_byte) ||
    anchor.start_byte < 0 ||
    anchor.start_byte > anchor.end_byte ||
    anchor.end_byte > sourceBytes.length
  ) {
    return { ok: false, error: "invalid_byte_range" };
  }
  if (anchor.start_byte === anchor.end_byte) {
    return { ok: false, error: "empty_span" };
  }
  if (!LOWER_SHA256_RE.test(anchor.expected_sha256)) {
    return { ok: false, error: "invalid_expected_digest" };
  }
  const span = sourceBytes.subarray(anchor.start_byte, anchor.end_byte);
  const computed = sha256Hex(span);
  if (!constantTimeEqualAscii(computed, anchor.expected_sha256)) {
    return { ok: false, error: "digest_mismatch" };
  }
  return {
    ok: true,
    value: {
      start_byte: anchor.start_byte,
      end_byte: anchor.end_byte,
      verified_byte_len: span.length,
      computed_sha256: computed,
      exact_match: true,
    },
  };
}

// ---------------------------------------------------------------------------
// NTI-69: Bounded Approval TTL (<= 900 s) + Single-Use Nonce Replay Guard
// ---------------------------------------------------------------------------

export const MAX_NTI69_APPROVAL_TTL_SECS = 900;
export const MAX_NTI69_NONCE_BYTES = 128;
export const MAX_NTI69_CONSUMED_NONCES = 4_096;

const ASCII_GRAPHIC_NONCE_RE = /^[\x21-\x7e]+$/;

export interface Nti69TtlVerdict {
  nonce: string;
  ttl_secs: number;
  remaining_secs: number;
  expires_at_epoch_s: number;
}

export type Nti69TtlError =
  | "invalid_nonce"
  | "invalid_timestamp"
  | "approval_expired"
  | "ttl_exceeds_max_900s"
  | "nonce_replayed"
  | "nonce_cache_full";

/** Validates an NTI-69 approval TTL window (`1..=900 s`, rejecting `901 s` and `1095 d`). */
export function validateNti69TtlWindow(
  issuedAtEpochS: number,
  expiresAtEpochS: number,
  nowEpochS: number,
): Result<{ ttl_secs: number; remaining_secs: number }, Nti69TtlError> {
  if (
    !Number.isSafeInteger(issuedAtEpochS) ||
    !Number.isSafeInteger(expiresAtEpochS) ||
    !Number.isSafeInteger(nowEpochS) ||
    issuedAtEpochS < 0 ||
    expiresAtEpochS < 0 ||
    nowEpochS < 0 ||
    issuedAtEpochS > nowEpochS
  ) {
    return { ok: false, error: "invalid_timestamp" };
  }
  if (expiresAtEpochS <= nowEpochS) {
    return { ok: false, error: "approval_expired" };
  }
  const issuedTtl = expiresAtEpochS - issuedAtEpochS;
  if (!Number.isSafeInteger(issuedTtl) || issuedTtl <= 0) {
    return { ok: false, error: "invalid_timestamp" };
  }
  if (issuedTtl > MAX_NTI69_APPROVAL_TTL_SECS) {
    return { ok: false, error: "ttl_exceeds_max_900s" };
  }
  const remainingTtl = expiresAtEpochS - nowEpochS;
  if (!Number.isSafeInteger(remainingTtl) || remainingTtl > MAX_NTI69_APPROVAL_TTL_SECS) {
    return { ok: false, error: "ttl_exceeds_max_900s" };
  }
  return { ok: true, value: { ttl_secs: issuedTtl, remaining_secs: remainingTtl } };
}

export interface Nti69NonceLedger {
  checkAndConsume(
    nonce: string,
    issuedAtEpochS: number,
    expiresAtEpochS: number,
    nowEpochS: number,
  ): Result<Nti69TtlVerdict, Nti69TtlError>;
  consumedLen(): number;
}

/** Creates a bounded in-memory single-use nonce replay ledger mirroring Rust. */
export function createNti69NonceLedger(): Nti69NonceLedger {
  const consumed = new Map<string, number>();
  return {
    consumedLen(): number {
      return consumed.size;
    },
    checkAndConsume(
      nonce: string,
      issuedAtEpochS: number,
      expiresAtEpochS: number,
      nowEpochS: number,
    ): Result<Nti69TtlVerdict, Nti69TtlError> {
      if (
        typeof nonce !== "string" ||
        nonce.length === 0 ||
        utf8Encoder.encode(nonce).byteLength > MAX_NTI69_NONCE_BYTES ||
        !ASCII_GRAPHIC_NONCE_RE.test(nonce)
      ) {
        return { ok: false, error: "invalid_nonce" };
      }
      const win = validateNti69TtlWindow(issuedAtEpochS, expiresAtEpochS, nowEpochS);
      if (!win.ok) return win;

      for (const [seenNonce, exp] of consumed.entries()) {
        if (exp <= nowEpochS) {
          consumed.delete(seenNonce);
        }
      }
      if (consumed.has(nonce)) {
        return { ok: false, error: "nonce_replayed" };
      }
      if (consumed.size >= MAX_NTI69_CONSUMED_NONCES) {
        return { ok: false, error: "nonce_cache_full" };
      }
      consumed.set(nonce, expiresAtEpochS);
      return {
        ok: true,
        value: {
          nonce,
          ttl_secs: win.value.ttl_secs,
          remaining_secs: win.value.remaining_secs,
          expires_at_epoch_s: expiresAtEpochS,
        },
      };
    },
  };
}

export { ALLOWED_DUAL_LANE_KEYS };
