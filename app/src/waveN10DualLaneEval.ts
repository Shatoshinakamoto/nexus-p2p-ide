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

export { ALLOWED_DUAL_LANE_KEYS };
