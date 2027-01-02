/**
 * tests/waveN10DualLaneEval.test.ts -- unit tests for src/waveN10DualLaneEval.ts
 * (picked up by `npm test`: `node --test tests/*.test.ts`).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildDualLaneAdvisorView,
  COMPRESSION_EVAL_SCHEMA,
  DEFAULT_MAX_PASS_AT_1_DROP_BPS,
  evaluateCompressionReceipt,
  formatBytesCompact,
  MAX_EVAL_PAYLOAD_BYTES,
  parseBloodVersion,
  resolveRouteCHonestyBadge,
  validateCompressionEvalJson,
  validateDualLaneConfig,
  validateDualLaneCrossover,
  verifiedStarterPackCatalog,
} from "../src/waveN10DualLaneEval.ts";
import { ROUTE_C_HANDOFF_SCHEMA } from "../src/waveN9AdvisorTemplates.ts";

function validEvalJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema: COMPRESSION_EVAL_SCHEMA,
    pattern: "caveman",
    task_suite_id: "monorepo-rust-eval-v1",
    spdx_license: "MIT",
    license_verified_on_disk: true,
    paired_task_count: 25,
    baseline_input_tokens: 100_000,
    candidate_input_tokens: 68_000,
    baseline_pass_at_1_bps: 8_400,
    candidate_pass_at_1_bps: 8_300,
    max_allowed_pass_drop_bps: DEFAULT_MAX_PASS_AT_1_DROP_BPS,
    baseline_cold_ms: 4_200,
    candidate_cold_ms: 3_900,
    baseline_warm_ms: 1_500,
    candidate_warm_ms: 1_100,
    default_enabled: false,
    ...overrides,
  });
}

test("NXH-W9-01 parseBloodVersion enforces strict major.minor.patch", () => {
  assert.deepEqual(parseBloodVersion("0.0.30"), {
    ok: true,
    value: { major: 0, minor: 0, patch: 30 },
  });
  assert.deepEqual(parseBloodVersion("v0.0.31"), {
    ok: true,
    value: { major: 0, minor: 0, patch: 31 },
  });
  for (const bad of ["", "0.0", "0.0.30.1", "0.0.30-alpha", "0.0.30+dirty", "00.0.30", "x.y.z"]) {
    assert.deepEqual(parseBloodVersion(bad), { ok: false, error: "invalid_blood_version" }, bad);
  }
});

test("NXH-W9-01 Dual-Lane enforces 4..64 agents, Blood >= 0.0.30, auth, seal, and k-pools", () => {
  const single = validateDualLaneConfig({ lane: "fast_single_chat", agent_count: 1 });
  assert.equal(single.ok, true);
  if (single.ok) {
    assert.equal(single.value.default_enabled, false);
    assert.equal(single.value.shared_prefix_active, false);
    assert.equal(single.value.blood_companion_allowed, false);
  }

  assert.deepEqual(
    validateDualLaneConfig({ lane: "fast_single_chat", agent_count: 4 }),
    { ok: false, error: "fast_single_chat_requires_one_agent" },
  );
  assert.deepEqual(
    validateDualLaneConfig({
      lane: "fast_single_chat",
      agent_count: 1,
      enable_llama_blood_companion: true,
    }),
    { ok: false, error: "companion_not_allowed_on_single_chat" },
  );

  for (const badCount of [0, 3, 65]) {
    assert.deepEqual(
      validateDualLaneConfig({
        lane: "shared_prefix_multi_agent_swarm",
        agent_count: badCount,
        workload: "web_crawl",
        loopback_auth_enabled: true,
      }),
      { ok: false, error: "swarm_agent_count_out_of_range" },
    );
  }

  assert.deepEqual(
    validateDualLaneConfig({
      lane: "shared_prefix_multi_agent_swarm",
      agent_count: 8,
      workload: "web_browse",
      default_enabled: true,
      loopback_auth_enabled: true,
    }),
    { ok: false, error: "companion_must_default_disabled" },
  );

  assert.deepEqual(
    validateDualLaneConfig({
      lane: "shared_prefix_multi_agent_swarm",
      agent_count: 8,
      workload: "video_analysis",
      loopback_auth_enabled: false,
    }),
    { ok: false, error: "loopback_auth_required" },
  );

  assert.deepEqual(
    validateDualLaneConfig({
      lane: "shared_prefix_multi_agent_swarm",
      agent_count: 16,
      workload: "transcript_pull",
      loopback_auth_enabled: true,
      enable_llama_blood_companion: true,
      blood_version: "0.0.28",
      net_seal_enabled: true,
    }),
    { ok: false, error: "blood_version_below_minimum" },
  );

  assert.deepEqual(
    validateDualLaneConfig({
      lane: "shared_prefix_multi_agent_swarm",
      agent_count: 16,
      workload: "parallel_research",
      loopback_auth_enabled: true,
      enable_llama_blood_companion: true,
      blood_version: "0.0.30",
      net_seal_enabled: true,
      kv_cache_dir_requested: true,
    }),
    { ok: false, error: "kv_cache_dir_refused_on_windows_companion" },
  );

  const okSwarm = validateDualLaneConfig({
    lane: "shared_prefix_multi_agent_swarm",
    agent_count: 64,
    workload: "parallel_research",
    loopback_auth_enabled: true,
    enable_llama_blood_companion: true,
    blood_version: "0.0.30",
    net_seal_enabled: true,
    dory_loop_k_pools: [1, 4],
    k_pool_isolated: true,
  });
  assert.equal(okSwarm.ok, true);
  if (okSwarm.ok) {
    assert.equal(okSwarm.value.blood_companion_allowed, true);
    assert.equal(okSwarm.value.shared_prefix_active, true);
    assert.ok(okSwarm.value.warnings.some((w) => w.includes("0.0.30")));
    assert.ok(okSwarm.value.warnings.some((w) => w.includes("173->67")));
  }

  assert.deepEqual(
    validateDualLaneConfig({
      lane: "shared_prefix_multi_agent_swarm",
      agent_count: 8,
      workload: "developer_swarm",
      loopback_auth_enabled: true,
      dory_loop_k_pools: [1, 4],
      k_pool_isolated: false,
    }),
    { ok: false, error: "mixed_loop_k_pools_rejected" },
  );

  assert.deepEqual(
    validateDualLaneCrossover({
      agent_count: 16,
      cold_ttft_ms: 420,
      warm_ttft_ms: 275,
      single_chat_baseline_ttft_ms: 16,
      single_chat_regression_bps: 0,
      shared_prefix_kv_bytes: 3_900_000_000,
      unshared_prefix_kv_bytes: 9_800_000_000,
      loopback_auth_enforced: true,
    }),
    { ok: true, value: true },
  );
  assert.deepEqual(
    validateDualLaneCrossover({
      agent_count: 16,
      cold_ttft_ms: 420,
      warm_ttft_ms: 275,
      single_chat_baseline_ttft_ms: 16,
      single_chat_regression_bps: 10,
      shared_prefix_kv_bytes: 3_900_000_000,
      unshared_prefix_kv_bytes: 9_800_000_000,
      loopback_auth_enforced: true,
    }),
    { ok: false, error: "single_chat_regression_detected" },
  );
});

test("NXH-W9-05 compression eval requires paired pass@1 and rejects regressions/bad licenses", () => {
  for (const pattern of ["caveman", "headroom", "graphify", "understand_anything", "custom_clean_room"]) {
    const res = validateCompressionEvalJson(validEvalJson({ pattern }));
    assert.equal(res.ok, true, pattern);
    if (res.ok) {
      assert.equal(res.value.recommended_for_adoption, true);
      assert.equal(res.value.token_savings_bps, 3_200);
      assert.equal(res.value.token_delta_bps, -3_200);
      assert.equal(res.value.pass_at_1_drop_bps, 100);
      assert.equal(res.value.cold_latency_delta_ms, -300);
      assert.equal(res.value.warm_latency_delta_ms, -400);
    }
  }

  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ baseline_pass_at_1_bps: null })),
    { ok: false, error: "missing_accuracy_baseline" },
  );
  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ candidate_pass_at_1_bps: null })),
    { ok: false, error: "missing_candidate_accuracy" },
  );
  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ candidate_pass_at_1_bps: 8_199 })),
    { ok: false, error: "accuracy_drop_exceeds_threshold" },
  );
  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ license_verified_on_disk: false })),
    { ok: false, error: "license_not_verified_on_disk" },
  );
  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ spdx_license: "AGPL-3.0" })),
    { ok: false, error: "forbidden_or_missing_license" },
  );
  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ spdx_license: "MIT + No-Claude" })),
    { ok: false, error: "forbidden_or_missing_license" },
  );
  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ default_enabled: true })),
    { ok: false, error: "must_default_disabled" },
  );
  assert.deepEqual(validateCompressionEvalJson(""), { ok: false, error: "empty_payload" });
  assert.deepEqual(
    validateCompressionEvalJson(" ".repeat(MAX_EVAL_PAYLOAD_BYTES + 1)),
    { ok: false, error: "payload_too_large" },
  );
  assert.deepEqual(
    validateCompressionEvalJson(validEvalJson({ extra: 1 })),
    { ok: false, error: "invalid_json" },
  );

  const noSavings = evaluateCompressionReceipt({
    schema: COMPRESSION_EVAL_SCHEMA,
    pattern: "headroom",
    task_suite_id: "suite-1",
    spdx_license: "Apache-2.0",
    license_verified_on_disk: true,
    paired_task_count: 10,
    baseline_input_tokens: 50_000,
    candidate_input_tokens: 55_000,
    baseline_pass_at_1_bps: 8_000,
    candidate_pass_at_1_bps: 8_000,
    max_allowed_pass_drop_bps: 200,
    baseline_cold_ms: 1000,
    candidate_cold_ms: 950,
    baseline_warm_ms: 500,
    candidate_warm_ms: 480,
    default_enabled: false,
  });
  assert.equal(noSavings.ok, true);
  if (noSavings.ok) {
    assert.equal(noSavings.value.status, "rejected_no_token_savings");
    assert.equal(noSavings.value.recommended_for_adoption, false);
  }
});

test("Route C honesty badge resolver, advisor view, and template catalog stay fail-closed", () => {
  assert.deepEqual(resolveRouteCHonestyBadge(null), {
    badge: null,
    label: "No Route C handoff",
    nativeVerified: false,
    downgradedWarning: null,
  });

  const spoofedSummary = resolveRouteCHonestyBadge({
    verification_badge: "sandbox_verified_only",
    native_ready: true,
  });
  assert.equal(spoofedSummary.badge, "sandbox_verified_only");
  assert.equal(spoofedSummary.nativeVerified, false);
  assert.ok(spoofedSummary.downgradedWarning !== null);

  const spoofedJson = JSON.stringify({
    schema: ROUTE_C_HANDOFF_SCHEMA,
    verification_status: "verified_native",
    sandbox_only: true,
    compiler_id: "blood-0.0.28",
    native_compiler_exit_code: 0,
  });
  const downgraded = resolveRouteCHonestyBadge(
    { verification_badge: "verified_native", native_ready: true },
    spoofedJson,
  );
  assert.equal(downgraded.badge, "sandbox_verified_only");
  assert.equal(downgraded.nativeVerified, false);
  assert.ok(downgraded.downgradedWarning !== null);

  const realNativeJson = JSON.stringify({
    schema: ROUTE_C_HANDOFF_SCHEMA,
    verification_status: "verified_native",
    sandbox_only: false,
    compiler_id: "rustc-1.99.1",
    native_compiler_exit_code: 0,
  });
  const nativeOk = resolveRouteCHonestyBadge(
    { verification_badge: "verified_native", native_ready: true },
    realNativeJson,
  );
  assert.equal(nativeOk.badge, "verified_native");
  assert.equal(nativeOk.nativeVerified, true);
  assert.equal(nativeOk.downgradedWarning, null);

  const advisor = buildDualLaneAdvisorView({
    lane: "shared_prefix_multi_agent_swarm",
    tierId: "tier_24_gb",
    workload: "exact_quote_rag",
    swarmWorkload: "web_crawl",
    swarmAgentCount: 16,
    modelHint: "gemma-4 agnes-3.1-flash",
    kvQuant: "q8_0",
    enableLastKvOptIn: true,
    enableLossyKvHelper: true,
    enableLlamaBloodCompanion: true,
    bloodVersion: "0.0.28",
    netSealEnabled: true,
    loopbackAuthEnabled: true,
  });
  assert.equal(advisor.laneError, "blood_version_below_minimum");
  assert.ok(advisor.warnings.some((w) => w.includes("Gemma 4 Q8_0")));
  assert.ok(advisor.warnings.some((w) => w.includes("Agnes")));
  assert.ok(advisor.warnings.some((w) => w.includes("KVBits")));
  assert.ok(advisor.warnings.some((w) => w.includes("(1.81, 2.50)")));
  assert.ok(advisor.warnings.some((w) => w.includes("0.0.30")));
  assert.equal(formatBytesCompact(0), "0 B");
  assert.equal(formatBytesCompact(512 * 1024 * 1024), "512 MiB");

  const catalog = verifiedStarterPackCatalog();
  assert.equal(catalog.length, 6);
  for (const item of catalog) {
    assert.equal(item.default_enabled, false);
    assert.equal(item.requires_nti69_approval, true);
    assert.equal(item.auto_download, false);
    assert.equal(item.spdx_license, "MIT");
    assert.ok(item.upstream_url.startsWith("https://github.com/"));
  }
});
