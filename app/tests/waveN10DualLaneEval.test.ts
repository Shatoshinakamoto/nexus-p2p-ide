/**
 * tests/waveN10DualLaneEval.test.ts -- unit tests for src/waveN10DualLaneEval.ts
 * (picked up by `npm test`: `node --test tests/*.test.ts`).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildDualLaneAdvisorView,
  COMPRESSION_EVAL_SCHEMA,
  createKv2SpanAnchor,
  createNti69NonceLedger,
  DEFAULT_MAX_PASS_AT_1_DROP_BPS,
  evaluateCompressionReceipt,
  evaluatePreDownloadFromPresets,
  evaluatePreDownloadPhysics,
  formatBytesCompact,
  formatDurationCompact,
  formatSiBytes,
  MAX_EVAL_PAYLOAD_BYTES,
  NEXUS_KV2_ANCHOR_SCHEMA,
  parseBloodVersion,
  resolveRouteCHonestyBadge,
  sha256Hex,
  validateCompressionEvalJson,
  validateDualLaneConfig,
  validateDualLaneCrossover,
  verifiedStarterPackCatalog,
  verifyKv2SpanAnchor,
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

test("NXH-W12-03 pre-download physics flags 405B, RAM-fit bypass, sparse MoE, FlexGen batch, and NaN", () => {
  const llama405b = evaluatePreDownloadFromPresets({
    modelPresetId: "llama_3_1_405b_bf16",
    hwPresetId: "laptop_32gb_pcie4",
    mode: "interactive_chat",
    batchSize: 1,
    engineSupportsSparseExperts: false,
  });
  assert.equal(llama405b.ok, true);
  if (llama405b.ok) {
    assert.equal(llama405b.value.fits_in_free_ram, false);
    assert.equal(llama405b.value.skip_gpu_streaming, false);
    assert.equal(llama405b.value.disk_split_warning, true);
    assert.equal(llama405b.value.disk_split_sufficient, false);
    assert.equal(llama405b.value.flags_405b_trap, true);
    assert.equal(llama405b.value.airllm_trap_flagged, true);
    assert.equal(llama405b.value.bottleneck_bus, "ssd");
    assert.equal(llama405b.value.recommended_runner, "blocked_insufficient_disk");
    assert.ok(Math.abs(llama405b.value.t_tok_floor_secs - 811 / 7.45) < 1e-6);
    assert.ok(llama405b.value.warnings.some((w) => w.includes("1.62 TB")));
    assert.equal(formatSiBytes(llama405b.value.required_split_disk_bytes), "1.62 TB");
    assert.ok(formatDurationCompact(llama405b.value.total_time_secs).endsWith(" h"));
  }

  const ramFit = evaluatePreDownloadFromPresets({
    modelPresetId: "qwen_2_5_coder_32b_q4",
    hwPresetId: "laptop_32gb_pcie4",
    mode: "interactive_chat",
    batchSize: 1,
    engineSupportsSparseExperts: false,
  });
  assert.equal(ramFit.ok, true);
  if (ramFit.ok) {
    assert.equal(ramFit.value.fits_in_free_ram, true);
    assert.equal(ramFit.value.skip_gpu_streaming, true);
    assert.equal(ramFit.value.airllm_trap_flagged, false);
    assert.equal(ramFit.value.recommended_runner, "direct_ram_bypass");
  }

  const moeBad = evaluatePreDownloadFromPresets({
    modelPresetId: "deepseek_v3_671b_fp8",
    hwPresetId: "workstation_64gb_pcie5",
    mode: "interactive_chat",
    batchSize: 1,
    engineSupportsSparseExperts: false,
  });
  const moeGood = evaluatePreDownloadFromPresets({
    modelPresetId: "deepseek_v3_671b_fp8",
    hwPresetId: "workstation_64gb_pcie5",
    mode: "interactive_chat",
    batchSize: 1,
    engineSupportsSparseExperts: true,
  });
  assert.equal(moeBad.ok && moeBad.value.sparse_expert_warning, true);
  assert.equal(moeBad.ok && moeBad.value.effective_stream_bytes, 688_000_000_000);
  assert.equal(moeGood.ok && moeGood.value.sparse_expert_warning, false);
  assert.equal(moeGood.ok && moeGood.value.effective_stream_bytes, 37_000_000_000);
  assert.equal(moeGood.ok && moeGood.value.recommended_runner, "sparse_moe_engine");

  const flexGen = evaluatePreDownloadPhysics({
    model_id: "CodeLlama-34B-BF16",
    total_model_bytes: 68_000_000_000,
    active_stream_bytes: 68_000_000_000,
    free_ram_bytes: 16_000_000_000,
    free_disk_bytes: 500_000_000_000,
    b_ssd_bps: 3_500_000_000,
    b_ram_bps: 80_000_000_000,
    b_pcie_bps: 15_750_000_000,
    mode: "offline_flexgen_batch",
    target_tokens: 500,
    batch_size: 50,
  });
  assert.equal(flexGen.ok, true);
  if (flexGen.ok) {
    assert.equal(flexGen.value.offline_batch_only, true);
    assert.equal(flexGen.value.recommended_runner, "offline_flexgen_batch");
    assert.ok(Math.abs(flexGen.value.amortized_t_tok_secs - flexGen.value.t_tok_floor_secs / 50) < 1e-9);
  }

  for (const badVal of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -5]) {
    assert.deepEqual(
      evaluatePreDownloadPhysics({
        model_id: "test-model",
        total_model_bytes: 10_000_000_000,
        active_stream_bytes: 10_000_000_000,
        free_ram_bytes: 16_000_000_000,
        free_disk_bytes: 100_000_000_000,
        b_ssd_bps: badVal,
        b_ram_bps: 80_000_000_000,
        b_pcie_bps: 15_750_000_000,
        mode: "interactive_chat",
        target_tokens: 500,
        batch_size: 1,
      }),
      { ok: false, error: "non_positive_or_nan_input" },
    );
  }
});

test("NXH-W12-02 Nexus-KV2 exact-span SHA-256 anchor matches positive and fails negative control", () => {
  const enc = new TextEncoder();
  assert.equal(
    sha256Hex(enc.encode("")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  );
  assert.equal(
    sha256Hex(enc.encode("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  assert.equal(
    sha256Hex(enc.encode("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  );

  const source = enc.encode('prefix exact quote: "SHA-256 verified" suffix');
  const start = 21;
  const end = 37;
  const anchorRes = createKv2SpanAnchor(source, start, end);
  assert.equal(anchorRes.ok, true);
  if (anchorRes.ok) {
    assert.equal(anchorRes.value.schema, NEXUS_KV2_ANCHOR_SCHEMA);
    const verified = verifyKv2SpanAnchor(source, anchorRes.value);
    assert.equal(verified.ok, true);
    if (verified.ok) {
      assert.equal(verified.value.exact_match, true);
      assert.equal(verified.value.verified_byte_len, end - start);
    }

    const tampered = new Uint8Array(source);
    tampered[start] = "s".charCodeAt(0);
    assert.deepEqual(verifyKv2SpanAnchor(tampered, anchorRes.value), {
      ok: false,
      error: "digest_mismatch",
    });
    assert.deepEqual(verifyKv2SpanAnchor(source, { ...anchorRes.value, expected_sha256: "ABCD" }), {
      ok: false,
      error: "invalid_expected_digest",
    });
  }
  assert.deepEqual(createKv2SpanAnchor(source, 5, 5), { ok: false, error: "empty_span" });
  assert.deepEqual(createKv2SpanAnchor(source, 10, 5), { ok: false, error: "invalid_byte_range" });
});

test("NTI-69 bounded TTL rejects 901s and 1095d and rejects single-use nonce replays", () => {
  const now = 1_798_814_000;
  const ledger = createNti69NonceLedger();

  const ok = ledger.checkAndConsume("n-w11-0001", now, now + 900, now);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.value.ttl_secs, 900);
    assert.equal(ok.value.remaining_secs, 900);
  }
  assert.equal(ledger.consumedLen(), 1);

  assert.deepEqual(ledger.checkAndConsume("n-w11-0001", now, now + 600, now), {
    ok: false,
    error: "nonce_replayed",
  });
  assert.deepEqual(ledger.checkAndConsume("n-w11-901", now, now + 901, now), {
    ok: false,
    error: "ttl_exceeds_max_900s",
  });
  assert.deepEqual(ledger.checkAndConsume("n-w11-1095d", now, now + 1_095 * 86_400, now), {
    ok: false,
    error: "ttl_exceeds_max_900s",
  });
  assert.deepEqual(ledger.checkAndConsume("n-w11-backdate", now - 1, now + 900, now), {
    ok: false,
    error: "ttl_exceeds_max_900s",
  });
  assert.deepEqual(ledger.checkAndConsume("n-w11-exp", now - 10, now, now), {
    ok: false,
    error: "approval_expired",
  });
  assert.deepEqual(ledger.checkAndConsume("n-w11-fut", now + 5, now + 60, now), {
    ok: false,
    error: "invalid_timestamp",
  });
  assert.deepEqual(ledger.checkAndConsume("", now, now + 60, now), {
    ok: false,
    error: "invalid_nonce",
  });
  assert.deepEqual(ledger.checkAndConsume("bad nonce", now, now + 60, now), {
    ok: false,
    error: "invalid_nonce",
  });

  const ok2 = ledger.checkAndConsume("n-w11-0002", now + 901, now + 1_200, now + 901);
  assert.equal(ok2.ok, true);
  assert.equal(ledger.consumedLen(), 1);
});

test("a model that fits in RAM needs one copy on disk and is limited by RAM", () => {
  const input = {
    model_id: "small-7b", total_model_bytes: 8e9, active_stream_bytes: 8e9, free_ram_bytes: 32e9, free_disk_bytes: 12e9,
    b_ssd_bps: 3e9, b_ram_bps: 50e9, b_pcie_bps: 16e9, mode: "interactive_chat" as const, target_tokens: 500, batch_size: 1,
    is_sparse_moe: false, engine_supports_sparse_experts: false,
  };
  const out = evaluatePreDownloadPhysics(input);
  assert.ok(out.ok);
  assert.equal(out.value.recommended_runner, "direct_ram_bypass");
  assert.equal(out.value.bottleneck_bus, "ram");
  assert.equal(out.value.disk_split_warning, false);
  const full = evaluatePreDownloadPhysics({ ...input, free_disk_bytes: 7e9 });
  assert.ok(full.ok);
  assert.equal(full.value.recommended_runner, "blocked_insufficient_disk");
});
