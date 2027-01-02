/**
 * tests/waveN9AdvisorTemplates.test.ts -- unit tests for src/waveN9AdvisorTemplates.ts
 * (picked up by `npm test`: `node --test tests/*.test.ts`).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  adviseLocalHardwareKv,
  MAX_ROUTE_C_HANDOFF_BYTES,
  ROUTE_C_HANDOFF_SCHEMA,
  routeCBadgeLabel,
  starterPackTemplateRegistry,
  validatePromptTemplateLicense,
  validateRouteCHandoffHonesty,
} from "../src/waveN9AdvisorTemplates.ts";

function sandboxJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema: ROUTE_C_HANDOFF_SCHEMA,
    verification_status: "sandbox_verified_only",
    sandbox_only: true,
    compiler_id: "blood-sandbox-0.0.28",
    native_compiler_exit_code: null,
    run_id: "run-w9-01",
    repo_name: "nexus-p2p-ide",
    artifact_sha256: "a".repeat(64),
    checks_passed: ["syntax_check"],
    ...overrides,
  });
}

function nativeJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema: ROUTE_C_HANDOFF_SCHEMA,
    verification_status: "verified_native",
    sandbox_only: false,
    compiler_id: "rustc-1.99.1",
    native_compiler_exit_code: 0,
    run_id: "run-w9-native-01",
    repo_name: "nexus-p2p-ide",
    artifact_sha256: "b".repeat(64),
    checks_passed: ["cargo_test", "cargo_clippy"],
    ...overrides,
  });
}

test("NXH-W8-03 validates distinct Route C badges and rejects spoofing", () => {
  const s = validateRouteCHandoffHonesty(sandboxJson());
  assert.equal(s.ok, true);
  if (s.ok) {
    assert.equal(s.value.badge, "sandbox_verified_only");
    assert.equal(s.value.native_verified, false);
    assert.equal(routeCBadgeLabel(s.value.badge), "Sandbox Verified Only (not native)");
  }

  const n = validateRouteCHandoffHonesty(nativeJson());
  assert.equal(n.ok, true);
  if (n.ok) {
    assert.equal(n.value.badge, "verified_native");
    assert.equal(n.value.native_verified, true);
    assert.equal(routeCBadgeLabel(n.value.badge), "Verified Native");
  }

  assert.deepEqual(validateRouteCHandoffHonesty(""), { ok: false, error: "empty_payload" });
  assert.deepEqual(
    validateRouteCHandoffHonesty(" ".repeat(MAX_ROUTE_C_HANDOFF_BYTES + 1)),
    { ok: false, error: "payload_too_large" },
  );
  assert.deepEqual(validateRouteCHandoffHonesty(nativeJson({ extra_field: 1 })), {
    ok: false,
    error: "invalid_json",
  });
  assert.deepEqual(
    validateRouteCHandoffHonesty(nativeJson({ schema: "nexus.route_c.fake.v9" })),
    { ok: false, error: "invalid_schema" },
  );
  assert.deepEqual(validateRouteCHandoffHonesty(nativeJson({ sandbox_only: true })), {
    ok: false,
    error: "sandbox_cannot_claim_native",
  });
  assert.deepEqual(validateRouteCHandoffHonesty(nativeJson({ compiler_id: "   " })), {
    ok: false,
    error: "missing_compiler_id",
  });
  assert.deepEqual(
    validateRouteCHandoffHonesty(nativeJson({ native_compiler_exit_code: null })),
    { ok: false, error: "native_compiler_did_not_succeed" },
  );
  assert.deepEqual(
    validateRouteCHandoffHonesty(nativeJson({ native_compiler_exit_code: 2 })),
    { ok: false, error: "native_compiler_did_not_succeed" },
  );
  assert.deepEqual(
    validateRouteCHandoffHonesty(nativeJson({ artifact_sha256: "B".repeat(64) })),
    { ok: false, error: "invalid_artifact_digest" },
  );
  assert.deepEqual(
    validateRouteCHandoffHonesty(sandboxJson({ verification_status: "almost_native" })),
    { ok: false, error: "unknown_verification_status" },
  );
});

test("NXH-W9-02 enforces FLM-05 floor, tiers, 4 KV buckets, and all caveat warnings", () => {
  assert.deepEqual(
    adviseLocalHardwareKv({
      vram_mib: 0,
      system_ram_mib: 8192,
      free_os_ram_mib: 512,
      workload: "chat",
    }),
    { ok: false, error: "flm05_ram_floor_violated" },
  );

  assert.deepEqual(
    adviseLocalHardwareKv({
      vram_mib: 24_576,
      system_ram_mib: 65_536,
      free_os_ram_mib: 4096,
      workload: "exact_quote_rag",
      requested_kv_quant: "q4_0_non_qat",
    }),
    { ok: false, error: "non_qat_q4_refused_for_exact_quote_rag" },
  );

  const t8 = adviseLocalHardwareKv({
    vram_mib: 0,
    system_ram_mib: 8192,
    free_os_ram_mib: 4096,
    workload: "chat",
  });
  assert.equal(t8.ok, true);
  if (t8.ok) {
    assert.equal(t8.value.tier, "tier_8_gb");
    assert.equal(t8.value.flm05_ram_floor_ok, true);
    assert.ok(t8.value.four_bucket_kv.weights_bytes > 0);
    assert.ok(t8.value.four_bucket_kv.hot_kv_bytes > 0);
  }

  const t48 = adviseLocalHardwareKv({
    vram_mib: 49_152,
    system_ram_mib: 131_072,
    free_os_ram_mib: 8192,
    nvme_free_bytes: 64 * 1024 * 1024 * 1024,
    workload: "multi_agent",
  });
  assert.equal(t48.ok, true);
  if (t48.ok) {
    assert.equal(t48.value.tier, "tier_48_gb_plus");
    assert.ok(t48.value.recommended_offload_flags.includes("--k-pool-isolated"));
    assert.ok(t48.value.four_bucket_kv.cold_ssd_bytes > 0);
  }

  const warned = adviseLocalHardwareKv({
    vram_mib: 24_576,
    system_ram_mib: 65_536,
    free_os_ram_mib: 4096,
    workload: "exact_quote_rag",
    requested_kv_quant: "q8_0",
    model_family_hint: "gemma-4 + agnes-3.1-flash",
    enable_last_kv_opt_in: true,
    enable_lossy_kv_helper: true,
    request_custom_python_plugin: true,
    target_context_tokens: 131_072,
  });
  assert.equal(warned.ok, true);
  if (warned.ok) {
    assert.equal(warned.value.refuses_custom_python_plugin, true);
    assert.equal(warned.value.lossy_kv_helper_blocked, true);
    assert.ok(warned.value.warnings.some((w) => w.includes("Gemma 4 Q8_0") && w.includes("3x")));
    assert.ok(warned.value.warnings.some((w) => w.includes("LastKV") && w.includes("1.81x-2.5x")));
    assert.ok(warned.value.warnings.some((w) => w.includes("CWE-94") && w.includes("39/44/17")));
    assert.ok(warned.value.warnings.some((w) => w.includes("95%->45%")));
  }
});

test("NXH-W9-09 starter-pack registry stays opt-in and rejects forbidden licenses", () => {
  const reg = starterPackTemplateRegistry();
  assert.equal(reg.length, 6);
  for (const expected of [
    "superpowers",
    "agent-skills",
    "diagram-design",
    "ui-ux-pro-max-skill",
    "humanizer",
    "i-have-adhd",
  ]) {
    assert.ok(reg.some((t) => t.id === expected), `missing ${expected}`);
  }
  for (const tmpl of reg) {
    assert.equal(tmpl.default_enabled, false);
    assert.equal(tmpl.requires_nti69_approval, true);
    assert.equal(tmpl.auto_download, false);
    assert.deepEqual(validatePromptTemplateLicense(tmpl), { ok: true, value: true });
  }

  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], spdx_license: "AGPL-3.0" }),
    { ok: false, error: "copyleft_or_agpl_rejected" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], repo_slug: "OpenMontageInc/OpenMontage" }),
    { ok: false, error: "copyleft_or_agpl_rejected" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], id: "doc-coauthoring" }),
    { ok: false, error: "unlicensed_template_rejected" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], spdx_license: "" }),
    { ok: false, error: "missing_spdx_license" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], repo_slug: "samsung/LittleBit" }),
    { ok: false, error: "non_commercial_rejected" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], spdx_license: "Fermion-Community-1.1" }),
    { ok: false, error: "non_commercial_rejected" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], spdx_license: "MIT + No-Claude" }),
    { ok: false, error: "discriminatory_license_rejected" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], repo_slug: "example/KVBits" }),
    { ok: false, error: "discriminatory_license_rejected" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], default_enabled: true }),
    { ok: false, error: "must_default_disabled" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], requires_nti69_approval: false }),
    { ok: false, error: "must_require_nti69_approval" },
  );
  assert.deepEqual(
    validatePromptTemplateLicense({ ...reg[0], auto_download: true }),
    { ok: false, error: "auto_download_forbidden" },
  );
});
