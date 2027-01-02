import test from "node:test";
import assert from "node:assert/strict";
import {
  WORKSPACE_SETUP_PRESETS,
  buildWorkspaceSetupPayload,
} from "../src/embeddingContract.ts";

test("picker-first presets keep blood_experimental opt-in off by default", () => {
  const blood = WORKSPACE_SETUP_PRESETS.find((p) => p.id === "blood_experimental");
  assert.ok(blood);
  assert.equal(blood.defaultEnabled, false);
});

test("buildWorkspaceSetupPayload builds nexus-blood.workspace_setup.v1", () => {
  const payload = buildWorkspaceSetupPayload("rust_cargo", "nexus-p2p-ide");
  assert.equal(payload.schema, "nexus-blood.workspace_setup.v1");
  assert.equal(payload.preset, "rust_cargo");
  assert.equal(payload.workspace_id, "nexus-p2p-ide");
  assert.equal(payload.enable_blood_check, false);
});

test("buildWorkspaceSetupPayload rejects path traversal in workspace_id", () => {
  assert.throws(
    () => buildWorkspaceSetupPayload("rust_cargo", "../escape"),
    /disallowed characters/,
  );
});
