/**
 * tests/projectLicence.test.ts -- unit tests for src/lib/projectLicence.ts (ADR-056 P3).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { detectionHeadline, detectionSourcesLine } from "../src/lib/projectLicence.ts";

test("detectionHeadline formats canonical SPDX ids and fail-closed conflicts", () => {
  assert.equal(
    detectionHeadline({
      id: "mit",
      spdx: "MIT",
      preset: "permissive",
      summary: "Simple permissive licence",
      sources: ["LICENSE"],
      conflict: false,
    }),
    "MIT (Simple & permissive)",
  );
  assert.equal(
    detectionHeadline({
      id: "unknown",
      spdx: null,
      preset: "unknown",
      summary: "Conflict",
      sources: ["LICENSE", "package.json"],
      conflict: true,
    }),
    "Conflict across workspace files (unknown)",
  );
  assert.equal(
    detectionSourcesLine({
      id: "mit",
      spdx: "MIT",
      preset: "permissive",
      summary: "",
      sources: ["LICENSE", "Cargo.toml"],
      conflict: false,
    }),
    "Inspected locally: LICENSE, Cargo.toml",
  );
});
