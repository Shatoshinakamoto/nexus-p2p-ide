/**
 * projectLicence.ts -- formatting & ChooseALicense category hints for local workspace licence detection (ADR-056 P3).
 */
import type { WorkspaceDetection } from "../ipc.ts";

const PRESET_LABELS: Record<string, string> = {
  permissive: "Simple & permissive",
  copyleft: "Open & share-alike (copyleft)",
  "share-alike": "Share-alike",
  "open-weights": "Open-weights policy",
  "non-commercial": "Research / non-commercial",
  unknown: "Fail closed (unknown)",
};

export function detectionHeadline(d: WorkspaceDetection): string {
  if (d.conflict) return "Conflict across workspace files (unknown)";
  if (!d.spdx) return "No single canonical licence detected (unknown)";
  const preset = PRESET_LABELS[d.preset] ?? PRESET_LABELS.unknown;
  return `${d.spdx} (${preset})`;
}

export function detectionSourcesLine(d: WorkspaceDetection): string {
  return d.sources.length ? `Inspected locally: ${d.sources.join(", ")}` : "No licence files or manifests inspected";
}
