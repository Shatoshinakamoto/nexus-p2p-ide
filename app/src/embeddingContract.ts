export type EmbeddingMode = "side_by_side" | "in_process";

export type WorkspaceSetupPreset =
  | "rust_cargo"
  | "typescript_node"
  | "go_module"
  | "python_uv"
  | "blood_experimental"
  | "custom";

export interface WorkspaceSetupPresetOption {
  id: WorkspaceSetupPreset;
  label: string;
  description: string;
  defaultEnabled: boolean;
}

/** Picker-first options (CCR-3: pickers before text boxes). */
export const WORKSPACE_SETUP_PRESETS: readonly WorkspaceSetupPresetOption[] = [
  {
    id: "rust_cargo",
    label: "Rust (Cargo)",
    description: "Cargo workspace with cargo check / cargo test",
    defaultEnabled: true,
  },
  {
    id: "typescript_node",
    label: "TypeScript / Node",
    description: "Node/npm workspace with tsc --noEmit",
    defaultEnabled: true,
  },
  {
    id: "go_module",
    label: "Go Module",
    description: "Go workspace with go vet / go test",
    defaultEnabled: true,
  },
  {
    id: "python_uv",
    label: "Python (uv)",
    description: "Python workspace with py_compile / pytest",
    defaultEnabled: true,
  },
  {
    id: "blood_experimental",
    label: "Blood (Experimental, opt-in)",
    description: "Experimental Blood toolchain check (off by default)",
    defaultEnabled: false,
  },
  {
    id: "custom",
    label: "Custom",
    description: "Custom workspace setup",
    defaultEnabled: true,
  },
] as const;

export interface WorkspaceSetupPayload {
  schema: "nexus-blood.workspace_setup.v1";
  preset: WorkspaceSetupPreset;
  workspace_id: string;
  auto_detect: boolean;
  enable_blood_check: boolean;
  confirm_overwrite: boolean;
}

export function buildWorkspaceSetupPayload(
  preset: WorkspaceSetupPreset,
  workspaceId: string,
  options?: {
    autoDetect?: boolean;
    enableBloodCheck?: boolean;
    confirmOverwrite?: boolean;
  },
): WorkspaceSetupPayload {
  const trimmed = workspaceId.trim();
  if (!trimmed || trimmed.length > 128) {
    throw new Error("workspace_id must be 1..=128 characters");
  }
  if (trimmed.includes("..") || !/^[A-Za-z0-9._-]+$/.test(trimmed)) {
    throw new Error("workspace_id contains disallowed characters");
  }
  return {
    schema: "nexus-blood.workspace_setup.v1",
    preset,
    workspace_id: trimmed,
    auto_detect: options?.autoDetect ?? true,
    enable_blood_check: options?.enableBloodCheck ?? false,
    confirm_overwrite: options?.confirmOverwrite ?? false,
  };
}
